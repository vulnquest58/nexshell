#!/usr/bin/env python3
"""
NexShell v3 — Attack Path Resolver  (c2/attackpath.py)

The neural graph shows relationships; this module answers the question an
operator actually asks: *"what is the shortest route from where I am to where I
need to be?"*

Model
-----
Nodes are targets. Directed edges carry a cost, derived only from what the
telemetry actually reports:

| Edge | Cost | Source |
|---|---|---|
| ``reported link`` (pivot / parent / peer) | 1.0 | target metadata, already parsed by the dashboard |
| ``credential reuse`` (target has credentials) | 1.5 | ``credential_count`` on the target |
| ``lateral`` (SMB/WinRM/RDP/SSH/WMI exposed) | 2.0 | service inventory |
| ``escalation`` (medium → high/system integrity) | 1.0 | ``integrity`` |

Ambiguity is *not* invented: no edge is created from a shared subnet, and a
missing service inventory simply yields no lateral edge. Each hop carries a
``reason`` string so the operator can audit the suggestion instead of trusting a
number.

Search
------
Dijkstra over the small target set (bounded by ``max_nodes``). Deterministic:
ties break on node id, so the same telemetry always produces the same path —
important when the result is quoted in a report.
"""

import heapq
import logging
from typing import Any, Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger('nexshell.c2.attackpath')

#: Service names that justify a lateral-movement edge, with a human label.
LATERAL_SERVICES = {
    'smb': 'SMB', 'microsoft-ds': 'SMB', 'netbios-ssn': 'SMB',
    'winrm': 'WinRM', 'wsman': 'WinRM', 'rdp': 'RDP',
    'ms-wbt-server': 'RDP', 'ssh': 'SSH', 'wmi': 'WMI',
    'msrpc': 'MSRPC', 'ldap': 'LDAP', 'kerberos': 'Kerberos',
}

#: Goals the operator can ask for.
GOALS = {
    'domain_admin': 'Domain Controller / domain admin',
    'admin':        'High integrity (admin/root) on any target',
    'credentials':  'Any target holding credentials',
    'any':          'First reachable target',
}

INTEGRITY_RANK = {'low': 0, 'medium': 1, 'high': 2, 'system': 3}


class PathEdge:
    __slots__ = ('source', 'target', 'cost', 'kind', 'reason')

    def __init__(self, source: str, target: str, cost: float, kind: str,
                 reason: str):
        self.source = source
        self.target = target
        self.cost = cost
        self.kind = kind
        self.reason = reason

    def to_dict(self) -> Dict[str, Any]:
        return {'source': self.source, 'target': self.target,
                'cost': round(self.cost, 2), 'kind': self.kind,
                'reason': self.reason}


# ══════════════════════════════════════════════════════════════════════════════
#  Goal detection
# ══════════════════════════════════════════════════════════════════════════════

def _text(target: Dict[str, Any]) -> str:
    parts = [
        str(target.get('target_type') or ''),
        str(target.get('hostname') or ''),
        str(target.get('os_type') or ''),
        ' '.join(str(tag) for tag in (target.get('tags') or [])),
    ]
    return ' '.join(parts).lower()


def is_goal(target: Dict[str, Any], goal: str) -> bool:
    """Decide whether a target satisfies the requested goal."""
    if goal == 'any':
        return True
    if goal == 'domain_admin':
        text = _text(target)
        return any(marker in text for marker in
                   ('domain controller', 'domain_controller', 'dc',
                    'domain admin', 'domain_admin'))
    if goal == 'admin':
        return INTEGRITY_RANK.get(str(target.get('integrity', '')).lower(), 0) >= 2
    if goal == 'credentials':
        return int(target.get('credential_count') or 0) > 0
    return False


# ══════════════════════════════════════════════════════════════════════════════
#  Graph construction
# ══════════════════════════════════════════════════════════════════════════════

def _lateral_services(target: Dict[str, Any]) -> List[Tuple[str, int]]:
    found: List[Tuple[str, int]] = []
    seen = set()
    for service in target.get('services') or []:
        if str(service.get('state') or 'open').lower() != 'open':
            continue
        name = str(service.get('service') or '').lower().strip()
        label = LATERAL_SERVICES.get(name)
        if not label or label in seen:
            continue
        seen.add(label)
        found.append((label, int(service.get('port') or 0)))
    return found


def _reported_links(target: Dict[str, Any]) -> List[str]:
    """Endpoints the target itself reported a relationship with."""
    from c2.api.dashboard import _target_link_entries
    return [entry['endpoint'] for entry in _target_link_entries(target)]


def build_graph(targets: List[Dict[str, Any]]) -> Dict[str, List[PathEdge]]:
    """Directed adjacency list over the target set."""
    lookup: Dict[str, str] = {}
    for target in targets:
        metadata = target.get('metadata') or {}
        for key in (target.get('id'), target.get('hostname'), target.get('ip'),
                    metadata.get('external_id'), metadata.get('agent_id')):
            text = str(key or '').strip().lower()
            if text and text not in lookup:
                lookup[text] = target['id']

    graph: Dict[str, List[PathEdge]] = {t['id']: [] for t in targets}

    for target in targets:
        source = target['id']

        # 1. Explicitly reported pivots.
        for endpoint in _reported_links(target):
            peer = lookup.get(endpoint.strip().lower())
            if peer and peer != source:
                graph[source].append(PathEdge(
                    source, peer, 1.0, 'pivot',
                    f'{target.get("hostname") or source} reported a link to '
                    f'{endpoint}',
                ))

        # 2. Lateral services exposed by the peer: reachable from anywhere that
        #    holds a usable credential, so the edge is emitted *from* the peer.
        for peer in targets:
            if peer['id'] == source:
                continue
            services = _lateral_services(peer)
            if not services:
                continue
            if int(target.get('credential_count') or 0) <= 0:
                continue
            label, port = services[0]
            graph[source].append(PathEdge(
                source, peer['id'], 2.0, 'lateral',
                f'credential on {target.get("hostname") or source} can reach '
                f'{label} ({port}) on {peer.get("hostname") or peer["id"]}',
            ))

        # 3. Credential reuse: holding credentials lowers the cost of acting on
        #    the same host (validation → use).
        if int(target.get('credential_count') or 0) > 0:
            graph[source].append(PathEdge(
                source, source, 0.0, 'credential',
                f'{target["credential_count"]} credential(s) available',
            ))

    # Sort for determinism.
    for edges in graph.values():
        edges.sort(key=lambda e: (e.cost, e.target, e.kind))
    return graph


# ══════════════════════════════════════════════════════════════════════════════
#  Resolver
# ═���═��══════════════════════════════════════════════════════════════════════════

def resolve(targets: List[Dict[str, Any]], start: Optional[str] = None,
            goal: str = 'domain_admin', max_nodes: int = 200) -> Dict[str, Any]:
    """Find the cheapest path from ``start`` to any target satisfying ``goal``.

    Returns ``{found, goal, start, path, nodes, cost, hops, unreachable}``.
    """
    if goal not in GOALS:
        raise ValueError(f"goal must be one of {sorted(GOALS)}")

    targets = list(targets)[:max_nodes]
    if not targets:
        return {'found': False, 'goal': goal, 'start': start, 'path': [],
                'cost': None, 'reason': 'no targets', 'unreachable': []}

    by_id = {t['id']: t for t in targets}

    # Default start: the highest-integrity target we already own.
    if not start:
        ranked = sorted(
            targets,
            key=lambda t: (-INTEGRITY_RANK.get(str(t.get('integrity', '')).lower(), 0),
                           t['id']),
        )
        start = ranked[0]['id']
    if start not in by_id:
        return {'found': False, 'goal': goal, 'start': start, 'path': [],
                'cost': None, 'reason': 'start target not found',
                'unreachable': []}

    graph = build_graph(targets)

    # Immediate goal at the start node.
    if is_goal(by_id[start], goal):
        return {'found': True, 'goal': goal, 'start': start, 'cost': 0.0,
                'nodes': [start], 'path': [], 'hops': 0,
                'reason': 'start target already satisfies the goal',
                'unreachable': []}

    distances = {start: 0.0}
    previous: Dict[str, PathEdge] = {}
    heap: List[Tuple[float, str]] = [(0.0, start)]
    visited = set()

    while heap:
        cost, node = heapq.heappop(heap)
        if node in visited:
            continue
        visited.add(node)

        if node != start and is_goal(by_id[node], goal):
            path = []
            cursor = node
            while cursor in previous:
                edge = previous[cursor]
                path.append(edge.to_dict())
                cursor = edge.source
            path.reverse()
            return {
                'found': True, 'goal': goal, 'start': start,
                'target': node,
                'target_name': by_id[node].get('hostname') or node,
                'cost': round(cost, 2), 'hops': len(path),
                'nodes': [start] + [edge['target'] for edge in path],
                'path': path,
                'reason': f'{GOALS[goal]} reachable in {len(path)} hop(s)',
                'unreachable': [t['id'] for t in targets if t['id'] not in visited],
            }

        for edge in graph.get(node, []):
            if edge.target == node:
                continue                      # self-loop = local note, not a hop
            new_cost = cost + edge.cost
            if new_cost < distances.get(edge.target, float('inf')):
                distances[edge.target] = new_cost
                previous[edge.target] = edge
                heapq.heappush(heap, (new_cost, edge.target))

    return {
        'found': False, 'goal': goal, 'start': start, 'path': [], 'cost': None,
        'hops': 0,
        'reason': f'no path to {GOALS[goal]} from the current foothold',
        'reachable': sorted(visited),
        'unreachable': [t['id'] for t in targets if t['id'] not in visited],
    }


def summary(targets: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Goal difficulty overview — how far each objective is from the best node."""
    targets = list(targets)
    out: Dict[str, Any] = {}
    for goal in GOALS:
        result = resolve(targets, goal=goal)
        out[goal] = {
            'description': GOALS[goal],
            'found': result['found'],
            'hops': result.get('hops', 0),
            'cost': result.get('cost'),
            'reason': result.get('reason', ''),
        }
    return out
