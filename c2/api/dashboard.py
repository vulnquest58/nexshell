#!/usr/bin/env python3
"""
NexShell v3 - Dashboard API  (c2/api/dashboard.py)
Aggregated control-panel data and the neural target graph model.
"""

import json
import sqlite3
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from c2.auth import require_auth
from c2.redact import public_metadata
from core.timeutil import utcnow

router = APIRouter(prefix="/dashboard", tags=["dashboard"],
                   dependencies=[Depends(require_auth)])


SEVERITY_WEIGHT = {
    'critical': 1.0,
    'high': 0.8,
    'medium': 0.6,
    'low': 0.4,
    'info': 0.25,
}

# ══════════════════════════════════════════════════════════════════════════════
#  Directory groups
# ══════════════════════════════════════════════════════════════════════════════
#
# The neural map is organised the way the reference renderer organises a vault:
# every target belongs to a *directory group* (a folder), the group carries an
# index node labelled from its hierarchy, and groups receive a curated palette
# colour. Grouping is derived from what telemetry actually reports — never from
# a shared subnet.

#: Tags that promote a target into the tier-0 group regardless of type.
TIER0_TAGS = ('tier0', 'tier-0', 'dc', 'domain-controller', 'domain_controller',
              'crown-jewel', 'critical')

#: Role-first ordering: the first match wins.
_GROUP_ROLES = (
    ('domain controller', 'tier0'),
    ('domain_controller', 'tier0'),
    ('domain admin', 'tier0'),
    ('hypervisor', 'infrastructure'),
    ('virtualization', 'infrastructure'),
    ('firewall', 'network'),
    ('router', 'network'),
    ('switch', 'network'),
    ('vpn', 'network'),
    ('proxy', 'network'),
    ('database', 'data'),
    ('sql', 'data'),
    ('file server', 'data'),
    ('fileserver', 'data'),
    ('storage', 'data'),
    ('nas', 'data'),
    ('kubernetes', 'cloud'),
    ('k8s', 'cloud'),
    ('container', 'cloud'),
    ('cloud', 'cloud'),
    ('aws', 'cloud'),
    ('azure', 'cloud'),
    ('gcp', 'cloud'),
    ('web server', 'web'),
    ('webserver', 'web'),
    ('nginx', 'web'),
    ('apache', 'web'),
    ('iis', 'web'),
    ('exchange', 'mail'),
    ('mail', 'mail'),
    ('smtp', 'mail'),
    ('workstation', 'endpoints'),
    ('desktop', 'endpoints'),
    ('laptop', 'endpoints'),
    ('endpoint', 'endpoints'),
    ('server', 'servers'),
)

GROUP_LABELS = {
    'tier0':          'tier-0 / crown jewels',
    'infrastructure': 'infrastructure',
    'network':        'network fabric',
    'data':           'data stores',
    'cloud':          'cloud & containers',
    'web':            'web tier',
    'mail':           'mail services',
    'endpoints':      'endpoints',
    'servers':        'servers',
    'lab':            'lab / sandbox',
    'uncategorised':  'uncategorised',
}


def target_group(target: Dict[str, Any]) -> tuple:
    """Return ``(group_key, group_path, group_label)`` for a target.

    ``group_path`` mirrors a vault path (``<os>/<group>``) so the frontend can
    build the same hierarchical index labels the reference renderer uses.
    """
    tags = {str(tag).strip().lower() for tag in (target.get('tags') or [])}
    haystack = ' '.join((
        str(target.get('target_type') or ''),
        str(target.get('hostname') or ''),
        str(target.get('os_type') or ''),
        ' '.join(sorted(tags)),
    )).lower()

    group = ''
    if tags & set(TIER0_TAGS):
        group = 'tier0'
    else:
        for needle, mapped in _GROUP_ROLES:
            if needle in haystack:
                group = mapped
                break

    if not group:
        # Anything explicitly tagged "lab" or "test" is kept apart so sandbox
        # noise never inflates a production group.
        if tags & {'lab', 'test', 'sandbox', 'dev'}:
            group = 'lab'
        else:
            group = 'uncategorised'

    platform = str(target.get('os_type') or 'unknown').lower()
    platform = {'darwin': 'macos'}.get(platform, platform)
    if platform not in ('windows', 'linux', 'macos', 'unknown'):
        platform = 'unknown'

    return group, f'{platform}/{group}', GROUP_LABELS[group]


def _group_colour_seed(groups: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Order groups deterministically (order, then path) for palette indexing."""
    return sorted(groups, key=lambda item: (item.get('order', 0),
                                            item.get('path', '')))


def _db(app):
    return getattr(app.state, 'nex_db', None)


def _fetchall(db, query: str, params: Tuple = ()) -> List[Dict[str, Any]]:
    if db is None:
        return []
    try:
        conn = db._conn()
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute(query, params).fetchall()]
    except Exception:
        return []


def _scalar(db, query: str, params: Tuple = (), default=0):
    rows = _fetchall(db, query, params)
    if not rows:
        return default
    return next(iter(rows[0].values()), default)


def _json_value(value, fallback):
    if isinstance(value, (list, dict)):
        return value
    if not value:
        return fallback
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return fallback


def _public_metadata(metadata: Dict[str, Any]) -> Dict[str, Any]:
    return public_metadata(metadata)


def _safe_int(value, default=None):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _iso_now() -> str:
    return utcnow().isoformat(timespec='seconds') + 'Z'


def _short(value, limit: int = 120) -> str:
    text = str(value if value is not None else '')
    return text if len(text) <= limit else text[:limit - 1] + '\u2026'


class DashboardSnapshot:
    def __init__(self, app):
        self.app = app
        self.db = _db(app)
        self.manager = getattr(app.state, 'agent_manager', None)
        self.live = {}
        try:
            if self.manager is not None:
                self.live = {a['id']: a for a in self.manager.list_all()}
        except Exception:
            self.live = {}
        self.hosts = {}
        try:
            if self.db is not None:
                self.hosts = {h['ip']: h for h in self.db.list_hosts()}
        except Exception:
            self.hosts = {}
        self.services_by_host = {}
        try:
            services = self.db.list_services() if self.db is not None else []
            for service in services:
                self.services_by_host.setdefault(
                    service.get('host_ip', ''), []
                ).append(service)
        except Exception:
            self.services_by_host = {}
        self.sessions = {}
        try:
            if self.db is not None:
                self.sessions = {
                    row['id']: row for row in self.db.list_sessions()
                }
        except Exception:
            self.sessions = {}
        self.task_counts = self._group_counts(
            "SELECT agent_id, status, COUNT(*) AS n "
            "FROM c2_tasks GROUP BY agent_id, status"
        )
        self.credential_counts = {
            row['agent_id']: row['n'] for row in _fetchall(
                self.db,
                "SELECT agent_id, COUNT(*) AS n FROM c2_credentials "
                "WHERE agent_id != '' GROUP BY agent_id",
            )
        }
        # Loot and evidence are keyed by host, not agent id: a plugin knows the
        # target it ran against, and the harvested rows carry that host. Both
        # counts feed the graph node so a scan's results are visible without
        # opening the dossier.
        self.loot_by_host = self._group_by(
            "SELECT host, COUNT(*) AS n FROM loot "
            "WHERE host IS NOT NULL AND host != '' GROUP BY host"
        )
        self.evidence_by_host = self._group_by(
            "SELECT host, COUNT(*) AS n FROM evidence "
            "WHERE host IS NOT NULL AND host != '' GROUP BY host"
        )
        findings = []
        try:
            if self.db is not None:
                findings = self.db.list_findings()
        except Exception:
            findings = []
        self.findings_by_host = {}
        for finding in findings:
            self.findings_by_host.setdefault(
                finding.get('host', ''), []
            ).append(finding)
        self.rows = _fetchall(
            self.db,
            "SELECT * FROM c2_agents ORDER BY last_seen DESC LIMIT 250",
        )

    def _group_by(self, sql: str):
        """Run a ``GROUP BY host`` query into a ``{host: count}`` map."""
        result = {}
        for row in _fetchall(self.db, sql):
            key = str(row.get('host') or '')
            if key:
                result[key] = row.get('n', 0)
        return result

    def _group_counts(self, query: str) -> Dict[str, Dict[str, int]]:
        grouped = {}
        for row in _fetchall(self.db, query):
            grouped.setdefault(row.get('agent_id', ''), {})[
                row.get('status', 'unknown')
            ] = row.get('n', 0)
        return grouped

    def targets(self, limit: int = 250) -> List[Dict[str, Any]]:
        targets = []
        seen = set()
        seen_ips = set()
        for row in self.rows[:limit]:
            target = self._from_row(row, self.live.get(row['id']))
            targets.append(target)
            seen.add(target['id'])
            if target.get('ip'):
                seen_ips.add(target['ip'])
        for agent_id, live in self.live.items():
            if agent_id in seen:
                continue
            row = {
                'id': agent_id,
                'hostname': live.get('hostname', ''),
                'ip_address': live.get('ip_address', ''),
                'username': live.get('username', ''),
                'os_type': live.get('os_type', 'unknown'),
                'os_version': live.get('os_version', ''),
                'arch': live.get('arch', ''),
                'integrity': live.get('integrity', 'medium'),
                'status': live.get('status', 'active'),
                'icon_state': live.get('icon_state', ''),
                'icon_file': live.get('icon_file', ''),
                'first_seen': live.get('first_seen', ''),
                'last_seen': live.get('last_seen', ''),
                'beacon_count': live.get('beacon_count', 0),
                'tags': live.get('tags', []),
                'metadata': live.get('metadata', {}),
            }
            target = self._from_row(row, live)
            targets.append(target)
            seen.add(agent_id)
            if target.get('ip'):
                seen_ips.add(target['ip'])

        # Hosts found by a scan but not running an implant. They are first-class
        # targets: a plugin that discovers a live host must make it appear in the
        # UI, otherwise the operator has to correlate loot by hand and the map
        # shows an empty graph after a successful scan.
        for ip, host in sorted(self.hosts.items()):
            if not ip or ip in seen_ips:
                continue
            if not self.services_by_host.get(ip) and not self.findings_by_host.get(ip):
                continue
            targets.append(self._from_host(ip, host))
            seen_ips.add(ip)
        return targets

    def _from_host(self, ip: str, host: Dict[str, Any]) -> Dict[str, Any]:
        """Build a target for a discovered host that has no implant."""
        host_id = str(host.get('id') or '') or 'host-' + ip.replace('.', '-')
        tags = host.get('tags') or []
        if not isinstance(tags, list):
            tags = [str(tags)]
        row = {
            'id': host_id,
            'hostname': host.get('hostname', '') or '',
            'ip_address': ip,
            'username': '',
            'os_type': (host.get('os') or 'unknown'),
            'os_version': host.get('os_version', '') or '',
            'arch': '',
            'integrity': 'unknown',
            'status': 'discovered',
            'icon_state': '',
            'icon_file': '',
            'first_seen': host.get('discovered', '') or '',
            'last_seen': host.get('discovered', '') or '',
            'beacon_count': 0,
            'tags': tags,
            'metadata': {
                'external': True,
                'discovered_by': 'scan',
                'risk': host.get('risk', 'unknown'),
            },
        }
        return self._from_row(row, None)

    def target(self, agent_id: str) -> Optional[Dict[str, Any]]:
        for target in self.targets():
            if target['id'] == agent_id:
                return target
        return None

    def _from_row(self, row: Dict[str, Any], live: Optional[Dict]) -> Dict[str, Any]:
        metadata = _json_value(row.get('metadata'), {})
        tags = _json_value(row.get('tags'), [])
        if not isinstance(tags, list):
            tags = [str(tags)]
        ip = row.get('ip_address', '') or row.get('ip', '')
        host = self.hosts.get(ip, {})
        session_id = _safe_int(
            metadata.get('session_id', row.get('session_id'))
        )
        session = self.sessions.get(session_id, {}) if session_id else {}
        if live:
            status = live.get('status', row.get('status', 'active'))
            beacon_count = live.get(
                'beacon_count', row.get('beacon_count', 0)
            )
            last_seen = live.get('last_seen', row.get('last_seen', ''))
            icon_state = live.get('icon_state', row.get('icon_state', ''))
            icon_file = live.get('icon_file', '')
            hostname = live.get('hostname') or row.get('hostname', '')
            username = live.get('username') or row.get('username', '')
            os_type = live.get('os_type') or row.get('os_type', 'unknown')
            os_version = live.get('os_version') or row.get('os_version', '')
            arch = live.get('arch') or row.get('arch', '')
            integrity = live.get('integrity') or row.get('integrity', 'medium')
            metadata = live.get('metadata', metadata)
            tags = live.get('tags', tags) or tags
        else:
            status = row.get('status', 'dead')
            beacon_count = row.get('beacon_count', 0)
            last_seen = row.get('last_seen', '')
            icon_state = row.get('icon_state', '')
            icon_file = ''
            hostname = row.get('hostname', '')
            username = row.get('username', '')
            os_type = row.get('os_type', 'unknown')
            os_version = row.get('os_version', '')
            arch = row.get('arch', '')
            integrity = row.get('integrity', 'medium')

        connection_port = None
        connection_source = ''
        for key in ('connection_port', 'remote_port', 'session_port', 'port'):
            value = _safe_int(metadata.get(key))
            if value:
                connection_port = value
                connection_source = f'metadata.{key}'
                break
        if connection_port is None and session.get('port'):
            connection_port = _safe_int(session.get('port'))
            connection_source = 'session'
        if connection_port is None and _safe_int(row.get('session_id')):
            session_row = self.sessions.get(_safe_int(row.get('session_id')), {})
            connection_port = _safe_int(session_row.get('port'))
            connection_source = 'session' if connection_port else ''

        target_type = (
            metadata.get('target_type')
            or metadata.get('host_type')
            or metadata.get('role')
            or os_type
        )
        services = list(self.services_by_host.get(ip, []))
        for service in self._metadata_services(metadata, ip):
            key = (service['port'], service['protocol'])
            if not any(
                (existing['port'], existing['protocol']) == key
                for existing in services
            ):
                services.append(service)
        services.sort(key=lambda item: (item.get('port') or 0,
                                        item.get('protocol') or ''))
        findings = self.findings_by_host.get(ip, [])
        counts = self.task_counts.get(row.get('id', ''), {})
        group_key, group_path, group_label = target_group({
            'target_type': target_type,
            'hostname': hostname,
            'os_type': os_type,
            'tags': tags,
        })
        return {
            'id': row.get('id', ''),
            'hostname': hostname or host.get('hostname', ''),
            'ip': ip,
            'username': username,
            'os_type': (os_type or 'unknown').lower(),
            'os_version': os_version,
            'arch': arch,
            'integrity': (integrity or 'medium').lower(),
            'status': status,
            'icon_state': icon_state,
            'icon_file': icon_file,
            'first_seen': row.get('first_seen', ''),
            'last_seen': last_seen,
            'beacon_count': beacon_count,
            'tags': [str(tag) for tag in tags],
            'metadata': _public_metadata(metadata),
            'session_id': session_id,
            'session': session,
            'connection_port': connection_port,
            'connection_source': connection_source,
            'target_type': str(target_type or 'unknown'),
            'group': group_key,
            'group_path': group_path,
            'group_label': group_label,
            'host': host,
            'services': services,
            'findings': findings,
            'credential_count': self.credential_counts.get(
                row.get('id', ''), 0
            ),
            'loot_count': self.loot_by_host.get(ip, 0),
            'evidence_count': self.evidence_by_host.get(ip, 0),
            'task_counts': counts,
            'task_total': sum(counts.values()),
            'live': bool(live),
        }

    @staticmethod
    def _metadata_services(metadata: Dict[str, Any], ip: str) -> List[Dict]:
        raw = metadata.get('services') or metadata.get('ports') or []
        result = []
        if isinstance(raw, dict):
            raw = [
                {'port': port, **(value if isinstance(value, dict)
                                  else {'service': value})}
                for port, value in raw.items()
            ]
        if not isinstance(raw, list):
            return result
        for entry in raw[:80]:
            if isinstance(entry, (str, int)):
                entry = {'port': entry}
            if not isinstance(entry, dict):
                continue
            port = _safe_int(entry.get('port'))
            if not port:
                continue
            result.append({
                'id': str(entry.get('id', f'meta-{ip}-{port}')),
                'host_ip': ip,
                'port': port,
                'protocol': str(entry.get('protocol', 'tcp')).lower(),
                'service': str(entry.get('service', entry.get('name', ''))),
                'version': str(entry.get('version', '')),
                'banner': _short(entry.get('banner', ''), 240),
                'state': str(entry.get('state', 'open')),
                'discovered': str(entry.get('discovered', '')),
            })
        return result


def _node(node_id: str, label: str, kind: str, **extra) -> Dict[str, Any]:
    node = {
        'id': node_id,
        'label': label,
        'type': kind,
        'weight': extra.pop('weight', 1.0),
        'detail': extra.pop('detail', {}),
        'meta': extra.pop('meta', {}),
    }
    node.update(extra)
    return node


def _edge(source: str, target: str, kind: str = 'link',
          label: str = '', weight: float = 1.0,
          **extra) -> Dict[str, Any]:
    edge = {
        'id': f'{source}->{target}:{kind}',
        'source': source,
        'target': target,
        'type': kind,
        'label': label,
        'weight': weight,
    }
    edge.update(extra)
    return edge


_TARGET_LINK_KEYS = (
    'connections', 'links', 'network_links', 'pivots', 'peers',
    'lateral_links', 'connected_to', 'pivot_to', 'parent_agent',
    'parent_id', 'via_agent', 'jump_host', 'pivot_from',
    'source_agent', 'relay_agent',
)

_TARGET_LINK_INBOUND = {
    'parent_agent', 'parent_id', 'via_agent', 'jump_host',
    'pivot_from', 'source_agent', 'relay_agent',
}


def _link_endpoint(entry) -> str:
    """Return the target identifier carried by a reported link entry."""
    if isinstance(entry, dict):
        text = ''
        for key in ('agent_id', 'target_id', 'target', 'peer', 'id',
                    'ip', 'hostname', 'host', 'to'):
            value = entry.get(key)
            if value:
                text = str(value).strip()
                break
    else:
        text = str(entry or '').strip()
    if not text:
        return ''
    if text.lower().startswith('target:'):
        text = text.split(':', 1)[1]
    if text.count(':') == 1 and not text.startswith('['):
        text = text.rsplit(':', 1)[0]
    return text


def _target_link_entries(target: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract only explicitly reported target-to-target links.

    The graph never infers adjacency from shared subnets. A connection is
    emitted only when target metadata carries a peer, parent, pivot, or link
    record that resolves to another known target.
    """
    metadata = dict(target.get('metadata') or {})
    nested = metadata.pop('metadata', None)
    if isinstance(nested, dict):
        merged = dict(nested)
        merged.update(metadata)
        metadata = merged
    entries: List[Dict[str, Any]] = []
    seen = set()

    def add(raw, key: str, direction: str):
        if isinstance(raw, (str, int, float)):
            raw = {'target': raw}
        if not isinstance(raw, dict):
            return
        endpoint = _link_endpoint(raw)
        if not endpoint:
            return
        kind = str(
            raw.get('kind') or raw.get('relationship')
            or raw.get('type') or key
        ).replace('_', ' ').strip()
        label = str(raw.get('label') or kind or 'observed link')
        signature = (endpoint.lower(), label.lower())
        if signature in seen:
            return
        seen.add(signature)
        entries.append({
            'endpoint': endpoint,
            'kind': kind or 'connection',
            'label': label,
            'direction': direction,
            'confidence': str(raw.get('confidence') or 'reported').lower(),
            'evidence': key,
        })

    for key in _TARGET_LINK_KEYS:
        if key not in metadata:
            continue
        raw = metadata.get(key)
        if raw in (None, '', [], {}):
            continue
        direction = 'in' if key in _TARGET_LINK_INBOUND else 'out'
        if isinstance(raw, dict):
            if _link_endpoint(raw):
                add(raw, key, direction)
            else:
                for endpoint, detail in raw.items():
                    entry = dict(detail) if isinstance(detail, dict) else {
                        'label': str(detail)
                    }
                    entry.setdefault('target', endpoint)
                    add(entry, key, direction)
        elif isinstance(raw, (list, tuple, set)):
            for item in raw:
                add(item, key, direction)
        else:
            add(raw, key, direction)
    return entries


def _add_target_links(nodes, edges, targets) -> None:
    """Add target-to-target edges backed by reported connection metadata."""
    lookup = {}
    for candidate in targets:
        metadata = candidate.get('metadata') or {}
        keys = (
            candidate.get('id'), candidate.get('hostname'),
            candidate.get('ip'), metadata.get('external_id'),
            metadata.get('agent_id'),
        )
        for key in keys:
            text = str(key or '').strip().lower()
            if text and text not in lookup:
                lookup[text] = candidate['id']

    seen = set()
    for candidate in targets:
        source_id = candidate['id']
        source = f'target:{source_id}'
        if source not in nodes:
            continue
        for entry in _target_link_entries(candidate):
            peer_id = lookup.get(entry['endpoint'].strip().lower())
            if not peer_id or peer_id == source_id:
                continue
            peer = f'target:{peer_id}'
            if peer not in nodes:
                continue
            if entry['direction'] == 'in':
                left, right = peer, source
            else:
                left, right = source, peer
            signature = tuple(sorted((left, right)))
            if signature in seen:
                continue
            seen.add(signature)
            edges.append(_edge(
                left, right, 'connection', entry['label'], 1.6,
                relationship=entry['kind'],
                confidence=entry['confidence'],
                evidence=entry['evidence'],
            ))
            for node_id in (left, right):
                meta = nodes[node_id].setdefault('meta', {})
                meta['connection_count'] = int(
                    meta.get('connection_count', 0)
                ) + 1


def _add_target_nodes(nodes, edges, target, include_agent_edge=True,
                      compact=False):
    tid = target['id']
    root = f'target:{tid}'
    ip = target.get('ip') or ''
    services = target.get('services') or []
    findings = target.get('findings') or []
    meta = target.get('metadata') or {}
    session = target.get('session') or {}
    highest = max(
        (str(f.get('severity', 'info')).lower() for f in findings),
        key=lambda sev: SEVERITY_WEIGHT.get(sev, 0),
        default='info',
    )
    target_label = target.get('hostname') or ip or tid
    target_detail = {
        'Agent ID': tid,
        'Hostname': target.get('hostname') or 'unknown',
        'IP address': ip or 'unknown',
        'Target type': target.get('target_type') or 'unknown',
        'Operating system': ' '.join(filter(None, [
            target.get('os_type', 'unknown'), target.get('os_version', '')
        ])),
        'Architecture': target.get('arch') or 'unknown',
        'User': target.get('username') or 'unknown',
        'Integrity': target.get('integrity') or 'unknown',
        'Status': target.get('status') or 'unknown',
        'Connection port': target.get('connection_port') or 'unknown',
        'Session': target.get('session_id') or 'none',
        'Beacons': target.get('beacon_count', 0),
        'First seen': target.get('first_seen') or 'unknown',
        'Last seen': target.get('last_seen') or 'unknown',
        'Services': len(services),
        'Credentials': target.get('credential_count', 0),
        'Findings': len(findings),
        'Loot items': target.get('loot_count', 0),
        'Evidence': target.get('evidence_count', 0),
        'Tasks': target.get('task_total', 0),
        'Tags': ', '.join(target.get('tags') or []) or 'none',
    }
    for key, value in (target.get('host') or {}).items():
        if key in ('tags', 'notes', 'service_ids', 'session_ids', 'id'):
            continue
        target_detail[f'Host {key}'] = value
    open_services = sum(
        1 for service in services
        if str(service.get('state') or 'open').lower() == 'open'
    )
    target_node = _node(
        root, target_label, 'target', weight=4.0,
        subtitle=ip or target.get('target_type') or 'target',
        severity=highest, status=target.get('status', 'unknown'),
        detail=target_detail,
        meta={'agent_id': tid, 'ip': ip,
              'target_type': target.get('target_type', 'unknown'),
              'service_count': len(services),
              'open_service_count': open_services,
              'connection_count': 0,
              'os_type': target.get('os_type', 'unknown')},
    )
    nodes[root] = target_node

    if compact:
        for service in services[:80]:
            port = service.get('port')
            protocol = service.get('protocol', 'tcp') or 'tcp'
            sid = f'svc:{ip or tid}:{protocol}:{port}'
            version = service.get('version') or ''
            service_name = service.get('service') or 'unknown service'
            if version:
                service_name = f'{service_name} {version}'
            nodes.setdefault(sid, _node(
                sid, f'{port}/{protocol}', 'service', weight=1.2,
                subtitle=service_name,
                parent=root,
                detail={
                    'Port': port,
                    'Protocol': protocol,
                    'Service': service_name,
                    'State': service.get('state', 'open'),
                    'Banner': service.get('banner', '') or 'none',
                    'Discovered': service.get('discovered', '') or 'unknown',
                },
                meta={'agent_id': tid, 'port': port,
                      'protocol': protocol,
                      'state': service.get('state', 'open')},
            ))
            edges.append(_edge(root, sid, 'service', protocol, 0.75))
        return

    if include_agent_edge:
        nodes.setdefault('core:nexshell', _node(
            'core:nexshell', 'NexShell', 'core',
            weight=5.0,
            detail={'Role': 'Operator control plane',
                    'Version': '3.0.0',
                    'Targets': 'all visible targets'},
            meta={'kind': 'operator'},
        ))
        edges.append(_edge('core:nexshell', root, 'channel',
                           'control channel', 2.0))

    def add_child(node_id, label, kind, edge_kind='contains', weight=1.0,
                  detail=None, meta=None, severity=None):
        nodes.setdefault(node_id, _node(
            node_id, label, kind, weight=weight, detail=detail or {},
            meta=meta or {}, severity=severity,
        ))
        edges.append(_edge(root, node_id, edge_kind, '', weight))

    os_label = ' '.join(filter(None, [
        target.get('os_type', 'unknown').title(),
        target.get('os_version', ''),
    ]))
    add_child(f'{root}:os', os_label, 'identity', 'profile', 1.8,
              {'OS': target.get('os_type', 'unknown'),
               'Version': target.get('os_version') or 'unknown',
               'Architecture': target.get('arch') or 'unknown'})
    add_child(f'{root}:user', target.get('username') or 'unknown user',
              'identity', 'identity', 1.5,
              {'User': target.get('username') or 'unknown',
               'Integrity': target.get('integrity', 'unknown')})
    add_child(f'{root}:type', target.get('target_type') or 'unknown target',
              'profile', 'profile', 1.6,
              {'Target type': target.get('target_type', 'unknown'),
               'Status': target.get('status', 'unknown')})
    add_child(f'{root}:integrity', target.get('integrity', 'unknown'),
              'access', 'access', 1.3,
              {'Integrity': target.get('integrity', 'unknown'),
               'Root/system': 'yes' if target.get('integrity') in
               ('system', 'high') else 'no'})
    if (target.get('connection_port') or target.get('connection_source')
            or target.get('session_id') or session.get('shell_type')):
        add_child(
            f'{root}:connection',
            (f'port {target["connection_port"]}'
             if target.get('connection_port') else 'connection port active'),
            'connection', 'connection', 1.8,
            {'Connection port': target.get('connection_port') or 'unknown',
             'Source': target.get('connection_source') or 'not reported',
             'Session': target.get('session_id') or 'none',
             'Shell': session.get('shell_type') or 'unknown'},
        )
    add_child(f'{root}:agent', target.get('status', 'unknown'), 'agent',
              'telemetry', 1.2,
              {'Status': target.get('status', 'unknown'),
               'Beacons': target.get('beacon_count', 0),
               'Last seen': target.get('last_seen') or 'unknown'})

    if ip:
        ip_node = f'ip:{ip}'
        nodes.setdefault(ip_node, _node(
            ip_node, ip, 'network', weight=2.2,
            detail={'IP address': ip,
                    'Hostname': target.get('hostname') or 'unknown',
                    'Services': len(services)},
            meta={'ip': ip},
        ))
        edges.append(_edge(root, ip_node, 'network', 'address', 2.0))

    for service in services[:80]:
        port = service.get('port')
        protocol = service.get('protocol', 'tcp') or 'tcp'
        sid = f'svc:{ip or tid}:{protocol}:{port}'
        label = f'{port}/{protocol}'
        version = service.get('version') or ''
        service_name = service.get('service') or 'unknown service'
        if version:
            service_name = f'{service_name} {version}'
        service_detail = {
            'Port': port,
            'Protocol': protocol,
            'Service': service_name,
            'State': service.get('state', 'open'),
            'Banner': service.get('banner', '') or 'none',
            'Discovered': service.get('discovered', '') or 'unknown',
        }
        nodes.setdefault(sid, _node(
            sid, label, 'service', weight=1.2,
            subtitle=service_name,
            parent=root,
            detail=service_detail,
            meta={'agent_id': tid, 'port': port,
                  'protocol': protocol,
                  'state': service.get('state', 'open')},
        ))
        edges.append(_edge(ip_node if ip else root, sid, 'service',
                           protocol, 0.75))
        if ip:
            edges.append(_edge(f'{root}:os', sid, 'surface',
                               'exposed', 0.25))

    if target.get('task_total'):
        counts = target.get('task_counts') or {}
        pending = sum(v for k, v in counts.items()
                      if k in ('pending', 'sent', 'running'))
        add_child(f'{root}:tasks', f'{target["task_total"]} tasks',
                  'task', 'workload', 1.1,
                  {str(k).title(): v for k, v in counts.items()} or
                  {'Tasks': target['task_total']},
                  meta={'pending': pending, 'total': target['task_total']})
    if target.get('credential_count'):
        add_child(f'{root}:creds',
                  f'{target["credential_count"]} credentials',
                  'credential', 'intel', 1.3,
                  {'Credentials': target['credential_count'],
                   'Vault': 'encrypted'})

    by_severity = {}
    for finding in findings:
        sev = str(finding.get('severity', 'info')).lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1
    for sev, count in sorted(
        by_severity.items(),
        key=lambda item: SEVERITY_WEIGHT.get(item[0], 0),
        reverse=True,
    ):
        add_child(f'{root}:finding:{sev}', f'{count} {sev}',
                  'risk', 'finding', 1.0,
                  {'Severity': sev, 'Findings': count},
                  severity=sev)
        if target.get('username'):
            edges.append(_edge(f'{root}:user',
                               f'{root}:finding:{sev}',
                               'impact', 'affected', 0.2))

    for index, tag in enumerate((target.get('tags') or [])[:12]):
        tag_id = f'{root}:tag:{index}'
        add_child(tag_id, str(tag), 'tag', 'tag', 0.6,
                  {'Tag': str(tag)})

    excluded = {
        'session_id', 'external_id', 'agent_id', 'hostname', 'ip', 'user',
        'os', 'os_version', 'arch', 'integrity', 'tags', 'services', 'ports',
        'connection_port', 'remote_port', 'session_port', 'port',
        'target_type', 'host_type', 'role', 'task_result', 'sleep',
        'jitter', 'sleep_sec', 'jitter_pct',
    }
    extra_keys = [
        key for key in meta.keys()
        if key not in excluded and not str(key).startswith('_')
    ][:10]
    for index, key in enumerate(extra_keys):
        value = meta[key]
        node_id = f'{root}:meta:{index}'
        label = _short(f'{key}: {value}', 56)
        add_child(node_id, label, 'meta', 'attribute', 0.5,
                  {'Attribute': str(key), 'Value': str(value)})


def _assemble(nodes: Dict[str, Dict], edges: List[Dict],
              scope: str, target_id: Optional[str] = None,
              target: Optional[Dict] = None) -> Dict[str, Any]:
    deduped = {}
    for edge in edges:
        if edge['source'] in nodes and edge['target'] in nodes:
            deduped[edge['id']] = edge
    edge_list = list(deduped.values())
    node_list = list(nodes.values())
    by_type = {}
    for node in node_list:
        by_type[node['type']] = by_type.get(node['type'], 0) + 1
    edge_types = {}
    for edge in edge_list:
        edge_types[edge['type']] = edge_types.get(edge['type'], 0) + 1
    return {
        'generated_at': _iso_now(),
        'scope': scope,
        'target_id': target_id,
        'target': target,
        'nodes': node_list,
        'edges': edge_list,
        'stats': {
            'nodes': len(node_list),
            'edges': len(edge_list),
            'targets': by_type.get('target', 0),
            'services': by_type.get('service', 0),
            'connections': edge_types.get('connection', 0),
            'types': by_type,
            'edge_types': edge_types,
        },
    }


@router.get('/summary')
def dashboard_summary(request: Request):
    app = request.app
    db = _db(app)
    snapshot = DashboardSnapshot(app)
    targets = snapshot.targets()
    os_counts = {}
    status_counts = {}
    for target in targets:
        os_counts[target['os_type']] = os_counts.get(
            target['os_type'], 0) + 1
        status_counts[target['status']] = status_counts.get(
            target['status'], 0) + 1
    services = []
    seen_services = set()
    for target in targets:
        for service in target.get('services') or []:
            key = (
                service.get('host_ip') or target.get('ip') or '',
                service.get('port'),
                service.get('protocol') or 'tcp',
            )
            if key in seen_services:
                continue
            seen_services.add(key)
            services.append(service)
    for host_ip, rows in snapshot.services_by_host.items():
        for service in rows:
            key = (host_ip, service.get('port'),
                   service.get('protocol') or 'tcp')
            if key in seen_services:
                continue
            seen_services.add(key)
            services.append(service)
    findings = []
    for rows in snapshot.findings_by_host.values():
        findings.extend(rows)
    severity_counts = {}
    for finding in findings:
        severity = str(finding.get('severity', 'info')).lower()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    task_counts = {}
    for counts in snapshot.task_counts.values():
        for status, count in counts.items():
            task_counts[status] = task_counts.get(status, 0) + count
    credential_counts = {
        row['cred_type']: row['n'] for row in _fetchall(
            db,
            "SELECT cred_type, COUNT(*) AS n FROM c2_credentials "
            "GROUP BY cred_type",
        )
    }
    credential_total = sum(credential_counts.values())
    events = _events(db, limit=40)
    activity = _activity(db, hours=24)
    operation = {}
    try:
        operations = db.list_operations() if db is not None else []
        operation = next(
            (item for item in operations
             if item.get('status') == 'active'),
            operations[0] if operations else {},
        )
    except Exception:
        operation = {}
    host_ips = {
        target.get('ip') for target in targets if target.get('ip')
    }
    host_ips.update(snapshot.hosts)
    in_scope = sum(
        1 for ip in host_ips
        if snapshot.hosts.get(ip, {}).get('in_scope', 1)
    )
    return {
        'generated_at': _iso_now(),
        'version': '3.0.0',
        'targets': {
            'total': len(targets),
            'active': status_counts.get('active', 0),
            'sleeping': status_counts.get('sleeping', 0),
            'dead': status_counts.get('dead', 0),
            'by_os': os_counts,
            'by_status': status_counts,
        },
        'tasks': {
            'total': sum(task_counts.values()),
            'by_status': task_counts,
        },
        'credentials': {
            'total': credential_total,
            'by_type': credential_counts,
        },
        'findings': {
            'total': len(findings),
            'by_severity': severity_counts,
        },
        'services': {
            'total': len(services),
            'open': sum(1 for service in services
                        if service.get('state', 'open') == 'open'),
        },
        'hosts': {
            'total': len(host_ips),
            'in_scope': in_scope,
        },
        'events': {
            'recent': events[:20],
            'total_recent': len(events),
        },
        'activity': activity,
        'operation': {
            'name': operation.get('name', ''),
            'client': operation.get('client', ''),
            'status': operation.get('status', ''),
            'objectives': operation.get('objectives', []),
        },
    }


@router.get('/targets')
def dashboard_targets(request: Request, limit: int = Query(250, ge=1, le=500)):
    snapshot = DashboardSnapshot(request.app)
    targets = snapshot.targets(limit=limit)
    return {'total': len(targets), 'targets': targets}


@router.get('/targets/{agent_id}')
def dashboard_target(agent_id: str, request: Request):
    snapshot = DashboardSnapshot(request.app)
    target = snapshot.target(agent_id)
    if not target:
        raise HTTPException(404, f"Target '{agent_id}' not found")
    db = _db(request.app)
    target = dict(target)
    ip = target.get('ip') or ''

    target['recent_tasks'] = _fetchall(
        db,
        "SELECT id, task_type, command, status, priority, operator, "
        "created_at, finished_at FROM c2_tasks WHERE agent_id=? "
        "ORDER BY created_at DESC LIMIT 25",
        (agent_id,),
    )

    # Everything a scan or plugin produced for this host, so the diamond view
    # shows the full picture instead of only counts. Secrets are masked: the
    # dossier is readable by any authenticated operator.
    target['credentials'] = [
        {
            'id': row.get('id', ''),
            'cred_type': row.get('cred_type', ''),
            'username': row.get('username', ''),
            'domain': row.get('domain', ''),
            'source': row.get('source', ''),
            'verified': bool(row.get('verified')),
            'secret': '***' if row.get('secret_enc') else '',
        }
        for row in _fetchall(
            db,
            "SELECT id, cred_type, username, domain, source, verified, "
            "secret_enc FROM c2_credentials WHERE agent_id=? "
            "ORDER BY rowid DESC LIMIT 50",
            (agent_id,),
        )
    ]
    target['task_summary'] = dict(target.get('task_counts') or {})

    if ip:
        target['loot'] = _fetchall(
            db,
            "SELECT id, category, source, confidence, ts, "
            "substr(data, 1, 160) AS preview FROM loot WHERE host=? "
            "ORDER BY ts DESC LIMIT 50",
            (ip,),
        )
        target['evidence'] = _fetchall(
            db,
            "SELECT id, type, sha256, filename, note, operator, ts "
            "FROM evidence WHERE host=? ORDER BY ts DESC LIMIT 50",
            (ip,),
        )
    else:
        target['loot'] = []
        target['evidence'] = []
    return target


@router.get('/targets/{agent_id}/graph')
def target_graph(agent_id: str, request: Request):
    snapshot = DashboardSnapshot(request.app)
    target = snapshot.target(agent_id)
    if not target:
        raise HTTPException(404, f"Target '{agent_id}' not found")
    nodes = {}
    edges = []
    _add_target_nodes(nodes, edges, target, include_agent_edge=False)
    return _assemble(nodes, edges, 'target', agent_id, target)


@router.get('/attack-path')
def attack_path(request: Request,
                goal: str = Query('domain_admin'),
                start: Optional[str] = None,
                max_targets: int = Query(250, ge=1, le=500)):
    """Cheapest route from the current foothold to a stated objective.

    Backed by :mod:`c2.attackpath` — every hop carries the evidence that
    justified it, so the suggestion can be reviewed rather than trusted.
    """
    from c2 import attackpath

    snapshot = DashboardSnapshot(request.app)
    targets = snapshot.targets(limit=max_targets)
    try:
        result = attackpath.resolve(targets, start=start, goal=goal)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    result['available_goals'] = attackpath.GOALS
    result['targets_considered'] = len(targets)
    return result


@router.get('/attack-path/summary')
def attack_path_summary(request: Request,
                        max_targets: int = Query(250, ge=1, le=500)):
    """How far each objective is from the best current foothold."""
    from c2 import attackpath

    snapshot = DashboardSnapshot(request.app)
    return attackpath.summary(snapshot.targets(limit=max_targets))


def _group_payload(targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Directory-group descriptors for the graph (folder families)."""
    buckets: Dict[str, Dict[str, Any]] = {}
    for target in targets:
        key = target.get('group') or 'uncategorised'
        bucket = buckets.setdefault(key, {
            'id': key,
            'label': target.get('group_label') or key,
            'path': target.get('group_path') or key,
            'members': [],
            'platform': str(target.get('os_type') or 'unknown').lower(),
        })
        bucket['members'].append(target['id'])

    groups = sorted(buckets.values(), key=lambda item: (-len(item['members']),
                                                       item['path']))
    for order, group in enumerate(groups):
        group['order'] = order
        group['count'] = len(group['members'])
        group['root'] = group['path']
    return groups


@router.get('/graph')
def overview_graph(request: Request,
                   target_id: Optional[str] = None,
                   max_targets: int = Query(24, ge=1, le=80)):
    if target_id:
        return target_graph(target_id, request)
    snapshot = DashboardSnapshot(request.app)
    targets = snapshot.targets(limit=max_targets)
    nodes = {}
    edges = []
    for target in targets:
        _add_target_nodes(nodes, edges, target, compact=True)
    _add_target_links(nodes, edges, targets)
    result = _assemble(nodes, edges, 'overview')
    result['groups'] = _group_payload(targets)
    result['targets'] = [
        {
            'id': target['id'],
            'hostname': target['hostname'],
            'ip': target['ip'],
            'os_type': target['os_type'],
            'status': target['status'],
            'target_type': target['target_type'],
            'group': target.get('group', ''),
            'group_path': target.get('group_path', ''),
            'group_label': target.get('group_label', ''),
            'connection_port': target['connection_port'],
            'services': len(target['services']),
            'credentials': target['credential_count'],
            'findings': len(target['findings']),
            'connections': len(_target_link_entries(target)),
        }
        for target in targets
    ]
    return result


@router.get('/events')
def dashboard_events(request: Request,
                     limit: int = Query(100, ge=1, le=500),
                     severity: Optional[str] = None):
    events = _events(_db(request.app), limit=limit, severity=severity)
    return {'total': len(events), 'events': events}


def _events(db, limit: int = 100,
            severity: Optional[str] = None) -> List[Dict[str, Any]]:
    query = "SELECT * FROM c2_events"
    params: List[Any] = []
    if severity:
        query += " WHERE severity=?"
        params.append(severity.lower())
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    events = []
    for row in _fetchall(db, query, tuple(params)):
        data = _json_value(row.get('data'), {})
        if not isinstance(data, dict):
            data = {'value': data}
        events.append({
            'id': row.get('id'),
            'type': row.get('event_type', ''),
            'source': row.get('source', ''),
            'agent_id': row.get('agent_id', ''),
            'operator': row.get('operator', ''),
            'severity': str(row.get('severity', 'info')).lower(),
            'message': row.get('message', ''),
            'data': data,
            'ts': row.get('ts', ''),
        })
    return events


def _activity(db, hours: int = 24) -> List[Dict[str, Any]]:
    now = utcnow().replace(minute=0, second=0, microsecond=0)
    buckets = {
        (now - timedelta(hours=offset)).strftime('%Y-%m-%dT%H'): 0
        for offset in range(hours - 1, -1, -1)
    }
    rows = _fetchall(
        db,
        "SELECT ts FROM c2_events WHERE ts >= datetime('now', ?)",
        (f'-{hours} hours',),
    )
    for row in rows:
        stamp = str(row.get('ts', '')).replace(' ', 'T')[:13]
        if stamp in buckets:
            buckets[stamp] += 1
    return [{'hour': hour, 'events': count}
            for hour, count in sorted(buckets.items())]

