#!/usr/bin/env python3
"""
NexShell - Decision Engine  (core/decision.py)
Explainable, deterministic next-action ranking for an engagement.

The engine consumes a normalized context (sessions, hosts, services,
findings, credentials, loot, objectives) and returns ranked actions with
scores, reasons, evidence, risk, effort, and executable commands.

Usage:
    from core.decision import DecisionEngine

    report = DecisionEngine().evaluate(context, limit=5, goal="domain_admin")
    for decision in report.decisions:
        print(decision.rank, decision.score, decision.command)
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

logger = logging.getLogger('nexshell.decision')

ENGINE_VERSION = 'nexshell-decision/1.0'

RISK_ORDER = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
RISK_PENALTY = {'low': 0.0, 'medium': 4.0, 'high': 9.0, 'critical': 15.0}
SEVERITY_WEIGHT = {
    'critical': 1.0,
    'high': 0.8,
    'medium': 0.55,
    'low': 0.3,
    'info': 0.1,
}
GOALS = {
    'discovery',
    'privilege',
    'credentials',
    'lateral',
    'domain_admin',
    'persistence',
    'data',
    'cloud',
    'reliability',
}
PORT_SERVICE = {
    21: 'ftp',
    22: 'ssh',
    23: 'telnet',
    53: 'dns',
    80: 'http',
    88: 'kerberos',
    135: 'msrpc',
    139: 'netbios',
    389: 'ldap',
    443: 'https',
    445: 'smb',
    636: 'ldaps',
    1433: 'mssql',
    1521: 'oracle',
    2049: 'nfs',
    2375: 'docker',
    2376: 'docker',
    3306: 'mysql',
    3389: 'rdp',
    5432: 'postgres',
    5900: 'vnc',
    5985: 'winrm',
    5986: 'winrm',
    6379: 'redis',
    6443: 'k8s-api',
    8080: 'http-alt',
    8443: 'https-alt',
    9200: 'elasticsearch',
    10250: 'kubelet',
    27017: 'mongodb',
}
PRIVILEGED_USERS = {
    'root',
    'system',
    'nt authority\\system',
    'administrator',
    'admin',
    'local system',
}
SHELL_QUALITY = {
    'pty': 3,
    'interactive': 2,
    'basic': 1,
    'dumb': 0,
    'unknown': 0,
}


def _as_dict(item: Any) -> Dict[str, Any]:
    if isinstance(item, dict):
        return dict(item)
    if hasattr(item, 'to_dict') and callable(item.to_dict):
        try:
            return dict(item.to_dict())
        except Exception:
            return {}
    if hasattr(item, '__dict__'):
        return dict(vars(item))
    return {}


def _get(item: Any, *keys: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        for key in keys:
            if key in item and item[key] is not None:
                return item[key]
        return default
    for key in keys:
        value = getattr(item, key, None)
        if value is not None:
            return value
    return default


def _items(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, dict):
        return list(value.values())
    if isinstance(value, (str, bytes, bytearray)):
        return []
    try:
        return list(value)
    except TypeError:
        return []


def _text(value: Any, default: str = '') -> str:
    if value is None:
        return default
    return str(value).strip()


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ('1', 'true', 'yes', 'y', 'on', 'root',
                                         'admin', 'system', 'administrator',
                                         'privileged')
    return False


def _normalize_sessions(raw: Any) -> List[Dict[str, Any]]:
    sessions = []
    for item in _items(raw):
        data = _as_dict(item)
        host = _text(_get(data, 'host', 'ip', 'host_ip', 'target', 'ip_address'))
        if not host:
            continue
        user = _text(_get(data, 'user', 'username'))
        os_name = _text(_get(data, 'os', 'platform', 'os_type'), 'Unknown')
        shell = _text(_get(data, 'shell_type', 'shell', 'type'), 'unknown').lower()
        privileged = _bool(_get(data, 'is_root', 'root', 'privileged', 'admin',
                                'integrity'))
        if user.lower() in PRIVILEGED_USERS:
            privileged = True
        sessions.append({
            'id': _get(data, 'id', 'session_id', default=0),
            'host': host,
            'os': os_name,
            'os_lower': os_name.lower(),
            'user': user,
            'is_root': privileged,
            'shell_type': shell,
            'shell_quality': SHELL_QUALITY.get(shell, 0),
            'tag': _text(_get(data, 'tag', 'tags')),
            'notes': _text(_get(data, 'notes')),
        })
    return sessions


def _normalize_services(raw: Any) -> List[Dict[str, Any]]:
    result = []
    seen = set()
    for item in _items(raw):
        data = _as_dict(item)
        host = _text(_get(data, 'host_ip', 'host', 'ip', 'target'))
        if not host:
            continue
        try:
            port = int(_get(data, 'port', default=0) or 0)
        except (TypeError, ValueError):
            port = 0
        protocol = _text(_get(data, 'protocol'), 'tcp').lower()
        service = _text(_get(data, 'service', 'name')).lower()
        if not service:
            service = PORT_SERVICE.get(port, '')
        key = (host, port, protocol)
        if key in seen:
            continue
        seen.add(key)
        result.append({
            'host': host,
            'port': port,
            'protocol': protocol,
            'service': service,
            'version': _text(_get(data, 'version', 'product')),
            'banner': _text(_get(data, 'banner'))[:500],
            'state': _text(_get(data, 'state'), 'open').lower(),
        })
    return result


def _normalize_hosts(raw: Any) -> List[Dict[str, Any]]:
    result = []
    seen = set()
    for item in _items(raw):
        data = _as_dict(item)
        ip = _text(_get(data, 'ip', 'host', 'host_ip'))
        if not ip or ip in seen:
            continue
        seen.add(ip)
        tags = _get(data, 'tags', default=[])
        if isinstance(tags, str):
            tags = [tags]
        result.append({
            'ip': ip,
            'hostname': _text(_get(data, 'hostname', 'name')),
            'os': _text(_get(data, 'os', 'platform'), 'Unknown'),
            'domain': _text(_get(data, 'domain', 'realm')),
            'tags': [str(tag).lower() for tag in _items(tags)],
            'risk': _text(_get(data, 'risk'), 'unknown').lower(),
        })
    return result


def _normalize_findings(raw: Any) -> List[Dict[str, Any]]:
    result = []
    for item in _items(raw):
        data = _as_dict(item)
        status = _text(_get(data, 'status'), 'open').lower()
        if status in ('fixed', 'false_positive', 'closed', 'resolved'):
            continue
        result.append({
            'title': _text(_get(data, 'title', 'name')),
            'description': _text(_get(data, 'description'))[:1000],
            'severity': _text(_get(data, 'severity'), 'info').lower(),
            'host': _text(_get(data, 'host', 'host_ip', 'ip')),
            'mitre_id': _text(_get(data, 'mitre_id', 'mitre')),
            'recommendation': _text(_get(data, 'recommendation'))[:500],
            'source': _text(_get(data, 'source')),
        })
    return result


def _normalize_credentials(raw: Any) -> List[Dict[str, Any]]:
    result = []
    for item in _items(raw):
        data = _as_dict(item)
        cred_type = _text(_get(data, 'type', 'cred_type')).lower()
        if not cred_type:
            if _get(data, 'password'):
                cred_type = 'plaintext'
            elif _get(data, 'hash', 'hash_'):
                cred_type = 'hash'
            elif _get(data, 'key', 'key_data'):
                cred_type = 'key'
            elif _get(data, 'token'):
                cred_type = 'token'
            else:
                cred_type = 'unknown'
        result.append({
            'host': _text(_get(data, 'host_ip', 'host', 'ip')),
            'username': _text(_get(data, 'username', 'user')),
            'domain': _text(_get(data, 'domain', 'realm')),
            'service': _text(_get(data, 'service')).lower(),
            'type': cred_type,
            'cracked': _bool(_get(data, 'cracked')),
        })
    return result


def _normalize_loot(raw: Any) -> List[Dict[str, Any]]:
    result = []
    for item in _items(raw):
        data = _as_dict(item)
        preview = _text(_get(data, 'data', 'preview', 'value'))[:1000]
        result.append({
            'host': _text(_get(data, 'host', 'host_ip')),
            'category': _text(_get(data, 'category'), 'custom').lower(),
            'source': _text(_get(data, 'source')),
            'preview': preview,
            'confidence': _text(_get(data, 'confidence'), 'high').lower(),
        })
    return result


def normalize_context(context: Optional[Any]) -> Dict[str, Any]:
    raw = _as_dict(context)
    sessions = _normalize_sessions(raw.get('sessions', []))
    services = _normalize_services(raw.get('services', []))
    hosts = _normalize_hosts(raw.get('hosts', []))
    findings = _normalize_findings(raw.get('findings', []))
    credentials = _normalize_credentials(raw.get('credentials', raw.get('creds', [])))
    loot = _normalize_loot(raw.get('loot', []))

    objectives = raw.get('objectives', raw.get('goals', []))
    if isinstance(objectives, str):
        objectives = [objectives]
    objectives = [str(goal).strip().lower() for goal in _items(objectives)
                  if str(goal).strip()]

    completed_actions = {str(value).strip().lower()
                         for value in _items(raw.get('completed_actions', []))}
    completed_plugins = {str(value).strip().lower()
                         for value in _items(raw.get('completed_plugins', []))}
    completed_commands = {str(value).strip().lower()
                          for value in _items(raw.get('completed_commands', []))}
    available_plugins = raw.get('available_plugins')
    if available_plugins is not None:
        available_plugins = {str(value).strip().lower()
                             for value in _items(available_plugins)}

    service_hosts = {svc['host'] for svc in services}
    host_ips = {host['ip'] for host in hosts}
    session_hosts = {session['host'] for session in sessions}
    finding_hosts = {finding['host'] for finding in findings if finding['host']}
    cred_hosts = {cred['host'] for cred in credentials if cred['host']}
    all_hosts = sorted(host_ips | service_hosts | session_hosts |
                       finding_hosts | cred_hosts)

    return {
        'sessions': sessions,
        'services': services,
        'hosts': hosts,
        'findings': findings,
        'credentials': credentials,
        'loot': loot,
        'objectives': objectives,
        'completed_actions': completed_actions,
        'completed_plugins': completed_plugins,
        'completed_commands': completed_commands,
        'available_plugins': available_plugins,
        'host_ips': all_hosts,
        'context_summary': {
            'sessions': len(sessions),
            'hosts': len(all_hosts),
            'services': len(services),
            'findings': len(findings),
            'credentials': len(credentials),
            'loot': len(loot),
            'privileged_sessions': sum(1 for session in sessions
                                       if session['is_root']),
        },
    }


@dataclass(frozen=True)
class Action:
    key: str
    title: str
    category: str
    impact: int
    confidence: float
    risk: str = 'low'
    effort: int = 3
    plugin: str = ''
    builtin: str = ''
    args: Tuple[str, ...] = ()
    target: str = ''
    rationale: Tuple[str, ...] = ()
    evidence: Tuple[str, ...] = ()
    goals: Tuple[str, ...] = ()
    mitre_id: str = ''

    @property
    def command(self) -> str:
        if self.plugin:
            pieces = ['plugins', 'run', self.plugin]
            pieces.extend(self.args)
            return ' '.join(pieces)
        return self.builtin or self.title

    def to_dict(self) -> Dict[str, Any]:
        return {
            'key': self.key,
            'title': self.title,
            'category': self.category,
            'command': self.command,
            'plugin': self.plugin,
            'args': list(self.args),
            'target': self.target,
            'impact': self.impact,
            'confidence': round(self.confidence, 3),
            'risk': self.risk,
            'effort': self.effort,
            'goals': list(self.goals),
            'rationale': list(self.rationale),
            'evidence': list(self.evidence),
            'mitre_id': self.mitre_id,
        }


@dataclass(frozen=True)
class Decision:
    rank: int
    score: float
    action: Action
    goal_match: bool
    reasons: Tuple[str, ...]
    score_breakdown: Dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        payload = self.action.to_dict()
        payload.update({
            'rank': self.rank,
            'score': round(self.score, 2),
            'goal_match': self.goal_match,
            'reasons': list(self.reasons),
            'score_breakdown': {
                key: round(value, 2)
                for key, value in self.score_breakdown.items()
            },
        })
        return payload


@dataclass(frozen=True)
class DecisionReport:
    decisions: Tuple[Decision, ...]
    suppressed: int
    context: Dict[str, Any]
    filters: Dict[str, Any]
    generated_at: str
    engine: str = ENGINE_VERSION
    cache_hit: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            'engine': self.engine,
            'generated_at': self.generated_at,
            'cache_hit': self.cache_hit,
            'filters': dict(self.filters),
            'context': dict(self.context),
            'suppressed': self.suppressed,
            'decisions': [decision.to_dict() for decision in self.decisions],
        }


class DecisionEngine:
    """Deterministic, explainable action ranker."""

    def __init__(self, cache_size: int = 64):
        self._cache: Dict[str, Tuple[float, DecisionReport]] = {}
        self._cache_size = max(0, int(cache_size))
        self._lock = threading.RLock()

    def evaluate(self, context: Optional[Any], limit: int = 10,
                 goal: Optional[str] = None, max_risk: Optional[str] = None,
                 include_completed: bool = False) -> DecisionReport:
        normalized = normalize_context(context)
        limit = max(1, min(int(limit or 10), 50))
        goal = goal.strip().lower() if goal else None
        max_risk = max_risk.strip().lower() if max_risk else None
        if max_risk and max_risk not in RISK_ORDER:
            raise ValueError(f"max_risk must be one of {sorted(RISK_ORDER)}")
        if goal and goal not in GOALS:
            raise ValueError(f"goal must be one of {sorted(GOALS)}")

        cache_key = self._cache_key(normalized, limit, goal, max_risk,
                                    include_completed)
        cached = self._cache_get(cache_key)
        if cached is not None:
            return DecisionReport(
                decisions=cached.decisions,
                suppressed=cached.suppressed,
                context=cached.context,
                filters=cached.filters,
                generated_at=cached.generated_at,
                cache_hit=True,
            )

        actions = list(self._generate(normalized))
        suppressed = 0
        unique: Dict[str, Action] = {}
        for action in actions:
            if action.key in unique:
                suppressed += 1
                continue
            unique[action.key] = action

        if not include_completed:
            completed_actions = normalized['completed_actions']
            completed_plugins = normalized['completed_plugins']
            completed_commands = normalized['completed_commands']
            available_plugins = normalized['available_plugins']
            kept = {}
            for action in unique.values():
                if action.key.lower() in completed_actions:
                    suppressed += 1
                    continue
                if action.plugin and action.plugin.lower() in completed_plugins:
                    suppressed += 1
                    continue
                if action.command.lower() in completed_commands:
                    suppressed += 1
                    continue
                if (action.plugin and available_plugins is not None and
                        action.plugin.lower() not in available_plugins):
                    suppressed += 1
                    continue
                kept[action.key] = action
            unique = kept

        if max_risk:
            ceiling = RISK_ORDER[max_risk]
            kept = {}
            for action in unique.values():
                if RISK_ORDER.get(action.risk, 4) > ceiling:
                    suppressed += 1
                    continue
                kept[action.key] = action
            unique = kept

        ranked = []
        for action in unique.values():
            goal_match = bool(goal and goal in action.goals)
            score, breakdown = self._score(action, normalized, goal_match)
            reasons = self._reasons(action, normalized, goal, goal_match)
            ranked.append((score, action, goal_match, breakdown, reasons))

        ranked.sort(key=lambda item: (
            -item[0],
            -item[1].impact,
            -item[1].confidence,
            RISK_ORDER.get(item[1].risk, 4),
            item[1].effort,
            item[1].key,
        ))

        decisions = tuple(
            Decision(
                rank=index,
                score=score,
                action=action,
                goal_match=goal_match,
                reasons=reasons,
                score_breakdown=breakdown,
            )
            for index, (score, action, goal_match, breakdown, reasons)
            in enumerate(ranked[:limit], start=1)
        )
        if len(ranked) > limit:
            suppressed += len(ranked) - limit

        report = DecisionReport(
            decisions=decisions,
            suppressed=suppressed,
            context=dict(normalized['context_summary']),
            filters={
                'limit': limit,
                'goal': goal,
                'max_risk': max_risk,
                'include_completed': include_completed,
            },
            generated_at=datetime.now(timezone.utc).isoformat(),
        )
        self._cache_put(cache_key, report)
        return report

    def _cache_key(self, context: Dict[str, Any], limit: int,
                   goal: Optional[str], max_risk: Optional[str],
                   include_completed: bool) -> str:
        payload = {
            'sessions': context['sessions'],
            'services': context['services'],
            'hosts': context['hosts'],
            'findings': context['findings'],
            'credentials': context['credentials'],
            'loot': context['loot'],
            'objectives': context['objectives'],
            'completed_actions': sorted(context['completed_actions']),
            'completed_plugins': sorted(context['completed_plugins']),
            'completed_commands': sorted(context['completed_commands']),
            'available_plugins': (sorted(context['available_plugins'])
                                  if context['available_plugins'] is not None
                                  else None),
            'limit': limit,
            'goal': goal,
            'max_risk': max_risk,
            'include_completed': include_completed,
        }
        encoded = json.dumps(payload, sort_keys=True, default=str)
        return hashlib.sha256(encoded.encode('utf-8')).hexdigest()

    def _cache_get(self, key: str) -> Optional[DecisionReport]:
        if not self._cache_size:
            return None
        with self._lock:
            entry = self._cache.get(key)
            if not entry:
                return None
            expires, report = entry
            if expires < time.monotonic():
                self._cache.pop(key, None)
                return None
            return report

    def _cache_put(self, key: str, report: DecisionReport):
        if not self._cache_size:
            return
        with self._lock:
            if len(self._cache) >= self._cache_size:
                oldest = min(self._cache, key=lambda item: self._cache[item][0])
                self._cache.pop(oldest, None)
            self._cache[key] = (time.monotonic() + 30.0, report)

    def cache_info(self) -> Dict[str, int]:
        with self._lock:
            return {'entries': len(self._cache), 'max_size': self._cache_size}

    def _score(self, action: Action, context: Dict[str, Any],
               goal_match: bool) -> Tuple[float, Dict[str, float]]:
        impact = action.impact * 0.55
        confidence = action.confidence * 22.0
        risk = RISK_PENALTY.get(action.risk, 15.0)
        effort = max(0, action.effort - 1) * 1.5
        urgency = self._urgency(context)
        goal_bonus = 10.0 if goal_match else 0.0
        raw = impact + confidence + urgency + goal_bonus - risk - effort
        score = round(max(0.0, min(100.0, raw)), 2)
        return score, {
            'impact': impact,
            'confidence': confidence,
            'urgency': urgency,
            'goal_bonus': goal_bonus,
            'risk_penalty': -risk,
            'effort_penalty': -effort,
            'total': score,
        }

    def _urgency(self, context: Dict[str, Any]) -> float:
        findings = context['findings']
        critical = sum(1 for finding in findings
                       if finding['severity'] == 'critical')
        high = sum(1 for finding in findings
                   if finding['severity'] == 'high')
        privileged = sum(1 for session in context['sessions']
                         if session['is_root'])
        urgency = min(10.0, critical * 3.0 + high * 1.5 +
                      min(4.0, privileged * 2.0))
        return urgency

    def _reasons(self, action: Action, context: Dict[str, Any],
                 goal: Optional[str], goal_match: bool) -> Tuple[str, ...]:
        reasons = list(action.rationale)
        if goal_match:
            reasons.insert(0, f"Directly advances the requested goal '{goal}'.")
        if action.risk == 'critical':
            reasons.append("Critical-risk action: require explicit operator approval.")
        if action.evidence:
            reasons.append("Evidence: " + "; ".join(action.evidence))
        return tuple(reasons)

    def _generate(self, context: Dict[str, Any]) -> Iterable[Action]:
        actions: List[Action] = []
        seen = set()

        def add(action: Action):
            if action.key not in seen:
                seen.add(action.key)
                actions.append(action)

        self._session_actions(context, add)
        self._service_actions(context, add)
        self._credential_actions(context, add)
        self._finding_actions(context, add)
        self._objective_actions(context, add)
        self._global_actions(context, add)
        return actions

    def _add(self, add, name: str, title: str, category: str, target: str = '',
             impact: int = 50, confidence: float = 0.5, risk: str = 'low',
             effort: int = 3, plugin: str = '', builtin: str = '',
             args: Sequence[str] = (), rationale: Sequence[str] = (),
             evidence: Sequence[str] = (), goals: Sequence[str] = (),
             mitre_id: str = ''):
        if target and target in name:
            key = name
        elif target:
            key = f"{name}:{target}"
        else:
            key = name
        add(Action(
            key=key,
            title=title,
            category=category,
            impact=max(0, min(100, int(impact))),
            confidence=max(0.0, min(1.0, float(confidence))),
            risk=risk if risk in RISK_ORDER else 'medium',
            effort=max(1, min(10, int(effort))),
            plugin=plugin,
            builtin=builtin,
            args=tuple(str(arg) for arg in args),
            target=target,
            rationale=tuple(rationale),
            evidence=tuple(evidence),
            goals=tuple(goal for goal in goals if goal in GOALS),
            mitre_id=mitre_id,
        ))

    def _session_actions(self, context: Dict[str, Any], add):
        sessions = context['sessions']
        services_by_host = self._services_by_host(context)
        findings_by_host = self._findings_by_host(context)
        loot_by_host = self._loot_by_host(context)
        privileged_hosts = {session['host'] for session in sessions
                            if session['is_root']}
        seen_hosts = set()

        for session in sessions:
            host = session['host']
            os_name = session['os_lower']
            sid = session['id']
            shell_type = session['shell_type']
            shell_quality = session['shell_quality']
            key_suffix = f"{host}:{sid}" if sid else host
            seen_hosts.add(host)
            session_evidence = [f"session {sid or '?'} on {host}",
                                f"os={session['os']}",
                                f"user={session['user'] or 'unknown'}"]
            if shell_type:
                session_evidence.append(f"shell={shell_type}")

            if shell_quality < 3:
                if os_name.startswith('win'):
                    self._add(
                        add, f"upgrade-shell:{key_suffix}",
                        "Upgrade shell to an interactive PTY",
                        'reliability', target=host, impact=68,
                        confidence=0.97, risk='low', effort=1,
                        plugin='smart-tty-upgrade',
                        rationale=["A higher-quality shell makes every later action "
                                   "faster and less error-prone."],
                        evidence=session_evidence,
                        goals=('reliability', 'discovery'),
                    )
                else:
                    self._add(
                        add, f"upgrade-shell:{key_suffix}",
                        "Upgrade shell to an interactive PTY",
                        'reliability', target=host, impact=68,
                        confidence=0.97, risk='low', effort=1,
                        builtin='upgrade',
                        rationale=["A PTY unlocks job control, sudo prompts, and "
                                   "reliable interactive tooling."],
                        evidence=session_evidence,
                        goals=('reliability', 'discovery'),
                    )

            host_services = services_by_host.get(host, [])
            host_findings = findings_by_host.get(host, [])
            host_loot = loot_by_host.get(host, [])
            if not host_services and not host_findings and not host_loot:
                plugin = ('auto-enum-windows' if os_name.startswith('win')
                          else 'auto-enum-linux')
                self._add(
                    add, f"baseline-enum:{key_suffix}",
                    "Run baseline host enumeration",
                    'recon', target=host, impact=68, confidence=0.9,
                    risk='low', effort=3, plugin=plugin,
                    rationale=["This host has no recorded services, findings, or "
                               "loot; establish a baseline before escalating."],
                    evidence=[f"no inventory for {host}"],
                    goals=('discovery', 'privilege', 'credentials'),
                    mitre_id='T1082',
                )

            if not session['is_root']:
                if os_name.startswith('win'):
                    self._add(
                        add, f"privesc-windows:{key_suffix}",
                        "Enumerate and validate Windows privilege escalation",
                        'privilege', target=host, impact=82, confidence=0.84,
                        risk='medium', effort=4,
                        plugin='windows-privesc-automator',
                        rationale=["Non-privileged Windows session; identify a "
                                   "reliable escalation path before lateral movement."],
                        evidence=session_evidence,
                        goals=('privilege', 'domain_admin'),
                        mitre_id='T1068',
                    )
                else:
                    self._add(
                        add, f"privesc-linux:{key_suffix}",
                        "Enumerate and validate Linux privilege escalation",
                        'privilege', target=host, impact=80, confidence=0.86,
                        risk='medium', effort=3, plugin='privesc-scanner',
                        rationale=["Non-root Linux session; a root path increases "
                                   "credential and lateral-movement options."],
                        evidence=session_evidence,
                        goals=('privilege', 'domain_admin'),
                        mitre_id='T1068',
                    )
                    self._add(
                        add, f"sudo-audit:{key_suffix}",
                        "Audit sudo rights and GTFOBins abuse paths",
                        'privilege', target=host, impact=72, confidence=0.8,
                        risk='low', effort=2, plugin='sudo-abuse-suite',
                        rationale=["Sudo misconfiguration is a high-probability, "
                                   "low-noise privilege escalation path."],
                        evidence=session_evidence,
                        goals=('privilege',),
                        mitre_id='T1548.003',
                    )
            else:
                self._add(
                    add, f"cred-harvest:{key_suffix}",
                    "Harvest credentials from the privileged session",
                    'credentials', target=host, impact=90, confidence=0.92,
                    risk='medium', effort=3, plugin='cred-hunter',
                    args=('--deep',),
                    rationale=["Privileged access exposes credential stores that "
                               "unlock lateral movement and domain objectives."],
                    evidence=session_evidence,
                    goals=('credentials', 'lateral', 'domain_admin'),
                    mitre_id='T1552',
                )
                if not os_name.startswith('win'):
                    self._add(
                        add, f"kernel-suggest:{key_suffix}",
                        "Check for exploitable kernel and local privilege issues",
                        'privilege', target=host, impact=70, confidence=0.72,
                        risk='medium', effort=4,
                        plugin='kernel-exploit-suggester',
                        rationale=["Root access still benefits from kernel and "
                                   "host-hardening review for durable control."],
                        evidence=session_evidence,
                        goals=('privilege', 'persistence'),
                        mitre_id='T1068',
                    )

        for host in context['host_ips']:
            if host in seen_hosts:
                continue
            host_services = services_by_host.get(host, [])
            if host_services:
                self._add(
                    add, f"triage-host:{host}",
                    "Triage exposed services and prioritize the attack surface",
                    'recon', target=host, impact=62, confidence=0.78,
                    risk='low', effort=2, plugin='network-scout',
                    args=(f'--subnet={host}/32',),
                    rationale=["The host has exposed services but no active "
                               "session; validate and rank the reachable surface."],
                    evidence=[f"{len(host_services)} service(s) recorded"],
                    goals=('discovery', 'lateral'),
                    mitre_id='T1046',
                )
            if host not in privileged_hosts and any(
                    svc['port'] in (445, 139) for svc in host_services):
                self._add(
                    add, f"lateral-smb:{host}",
                    "Assess SMB lateral-movement paths",
                    'lateral', target=host, impact=80, confidence=0.84,
                    risk='medium', effort=3, plugin='lateral-mover',
                    args=(f'--target={host}',),
                    rationale=["SMB exposure creates share, relay, and remote-exec "
                               "paths worth validating early."],
                    evidence=[f"SMB service on {host}"],
                    goals=('lateral', 'domain_admin'),
                    mitre_id='T1021.002',
                )

    def _service_actions(self, context: Dict[str, Any], add):
        services = context['services']
        by_host = self._services_by_host(context)
        hosts_by_ip = {host['ip']: host for host in context['hosts']}
        tags_by_host = self._host_tags(context)
        for host in sorted(by_host):
            host_services = by_host[host]
            ports = {svc['port'] for svc in host_services}
            names = {svc['service'] for svc in host_services}
            evidence = [f"{svc['port']}/{svc['service'] or 'unknown'}"
                        for svc in host_services[:8]]
            host_meta = hosts_by_ip.get(host, {})
            domain = host_meta.get('domain', '')
            tags = tags_by_host.get(host, set())
            directory_signal = bool(
                ports & {88, 389, 636, 3268, 3269}
                or names & {'ldap', 'ldaps', 'kerberos'}
                or domain
                or tags & {'dc', 'domain-controller', 'domain_controller'}
            )

            if directory_signal:
                self._add(
                    add, f"ad-enum:{host}",
                    "Enumerate Active Directory attack paths",
                    'domain', target=host, impact=95, confidence=0.9,
                    risk='high', effort=4, plugin='ad-attack',
                    args=('--enumerate-only',),
                    rationale=["Directory services are present; AD misconfigurations "
                               "often provide the shortest path to domain control."],
                    evidence=evidence + ([f"domain={domain}"] if domain else []),
                    goals=('domain_admin', 'lateral', 'credentials'),
                    mitre_id='T1087.002',
                )

            if 445 in ports or 139 in ports:
                self._add(
                    add, f"smb-intel:{host}",
                    "Enumerate SMB shares, signing, and exploitability",
                    'lateral', target=host, impact=84, confidence=0.88,
                    risk='medium', effort=3, plugin='smb-exploiter',
                    args=(f'--target={host}', '--scan'),
                    rationale=["SMB is a high-value pivot surface; check shares, "
                               "signing, and version exposure before attempting access."],
                    evidence=evidence,
                    goals=('lateral', 'domain_admin', 'credentials'),
                    mitre_id='T1135',
                )

            if 22 in ports or 'ssh' in names:
                self._add(
                    add, f"ssh-enum:{host}",
                    "Audit SSH configuration, keys, and trust paths",
                    'lateral', target=host, impact=74, confidence=0.82,
                    risk='low', effort=2, plugin='ssh-enum',
                    args=(f'--target={host}', '--audit'),
                    rationale=["SSH trust and key reuse are common lateral-movement "
                               "paths and usually low-noise to validate."],
                    evidence=evidence,
                    goals=('lateral', 'credentials'),
                    mitre_id='T1021.004',
                )

            if 3389 in ports or 'rdp' in names:
                self._add(
                    add, f"rdp-intel:{host}",
                    "Assess RDP exposure and credential paths",
                    'lateral', target=host, impact=78, confidence=0.8,
                    risk='medium', effort=3, plugin='rdp-pivot',
                    rationale=["RDP exposure can provide direct interactive access "
                               "if credentials or misconfigurations exist."],
                    evidence=evidence,
                    goals=('lateral', 'domain_admin'),
                    mitre_id='T1021.001',
                )

            web_ports = ports & {80, 443, 3000, 7070, 8080, 8443, 8888}
            if web_ports or names & {'http', 'https', 'http-alt', 'https-alt'}:
                port = sorted(web_ports)[0] if web_ports else 80
                scheme = 'https' if port in (443, 8443) else 'http'
                self._add(
                    add, f"web-enum:{host}:{port}",
                    "Enumerate the web attack surface",
                    'recon', target=host, impact=72, confidence=0.86,
                    risk='low', effort=2, plugin='web-app-enum',
                    args=(f'--url={scheme}://{host}:{port}', '--stealth'),
                    rationale=["Web services expose authentication, API, and "
                               "injection paths that are cheap to validate."],
                    evidence=evidence,
                    goals=('discovery', 'credentials', 'data'),
                    mitre_id='T1595.002',
                )

            db_ports = ports & {1433, 1521, 3306, 5432, 6379, 9200, 27017}
            if db_ports or names & {'mysql', 'postgres', 'mssql', 'oracle',
                                    'redis', 'mongodb', 'elasticsearch'}:
                self._add(
                    add, f"db-enum:{host}",
                    "Enumerate database exposure and access paths",
                    'recon', target=host, impact=79, confidence=0.82,
                    risk='low', effort=3, plugin='database-enum',
                    rationale=["Database services frequently expose weak "
                               "authentication and high-value data."],
                    evidence=evidence,
                    goals=('discovery', 'data', 'credentials'),
                    mitre_id='T1213',
                )

            k8s_ports = ports & {6443, 10250, 10255}
            if (k8s_ports or tags & {'k8s', 'kubernetes', 'container', 'docker'}
                    or 2375 in ports):
                args = ('--k8s-only',) if k8s_ports else ('--check-only',)
                self._add(
                    add, f"container-escape:{host}",
                    "Check container and Kubernetes escape paths",
                    'privilege', target=host, impact=92, confidence=0.86,
                    risk='high', effort=4, plugin='container-escape',
                    args=args,
                    rationale=["Container or cluster exposure can collapse the "
                               "boundary between workload and host."],
                    evidence=evidence,
                    goals=('privilege', 'cloud', 'domain_admin'),
                    mitre_id='T1611',
                )

            if self._cloud_signal(context, host):
                self._add(
                    add, f"cloud-recon:{host}",
                    "Enumerate cloud identity and metadata exposure",
                    'cloud', target=host, impact=89, confidence=0.84,
                    risk='medium', effort=3, plugin='cloud-recon',
                    rationale=["Cloud metadata or tokens are present; identify the "
                               "effective identity and reachable resources."],
                    evidence=evidence,
                    goals=('cloud', 'credentials', 'data'),
                    mitre_id='T1552.005',
                )

    def _credential_actions(self, context: Dict[str, Any], add):
        credentials = context['credentials']
        if not credentials:
            return
        hosts = {cred['host'] for cred in credentials if cred['host']}
        domains = sorted({cred['domain'] for cred in credentials
                          if cred['domain']})
        hashes = [cred for cred in credentials if cred['type'] == 'hash']
        plaintext = [cred for cred in credentials
                     if cred['type'] == 'plaintext' or cred['cracked']]
        evidence = [f"{len(credentials)} credential(s) across "
                    f"{len(hosts) or 'unknown'} host(s)"]

        if hashes:
            self._add(
                add, "pass-the-hash",
                "Validate captured hashes with pass-the-hash",
                'lateral', impact=88, confidence=0.86, risk='high', effort=3,
                plugin='pass-the-hash',
                rationale=["Hashes avoid plaintext dependency and often enable "
                           "direct lateral movement."],
                evidence=evidence + [f"{len(hashes)} hash credential(s)"],
                goals=('lateral', 'domain_admin', 'credentials'),
                mitre_id='T1550.002',
            )

        if plaintext and len(hosts) >= 2:
            self._add(
                add, "reuse-lateral",
                "Test credential reuse across reachable hosts",
                'lateral', impact=87, confidence=0.84, risk='high', effort=3,
                plugin='lateral-mover',
                rationale=["Multiple hosts and usable credentials make reuse the "
                           "highest-probability lateral path."],
                evidence=evidence,
                goals=('lateral', 'domain_admin'),
                mitre_id='T1078',
            )

        if domains:
            self._add(
                add, "domain-ntds",
                "Assess domain credential extraction",
                'domain', impact=98, confidence=0.82, risk='critical',
                effort=5, plugin='ntds-extractor',
                args=('--full',),
                rationale=["Domain credentials are present; NTDS extraction can "
                           "convert access into domain-wide control."],
                evidence=evidence + [f"domain={domains[0]}"],
                goals=('domain_admin', 'credentials'),
                mitre_id='T1003.003',
            )

    def _finding_actions(self, context: Dict[str, Any], add):
        findings = context['findings']
        if not findings:
            return
        critical = [finding for finding in findings
                    if finding['severity'] == 'critical']
        high = [finding for finding in findings
                if finding['severity'] == 'high']
        if critical or high:
            titles = [finding['title'] for finding in (critical + high)[:3]
                      if finding['title']]
            self._add(
                add, "validate-priority-findings",
                "Validate and chain the highest-severity findings",
                'analysis', impact=80, confidence=0.84, risk='low', effort=2,
                plugin='attack-path-analyzer',
                args=('--visualize',),
                rationale=["Prioritize confirmed high-severity issues before "
                           "spending time on lower-value surface."],
                evidence=titles or [f"{len(critical)} critical, {len(high)} high"],
                goals=('domain_admin', 'lateral', 'data'),
                mitre_id='T1595',
            )

        if len(context['host_ips']) >= 2:
            self._add(
                add, "risk-scoring",
                "Recalculate operation-wide risk and exposure",
                'analysis', impact=52, confidence=0.9, risk='low', effort=1,
                plugin='risk-scoring-engine',
                args=('--full',),
                rationale=["A fresh risk model keeps the next-action ranking "
                           "aligned with the current evidence set."],
                evidence=[f"{len(findings)} finding(s), "
                          f"{len(context['host_ips'])} host(s)"],
                goals=('discovery', 'data'),
            )

    def _objective_actions(self, context: Dict[str, Any], add):
        objectives = set(context['objectives'])
        all_goals = objectives | {
            'persistence' if any('persist' in objective for objective in objectives) else '',
            'data' if any(any(word in objective for word in
                              ('data', 'exfil', 'collect', 'evidence'))
                          for objective in objectives) else '',
        }
        privileged = any(session['is_root'] for session in context['sessions'])
        has_creds = bool(context['credentials'])
        has_domain = any(finding['severity'] in ('critical', 'high')
                         for finding in context['findings']) or any(
            cred['domain'] for cred in context['credentials'])

        if ('persistence' in all_goals or
                any('persist' in objective for objective in objectives)):
            self._add(
                add, "persistence-options",
                "Review persistence mechanisms with a safe inventory",
                'persistence', impact=74, confidence=0.76,
                risk='medium' if privileged else 'high', effort=3,
                plugin='persistence-engine', args=('--list',),
                rationale=["Persistence is goal-driven; inventory supported "
                           "mechanisms before changing the target."],
                evidence=["objective requests persistence"],
                goals=('persistence',),
                mitre_id='T1547',
            )

        if ('data' in all_goals or
                any(any(word in objective for word in
                        ('data', 'exfil', 'collect', 'evidence'))
                    for objective in objectives)):
            self._add(
                add, "data-classify",
                "Classify sensitive data before any exfiltration",
                'data', impact=76, confidence=0.8,
                risk='medium' if has_creds else 'high', effort=3,
                plugin='data-exfiltrator', args=('--classify',),
                rationale=["Classification identifies the minimum data set and "
                           "avoids unnecessary exfiltration risk."],
                evidence=["objective requests data collection"],
                goals=('data',),
                mitre_id='T1039',
            )

        if 'cloud' in objectives or any(
                'cloud' in objective for objective in objectives):
            self._add(
                add, "cloud-objective",
                "Map cloud control-plane access to the objective",
                'cloud', impact=86, confidence=0.78, risk='medium', effort=3,
                plugin='cloud-recon', args=('--deep',),
                rationale=["A cloud objective requires effective identity and "
                           "permission mapping before resource access."],
                evidence=["objective requests cloud access"],
                goals=('cloud', 'credentials'),
                mitre_id='T1078.004',
            )

        if has_domain and 'domain_admin' in objectives:
            self._add(
                add, "domain-objective",
                "Focus collection on domain-controller takeover paths",
                'domain', impact=97, confidence=0.8, risk='critical', effort=5,
                plugin='ntds-extractor', args=('--full',),
                rationale=["The engagement objective is domain control; "
                           "domain credential material is the shortest path."],
                evidence=["domain indicators and domain_admin objective"],
                goals=('domain_admin',),
                mitre_id='T1003.003',
            )

    def _global_actions(self, context: Dict[str, Any], add):
        if len(context['host_ips']) >= 3 and len(context['services']) < 5:
            self._add(
                add, "network-scout",
                "Map the reachable network and unknown hosts",
                'recon', impact=64, confidence=0.74, risk='medium', effort=3,
                plugin='network-scout',
                rationale=["Several hosts are known but the service map is thin; "
                           "discovery has higher expected value than deep-diving."],
                evidence=[f"{len(context['host_ips'])} host(s), "
                          f"{len(context['services'])} service(s)"],
                goals=('discovery', 'lateral'),
                mitre_id='T1046',
            )

        if (len(context['host_ips']) >= 2 and context['credentials']
                and not context['findings']):
            self._add(
                add, "attack-path",
                "Build an attack-path graph from current access",
                'analysis', impact=78, confidence=0.82, risk='low', effort=2,
                plugin='attack-path-analyzer',
                args=('--visualize',),
                rationale=["Multiple hosts plus credentials create enough graph "
                           "surface to identify the shortest path to the objective."],
                evidence=[f"{len(context['host_ips'])} hosts, "
                          f"{len(context['credentials'])} credentials"],
                goals=('domain_admin', 'lateral', 'data'),
                mitre_id='T1595',
            )

    def _services_by_host(self, context: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
        result: Dict[str, List[Dict[str, Any]]] = {}
        for service in context['services']:
            result.setdefault(service['host'], []).append(service)
        for services in result.values():
            services.sort(key=lambda item: (item['port'], item['protocol']))
        return result

    def _findings_by_host(self, context: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
        result: Dict[str, List[Dict[str, Any]]] = {}
        for finding in context['findings']:
            if finding['host']:
                result.setdefault(finding['host'], []).append(finding)
        return result

    def _loot_by_host(self, context: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
        result: Dict[str, List[Dict[str, Any]]] = {}
        for item in context['loot']:
            if item['host']:
                result.setdefault(item['host'], []).append(item)
        return result

    def _host_tags(self, context: Dict[str, Any]) -> Dict[str, set]:
        return {host['ip']: set(host['tags']) for host in context['hosts']}

    def _cloud_signal(self, context: Dict[str, Any], host: str) -> bool:
        tags = self._host_tags(context).get(host, set())
        if tags & {'aws', 'azure', 'gcp', 'cloud', 'kubernetes'}:
            return True
        service_names = {service['service'] for service in context['services']
                         if service['host'] == host}
        if service_names & {'aws', 'azure', 'gcp', 'imds'}:
            return True
        loot_text = ' '.join(item['preview'] for item in context['loot']
                             if not host or item['host'] == host)
        markers = ('AKIA', 'ASIA', 'AIza', 'aws_access_key', 'azure_',
                   'gcp_', 'instance-identity', '169.254.169.254')
        return any(marker in loot_text for marker in markers)
