#!/usr/bin/env python3
"""
NexShell v3 — Scope Enforcement  (c2/scope.py)

Why this exists
---------------
``operations/scope.py`` could validate a target, but nothing called it on the
execution path: an operator (or a compromised session) could task a host that
was never authorised. In a client engagement that is not a bug, it is an
incident — the difference between "authorised test" and "unauthorised access".

This module puts the scope check where actions actually happen: queueing a task
and launching a plugin.

Policy (``NEXSHELL_SCOPE_ENFORCE``)
-----------------------------------
    off      — no check (legacy)
    warn     — allow, log and record a ``scope.violation`` audit entry (default)
    enforce  — refuse the action with HTTP 403

A deployment with **no scope defined** is treated as "all targets accepted" —
that is what the CLI has always done, and silently blocking every action on a
fresh install would be worse than the risk. The security posture view reports
it so the gap is visible.
"""

import json
import logging
import os
from typing import Dict, List, Optional, Tuple

from operations.scope import ScopeManager

logger = logging.getLogger('nexshell.c2.scope')

MODES = ('off', 'warn', 'enforce')
DEFAULT_MODE = 'warn'
ENV_VAR = 'NEXSHELL_SCOPE_ENFORCE'

ACTION_ALLOW = 'allow'
ACTION_WARN = 'warn'
ACTION_BLOCK = 'block'


def policy() -> str:
    raw = (os.environ.get(ENV_VAR) or DEFAULT_MODE).strip().lower()
    return raw if raw in MODES else DEFAULT_MODE


def load_scope(db) -> Tuple[ScopeManager, str]:
    """Build a ScopeManager from the active operation. Returns (scope, name)."""
    scope = ScopeManager()
    if db is None:
        return scope, ''
    try:
        operations = db.list_operations()
    except Exception:
        return scope, ''
    operation = next((op for op in operations
                      if op.get('status') == 'active'),
                     operations[0] if operations else {})
    if not operation:
        return scope, ''
    for ip in operation.get('scope_ips') or []:
        try:
            scope.add_ip(str(ip))
        except Exception:
            # An out-of-scope exclusion is stored in the same list by the CLI;
            # try it as an exclusion before giving up.
            try:
                scope.add_exclusion(str(ip))
            except Exception:
                logger.debug("[scope] ignoring unparsable scope entry %r", ip)
    for domain in operation.get('scope_domains') or []:
        scope.add_domain(str(domain))
    return scope, str(operation.get('name') or '')


def has_scope(scope: ScopeManager) -> bool:
    data = scope.to_dict()
    return bool(data.get('ip_ranges') or data.get('domains'))


def check_target(db, target: str) -> Dict[str, object]:
    """Evaluate one target against the active operation scope."""
    mode = policy()
    scope, operation = load_scope(db)
    defined = has_scope(scope)

    if not target:
        return {'action': ACTION_ALLOW, 'mode': mode, 'defined': defined,
                'operation': operation, 'reason': 'no target'}

    if mode == 'off':
        return {'action': ACTION_ALLOW, 'mode': mode, 'defined': defined,
                'operation': operation, 'reason': 'policy off'}

    verdict = scope.check(target)
    in_scope = verdict == 'IN_SCOPE'

    if not defined:
        return {'action': ACTION_WARN if mode == 'enforce' else ACTION_ALLOW,
                'mode': mode, 'defined': False, 'operation': operation,
                'verdict': verdict, 'reason': 'no scope defined'}
    if in_scope:
        return {'action': ACTION_ALLOW, 'mode': mode, 'defined': True,
                'operation': operation, 'verdict': verdict}
    return {'action': ACTION_BLOCK if mode == 'enforce' else ACTION_WARN,
            'mode': mode, 'defined': True, 'operation': operation,
            'verdict': verdict,
            'reason': f'{target} is {verdict} for operation {operation or "(none)"}'}


def describe(db) -> Dict[str, object]:
    """Scope summary for the posture view."""
    scope, operation = load_scope(db)
    return {
        'policy': policy(),
        'operation': operation,
        'defined': has_scope(scope),
        'scope': scope.to_dict(),
    }
