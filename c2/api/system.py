#!/usr/bin/env python3
"""
NexShell v3 — System & Audit API  (c2/api/system.py)

* ``GET  /system/status``      — deployment posture (public, always reachable)
* ``GET  /system/posture``     — full security posture (operator)
* ``POST /system/killswitch``  — seal the deployment (admin)
* ``GET  /audit/recent``       — hash-chained audit entries (operator)
* ``GET  /audit/verify``       — walk and verify the chain (operator)
"""

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from c2 import agent_keys
from c2.audit import head_fingerprint
from c2.auth import require_admin, require_auth, require_operator

logger = logging.getLogger('nexshell.c2.system')

router = APIRouter(tags=["system"])


def _killswitch(request: Request):
    switch = getattr(request.app.state, 'killswitch', None)
    if switch is None:
        raise HTTPException(503, "Kill switch unavailable")
    return switch


def _audit(request: Request):
    return getattr(request.app.state, 'audit', None)


# ── Models ────────────────────────────────────────────────────────────────────

class KillSwitchRequest(BaseModel):
    confirm: str = Field(..., description="Must be the literal string SEAL")
    reason:  Optional[str] = Field(default='', max_length=200)


# ── Status (public) ───────────────────────────────────────────────────────────

@router.get("/system/status")
async def system_status(request: Request):
    """Minimal, unauthenticated status — safe to expose behind a tunnel."""
    switch = getattr(request.app.state, 'killswitch', None)
    audit = _audit(request)
    payload: Dict[str, Any] = {
        'service': 'nexshell-c2',
        'version': '3.0.0',
        'sealed':  bool(getattr(switch, 'sealed', False)),
    }
    if audit is not None and audit.available() and not payload['sealed']:
        verification = audit.verify()
        payload['audit'] = {
            'entries':   verification['entries'],
            'intact':    verification['ok'],
            'head':      head_fingerprint(verification['head_hash'] or ''),
        }
    return payload


# ── Kill switch (admin) ───────────────────────────────────────────────────────

@router.post("/system/killswitch")
async def engage_killswitch(body: KillSwitchRequest, request: Request,
                            token_data: dict = Depends(require_admin)):
    """Seal the deployment: rotate JWT secret, drop clients, refuse all calls.

    Not reversible from the API by design — restart the process to recover.
    """
    switch = _killswitch(request)
    try:
        result = switch.engage(
            request.app, operator=token_data.get('sub', ''),
            reason=body.reason or '', confirm=body.confirm,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except Exception as exc:                            # pragma: no cover
        logger.exception("[killswitch] engagement failed")
        raise HTTPException(500, str(exc)) from exc
    return result


# ── Security posture (operator) ───────────────────────────────────────────────

@router.get("/system/posture")
async def security_posture(request: Request,
                           _actor: dict = Depends(require_operator)):
    """One view of every hardening control and whether it is active."""
    cfg = request.app.state.config
    switch = getattr(request.app.state, 'killswitch', None)
    manager = getattr(request.app.state, 'agent_manager', None)
    audit = _audit(request)
    registry = getattr(request.app.state, 'plugin_registry', None)

    root_key = getattr(cfg, 'agent_key', '') or ''
    strict_agents = agent_keys.strict_mode()

    # Encryption at rest
    try:
        from core import atrest
        atrest_report = {
            'available': atrest.available(),
            'policy':    atrest.policy(),
        }
    except Exception as exc:                            # pragma: no cover
        atrest_report = {'available': False, 'policy': 'error', 'error': str(exc)}

    # Plugin / payload signing
    signing: Dict[str, Any] = {'plugins': {}, 'payloads': {}}
    try:
        from core import integrity
        signing['plugin_mode'] = integrity.resolve_mode(None)
        signing['payload_mode'] = integrity.resolve_mode(
            None, env_var='NEXSHELL_PAYLOAD_INTEGRITY')
        signing['key_present'] = bool(integrity.load_public_key())
    except Exception as exc:
        signing['error'] = str(exc)

    if registry is not None and hasattr(registry, 'integrity_report'):
        report = registry.integrity_report()
        summary: Dict[str, int] = {}
        for row in report:
            status = str(row.get('status', 'unknown'))
            summary[status] = summary.get(status, 0) + 1
        signing['plugins'] = {'summary': summary, 'total': len(report)}

    try:
        from payloads import PayloadLibrary
        payload_rows = PayloadLibrary.verify()
        payload_summary: Dict[str, int] = {}
        for row in payload_rows:
            status = str(row.get('status', 'unknown'))
            payload_summary[status] = payload_summary.get(status, 0) + 1
        signing['payloads'] = {'summary': payload_summary,
                               'total': len(payload_rows)}
    except Exception as exc:
        signing['payloads'] = {'error': str(exc)}

    # Audit chain
    if audit is not None and audit.available():
        verification = audit.verify()
        audit_report = {
            'available': True,
            'entries':   verification['entries'],
            'intact':    verification['ok'],
            'first_bad_id': verification['first_bad_id'],
            'reason':    verification['reason'],
            'head':      head_fingerprint(verification['head_hash'] or ''),
        }
    else:
        audit_report = {'available': False, 'intact': False,
                        'reason': 'audit table unavailable'}

    # Fleet authentication
    agents = manager.list_all() if manager is not None else []
    shared_key_agents = [a['id'] for a in agents
                         if a.get('auth_mode') == 'root']
    fleet = {
        'total':            len(agents),
        'per_agent_keys':   bool(root_key) and strict_agents,
        'legacy_key_uses':  manager.root_key_uses if manager is not None else 0,
        'legacy_key_agents': len(shared_key_agents),
        'revoked':          len(manager._revoked) if manager is not None else 0,
        'unsequenced':      sum(1 for a in agents
                                if not a.get('last_sequence')),
    }

    # Engagement scope
    try:
        from c2 import scope as scope_mod
        scope_report = scope_mod.describe(request.app.state.nex_db)
    except Exception as exc:                            # pragma: no cover
        scope_report = {'policy': 'error', 'defined': False,
                        'error': str(exc)}

    checks: List[Dict[str, Any]] = [
        {
            'id': 'agent_keys', 'label': 'Per-agent beacon keys',
            'ok': bool(root_key) and strict_agents,
            'detail': ('shared root key accepted (set NEXSHELL_AGENT_KEY_STRICT=1)'
                       if not strict_agents else 'derived keys only'),
        },
        {
            'id': 'atrest', 'label': 'Encryption at rest',
            'ok': atrest_report.get('available') and atrest_report.get('policy') != 'off',
            'detail': f"policy={atrest_report.get('policy')}",
        },
        {
            'id': 'plugin_signing', 'label': 'Plugin signing enforced',
            'ok': signing.get('plugin_mode') == 'enforce',
            'detail': f"mode={signing.get('plugin_mode')}",
        },
        {
            'id': 'payload_signing', 'label': 'Payload signing enforced',
            'ok': signing.get('payload_mode') == 'enforce',
            'detail': f"mode={signing.get('payload_mode')}",
        },
        {
            'id': 'scope', 'label': 'Engagement scope enforced',
            'ok': (scope_report.get('policy') == 'enforce'
                   and bool(scope_report.get('defined'))),
            'detail': (f"policy={scope_report.get('policy')}, "
                       f"operation={scope_report.get('operation') or 'none'}"
                       + ('' if scope_report.get('defined')
                          else ' — no scope defined, every target is accepted')),
        },
        {
            'id': 'audit_chain', 'label': 'Audit chain intact',
            'ok': bool(audit_report.get('intact')),
            'detail': f"{audit_report.get('entries', 0)} entries, head "
                      f"{audit_report.get('head', 'n/a')}",
        },
        {
            'id': 'loopback', 'label': 'API bound to loopback',
            'ok': getattr(cfg, 'is_loopback', True),
            'detail': f"host={getattr(cfg, 'host', '?')}",
        },
        {
            'id': 'not_sealed', 'label': 'Kill switch not engaged',
            'ok': not getattr(switch, 'sealed', False),
            'detail': 'sealed' if getattr(switch, 'sealed', False) else 'operational',
        },
    ]

    score = sum(1 for check in checks if check['ok'])
    return {
        'score':    {'passed': score, 'total': len(checks)},
        'checks':   checks,
        'agents':   fleet,
        'atrest':   atrest_report,
        'signing':  signing,
        'audit':    audit_report,
        'scope':    scope_report,
        'killswitch': switch.status() if switch is not None else {'sealed': False},
        'config': {
            'host': getattr(cfg, 'host', ''),
            'port': getattr(cfg, 'port', 0),
            'debug': bool(getattr(cfg, 'debug', False)),
            'cors_origins': getattr(cfg, 'allowed_origins', []),
            'jwt_expire_hours': getattr(cfg, 'jwt_expire_hours', 0),
        },
    }


# ── Audit ─────────────────────────────────────────────────────────────────────

@router.get("/audit/recent")
async def audit_recent(request: Request,
                       limit: int = Query(100, ge=1, le=1000),
                       agent_id: Optional[str] = None,
                       event_type: Optional[str] = None,
                       _actor: dict = Depends(require_operator)):
    audit = _audit(request)
    if audit is None or not audit.available():
        raise HTTPException(503, "Audit trail unavailable")
    entries = audit.recent(limit=limit, agent_id=agent_id,
                           event_type=event_type)
    return {'total': len(entries), 'entries': entries}


@router.get("/audit/verify")
async def audit_verify(request: Request,
                       _actor: dict = Depends(require_operator)):
    """Walk the hash chain and report the first broken link, if any."""
    audit = _audit(request)
    if audit is None or not audit.available():
        raise HTTPException(503, "Audit trail unavailable")
    result = audit.verify()
    result['head'] = head_fingerprint(result.get('head_hash') or '')
    return result


@router.get("/audit/head")
async def audit_head(request: Request,
                     _actor: dict = Depends(require_auth)):
    """Chain head — record this in the report header to pin the log."""
    audit = _audit(request)
    if audit is None or not audit.available():
        raise HTTPException(503, "Audit trail unavailable")
    head = audit.head_hash()
    return {'head_hash': head, 'fingerprint': head_fingerprint(head),
            'entries': audit.count()}
