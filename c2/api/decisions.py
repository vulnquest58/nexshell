#!/usr/bin/env python3
"""
NexShell v3 - Decisions API  (c2/api/decisions.py)
REST endpoints for explainable next-action ranking.
"""

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from typing import Any, Dict, List, Optional

from c2.auth import require_auth
from core.decision import DecisionEngine, GOALS, RISK_ORDER

router = APIRouter(prefix="/decisions", tags=["decisions"],
                   dependencies=[Depends(require_auth)])
engine = DecisionEngine()


class DecisionRequest(BaseModel):
    context: Optional[Dict[str, Any]] = None
    limit: int = Field(default=10, ge=1, le=50)
    goal: Optional[str] = None
    max_risk: Optional[str] = None
    include_completed: bool = False
    available_plugins: Optional[List[str]] = None


def _safe(fn, default=None):
    try:
        return fn()
    except Exception:
        return default


def _plugin_names(app) -> Optional[List[str]]:
    registry = getattr(app.state, 'plugin_registry', None)
    if registry is None:
        return None
    plugins = getattr(registry, '_plugins', None)
    if plugins is None:
        return None
    return sorted(str(name).lower() for name in plugins)


def _credential_metadata(vault) -> List[Dict[str, Any]]:
    if vault is None:
        return []
    rows = _safe(vault.get_all, []) or []
    result = []
    for row in rows:
        result.append({
            'host': row.get('agent_id', '') or row.get('host', ''),
            'username': row.get('username', ''),
            'domain': row.get('domain', ''),
            'type': row.get('cred_type', row.get('type', '')),
            'service': row.get('service', ''),
            'cracked': row.get('verified', False),
        })
    return result


def build_context(app) -> Dict[str, Any]:
    db = getattr(app.state, 'nex_db', None)
    if db is None:
        raise HTTPException(503, "Database unavailable")

    sessions = _safe(lambda: db.list_sessions(status='active'), []) or []
    agent_manager = getattr(app.state, 'agent_manager', None)
    if agent_manager is not None:
        agents = _safe(agent_manager.list_all, []) or []
        sessions = list(sessions) + [agent for agent in agents
                                     if agent.get('status') == 'active']

    hosts = _safe(db.list_hosts, []) or []
    services = _safe(db.list_services, []) or []
    findings = _safe(db.list_findings, []) or []
    loot = _safe(db.search_loot, []) or []
    operations = _safe(db.list_operations, []) or []
    active_operation = next(
        (operation for operation in operations
         if operation.get('status') == 'active'),
        operations[0] if operations else {},
    )

    return {
        'sessions': sessions,
        'hosts': hosts,
        'services': services,
        'findings': findings,
        'loot': loot[:2000],
        'credentials': _credential_metadata(getattr(app.state, 'vault', None)),
        'objectives': active_operation.get('objectives', []),
        'available_plugins': _plugin_names(app),
    }


def _run(context: Optional[Dict[str, Any]], limit: int, goal: Optional[str],
         max_risk: Optional[str], include_completed: bool,
         available_plugins: Optional[List[str]] = None):
    if max_risk and max_risk.lower() not in RISK_ORDER:
        raise HTTPException(400, f"max_risk must be one of {sorted(RISK_ORDER)}")
    if goal and goal.lower() not in GOALS:
        raise HTTPException(400, f"goal must be one of {sorted(GOALS)}")
    payload = dict(context or {})
    if available_plugins is not None:
        payload['available_plugins'] = available_plugins
    try:
        report = engine.evaluate(
            payload,
            limit=limit,
            goal=goal,
            max_risk=max_risk,
            include_completed=include_completed,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return report.to_dict()


@router.get("/")
def current_decisions(
    request: Request,
    limit: int = Query(default=10, ge=1, le=50),
    goal: Optional[str] = None,
    max_risk: Optional[str] = None,
    include_completed: bool = False,
):
    """Rank the best next actions from the current operation state."""
    context = build_context(request.app)
    return _run(context, limit, goal, max_risk, include_completed)


@router.post("/evaluate")
def evaluate_decisions(body: DecisionRequest, request: Request):
    """Rank actions for a supplied context, or for current state if omitted."""
    context = body.context
    if context is None:
        context = build_context(request.app)
    return _run(context, body.limit, body.goal, body.max_risk,
                body.include_completed, body.available_plugins)
