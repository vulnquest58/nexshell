#!/usr/bin/env python3
"""
NexShell v3 — Agents API  (c2/api/agents.py)
REST endpoints for agent management.

Beacon authentication
--------------------
Each agent authenticates with its own derived key
(:mod:`c2.agent_keys`), not the fleet-wide root key. The legacy shared key is
still accepted so existing implants keep working, but every such beacon is
counted and surfaced in the security posture. Set
``NEXSHELL_AGENT_KEY_STRICT=1`` to refuse it outright.
"""

from fastapi import APIRouter, HTTPException, Request, Depends, Query
from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
import hmac
from datetime import datetime

from c2 import agent_keys
from c2.auth import require_admin, require_auth, require_operator
from core.timeutil import utcnow

router = APIRouter(prefix="/agents", tags=["agents"],
                   dependencies=[Depends(require_auth)])
beacon_router = APIRouter(prefix="/agents", tags=["agents"])

#: Acting on a target (tasking, tagging, removal) requires operator rights.
operator_only = Depends(require_operator)


# ── Pydantic models ────────────────────────────────────────────────────────────

class TaskRequest(BaseModel):
    command:    str
    task_type:  str = 'shell'
    priority:   int = 5

class TagRequest(BaseModel):
    tags: List[str]

class IconRequest(BaseModel):
    icon_state: str   # default / scanned / compromised / admin

class BeaconRequest(BaseModel):
    agent_id:   str
    build_id:   Optional[str] = Field(None, max_length=64)
    hostname:   Optional[str] = ''
    ip:         Optional[str] = ''
    user:       Optional[str] = ''
    os:         Optional[str] = 'unknown'
    os_version: Optional[str] = ''
    arch:       Optional[str] = ''
    integrity:  Optional[str] = Field(None, max_length=16)
    target_type: Optional[str] = Field(None, max_length=64)
    connection_port: Optional[int] = Field(None, ge=1, le=65535)
    tags:       Optional[List[str]] = Field(None, max_length=64)
    services:   Optional[List[Dict[str, Any]]] = Field(None, max_length=128)
    metadata:   Optional[Dict[str, Any]] = None
    task_result: Optional[Dict] = None   # {task_id, output, status}


# ── Dependency helpers ────────────────────────────────────────────────────────

def get_agent_manager(request: Request):
    return request.app.state.agent_manager

def _is_discovered_target(request: Request, target_id: str) -> bool:
    """True when ``target_id`` is a scanned host rather than an enrolled agent.

    Scanned hosts are surfaced by the dashboard so they appear as targets, but
    they carry no implant. Callers use this to explain that instead of claiming
    the agent does not exist.
    """
    if not target_id:
        return False
    try:
        from c2.api.dashboard import DashboardSnapshot
        snapshot = DashboardSnapshot(request.app)
        for target in snapshot.targets():
            if target.get('id') == target_id:
                metadata = target.get('metadata') or {}
                return bool(metadata.get('external')) or \
                    target.get('status') == 'discovered'
    except Exception:
        return False
    return False

def get_db(request: Request):
    return request.app.state.nex_db


def get_claims(request: Request):
    """Shared claim registry for this application (created on first use)."""
    registry = getattr(request.app.state, 'claims', None)
    if registry is None:
        from c2.claims import ClaimRegistry
        registry = ClaimRegistry(getattr(request.app.state, 'nex_db', None))
        request.app.state.claims = registry
    return registry


def enforce_claim(request: Request, agent, action: str, actor: dict) -> None:
    """Block (or audit) an action on a target claimed by another operator.

    Claims are advisory by default: a foreign claim records a ``claim.conflict``
    audit entry and lets the action through unless
    ``NEXSHELL_CLAIM_ENFORCE=1``. That ordering matters — an operator who is
    already mid-engagement must not be frozen out by a stale lease.
    """
    operator = str(actor.get('sub', '') or '')
    if not operator:
        return
    registry = get_claims(request)
    decision = registry.check(agent.id, operator)
    if decision['allowed'] and not decision.get('reason'):
        return

    manager = getattr(request.app.state, 'agent_manager', None)
    target = getattr(agent, 'host', '') or agent.id
    severity = 'warning' if decision['allowed'] else 'critical'
    message = (f"Claim conflict: {operator} attempted {action} on "
               f"{target}, claimed by {decision.get('owner')}")
    if manager is not None:
        manager._audit_event('claim.conflict', agent_id=agent.id,
                             operator=operator, message=message,
                             severity=severity,
                             data={'action': action, 'owner': decision.get('owner'),
                                   'enforced': not decision['allowed']})
    if decision['allowed']:
        return

    raise HTTPException(
        409,
        f"{decision.get('reason')}. Release it or wait for the lease to expire "
        f"(POST /api/v1/agents/{agent.id}/claim to renew your own).",
    )


def enforce_scope(request: Request, agent, action: str) -> None:
    """Check the agent's address against the engagement scope before acting.

    Raises HTTP 403 in ``enforce`` mode; records the attempt either way.
    """
    from c2 import scope as scope_mod

    db = getattr(request.app.state, 'nex_db', None)
    manager = getattr(request.app.state, 'agent_manager', None)
    target = getattr(agent, 'host', '') or ''
    result = scope_mod.check_target(db, target)

    if result['action'] == scope_mod.ACTION_ALLOW:
        return

    severity = 'warning' if result['action'] == scope_mod.ACTION_WARN else 'critical'
    message = (f"Scope violation: {action} on {target or agent.id} "
               f"({result.get('verdict', 'UNKNOWN')})")
    if manager is not None:
        manager._audit_event('scope.violation', agent_id=agent.id,
                             operator='', message=message, severity=severity,
                             data={'target': target, 'action': action,
                                   'verdict': result.get('verdict'),
                                   'policy': result.get('mode')})

    if result['action'] == scope_mod.ACTION_BLOCK:
        raise HTTPException(
            403,
            f"Target {target or agent.id} is outside the engagement scope "
            f"({result.get('verdict')}). Update the operation scope or "
            f"set NEXSHELL_SCOPE_ENFORCE=warn.",
        )


# ── Endpoints ────────────────────────────────────────────────────────────────

@router.get("/")
async def list_agents(
    request:  Request,
    status:   Optional[str] = None,
    os_type:  Optional[str] = None,
):
    """List all registered agents with optional filters."""
    mgr    = get_agent_manager(request)
    agents = mgr.list_all(status_filter=status)

    if os_type:
        agents = [a for a in agents if a.get('os_type', '').lower() == os_type.lower()]

    return {
        "total":  len(agents),
        "active": sum(1 for a in agents if a.get('status') == 'active'),
        "agents": agents,
    }


@router.get("/claims")
async def list_claims(request: Request,
                      _actor: dict = Depends(require_operator)):
    """Live target claims across all operators.

    Declared before ``/{agent_id}`` so the literal path is not swallowed by the
    parameterised route.
    """
    registry = get_claims(request)
    claims = registry.list_all()
    return {
        'total': len(claims),
        'enforced': _claims_enforced(),
        'claims': claims,
    }


def _claims_enforced() -> bool:
    from c2.claims import enforce_enabled
    return enforce_enabled()


class ClaimRequest(BaseModel):
    note: Optional[str] = Field(default='', max_length=200)
    ttl_min: Optional[int] = Field(default=None, ge=1, le=480)


@router.get("/{agent_id}")
async def get_agent(agent_id: str, request: Request):
    """Get detailed info for a single agent."""
    mgr   = get_agent_manager(request)
    agent = mgr.get(agent_id)
    if not agent:
        raise HTTPException(404, f"Agent '{agent_id}' not found")
    return agent.to_dict()


@router.post("/{agent_id}/task")
async def queue_task(
    agent_id: str,
    body:     TaskRequest,
    request:  Request,
    _actor:   dict = operator_only,
):
    """Queue a shell command or plugin task for an agent (operator+)."""
    mgr = get_agent_manager(request)

    agent = mgr.get(agent_id)
    if not agent:
        # A target found by a scan has no implant, so nothing can run on it.
        # Saying "not found" made the operator think the agent had died, when
        # the host was simply discovered and never enrolled.
        if _is_discovered_target(request, agent_id):
            raise HTTPException(
                409,
                "This target was discovered by a scan and has no implant, so "
                "commands cannot be queued. Deploy an agent on it (or run a "
                "plugin against an agent that can reach it) instead.",
            )
        raise HTTPException(404, f"Agent '{agent_id}' not found")

    enforce_scope(request, agent, 'task')
    enforce_claim(request, agent, 'task', _actor)

    task_id = mgr.send_task(
        agent_id  = agent_id,
        command   = body.command,
        task_type = body.task_type,
        priority  = body.priority,
        # Attribute the task to the operator who queued it. Without this the
        # ledger records the literal 'operator', so the audit trail cannot
        # answer "who ran this against the target".
        operator  = str(_actor.get('sub') or 'operator'),
    )

    return {"task_id": task_id, "status": "queued", "agent_id": agent_id}


@router.get("/{agent_id}/tasks")
async def list_tasks(
    agent_id: str,
    request:  Request,
    limit:    int = Query(50, ge=1, le=500),
):
    """List recent tasks for an agent."""
    db = get_db(request)
    try:
        import sqlite3
        conn = db._conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT * FROM c2_tasks WHERE agent_id = ?
            ORDER BY created_at DESC LIMIT ?
        """, (agent_id, limit)).fetchall()
        return {"tasks": [dict(r) for r in rows]}
    except Exception as e:
        return {"tasks": [], "error": str(e)}


@router.get("/{agent_id}/tasks/{task_id}")
async def get_task(agent_id: str, task_id: str, request: Request):
    """Get the result of a specific task."""
    db = get_db(request)
    try:
        import sqlite3
        conn = db._conn()
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM c2_tasks WHERE id = ? AND agent_id = ?",
            (task_id, agent_id)
        ).fetchone()
        if not row:
            raise HTTPException(404, f"Task '{task_id}' not found")
        return dict(row)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))


@router.post("/{agent_id}/tag")
async def tag_agent(agent_id: str, body: TagRequest, request: Request,
                    _actor: dict = operator_only):
    """Set tags on an agent."""
    mgr   = get_agent_manager(request)
    agent = mgr.get(agent_id)
    if not agent:
        raise HTTPException(404, f"Agent '{agent_id}' not found")
    agent.metadata['tags'] = body.tags
    mgr._persist_agent(agent)
    return {"agent_id": agent_id, "tags": body.tags}


@router.post("/{agent_id}/icon")
async def set_icon(agent_id: str, body: IconRequest, request: Request,
                   _actor: dict = operator_only):
    """Manually set the logical icon state (default/scanned/compromised/admin)."""
    mgr   = get_agent_manager(request)
    agent = mgr.get(agent_id)
    if not agent:
        raise HTTPException(404, f"Agent '{agent_id}' not found")

    try:
        state = agent.set_icon_state(body.icon_state)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    mgr._persist_agent(agent)
    mgr._broadcast({'type': 'agent.icon_updated',
                    'agent_id': agent_id, 'icon_state': state})

    return {"agent_id": agent_id, "icon_state": state,
            "icon_file": agent.icon_file}


@router.delete("/{agent_id}")
async def remove_agent(agent_id: str, request: Request,
                       _actor: dict = operator_only):
    """Remove agent from registry (operator+)."""
    mgr = get_agent_manager(request)
    if not mgr.get(agent_id):
        raise HTTPException(404, f"Agent '{agent_id}' not found")
    mgr.unregister(agent_id)
    return {"removed": agent_id}


# ── Beacon authentication ────────────────────────────────────────────────────

def _authenticate_beacon(request: Request, external_id: str) -> str:
    """Authorise a beacon. Returns the auth mode used: derived|root|open.

    Raises 401 on a bad key and 403 for a revoked agent.
    """
    cfg = request.app.state.config
    root_key = getattr(cfg, 'agent_key', '') or ''
    if not root_key:
        # No key configured at all: enrolment is open (warning in posture).
        return 'open'

    supplied = request.headers.get('X-Agent-Key', '')
    manager = get_agent_manager(request)

    if manager.is_revoked(external_id):
        raise HTTPException(403, "Agent revoked")

    if agent_keys.verify_agent_key(root_key, external_id, supplied):
        return 'derived'

    if agent_keys.verify_root_key(root_key, supplied):
        if agent_keys.strict_mode():
            raise HTTPException(
                401,
                "Shared agent key rejected: this deployment requires a "
                "per-agent key",
            )
        manager.note_root_key_use(external_id)
        return 'root'

    raise HTTPException(401, "Invalid agent key")


@beacon_router.post("/beacon")
async def agent_beacon(body: BeaconRequest, request: Request):
    """
    Called periodically by deployed agents to:
    1. Register/update agent info
    2. Report task results
    3. Receive pending tasks

    Authenticated with the agent's own derived key (see ``c2.agent_keys``).
    """
    auth_mode = _authenticate_beacon(request, body.agent_id)

    sequence = agent_keys.parse_sequence(request.headers.get('X-Agent-Seq'))
    manager = get_agent_manager(request)
    if not manager.accept_sequence(body.agent_id, sequence):
        raise HTTPException(409, "Stale beacon sequence (replay rejected)")

    payload = body.model_dump(exclude_none=True)
    extra = payload.pop('metadata', None) or {}
    payload.pop('task_result', None)
    for key, value in extra.items():
        payload.setdefault(key, value)
    payload['auth_mode'] = auth_mode

    # Register or update agent
    agent = manager.register_from_beacon(payload)

    # Process task result if provided
    if body.task_result:
        tr = body.task_result
        manager.task_result(
            agent_id = agent.id,
            task_id  = tr.get('task_id', ''),
            output   = tr.get('output', ''),
            status   = tr.get('status', 'done'),
        )

    # Return pending tasks for this agent
    tasks = manager.get_pending_tasks(agent.id)

    # `sleep_sec`/`jitter_pct` are the canonical keys; the legacy `sleep` and
    # `jitter` names are kept for already-deployed implants.
    return {
        "agent_id":    agent.id,
        "tasks":       tasks,
        "sleep_sec":   agent.sleep,
        "jitter_pct":  agent.jitter,
        "sleep":       agent.sleep,
        "jitter":      agent.jitter,
        "server_time": utcnow().isoformat(),
    }


@router.post("/{agent_id}/claim")
async def claim_agent(agent_id: str, request: Request,
                      body: Optional[ClaimRequest] = None,
                      _actor: dict = operator_only):
    """Claim (or renew) exclusive work on a target."""
    mgr = get_agent_manager(request)
    if not mgr.get(agent_id):
        raise HTTPException(404, f"Agent '{agent_id}' not found")

    registry = get_claims(request)
    payload = body or ClaimRequest()
    result = registry.claim(
        agent_id, str(_actor.get('sub', '')),
        note=payload.note or '',
        ttl_min=payload.ttl_min or 30,
    )
    if not result['acquired']:
        raise HTTPException(409, result['reason'])

    mgr._audit_event('claim.acquired', agent_id=agent_id,
                     operator=str(_actor.get('sub', '')),
                     message=f"Claim {result['reason']} on {agent_id}",
                     data={'expires_at': (result.get('claim') or {}).get('expires_at')})
    return {'agent_id': agent_id, **result}


@router.delete("/{agent_id}/claim")
async def release_claim(agent_id: str, request: Request,
                        force: bool = Query(False),
                        _actor: dict = operator_only):
    """Release a claim. Only the owner may release unless ``force=true``."""
    registry = get_claims(request)
    operator = str(_actor.get('sub', ''))
    is_admin = str(_actor.get('role', '')).lower() == 'admin'
    result = registry.release(agent_id, operator,
                              force=force and is_admin)
    if not result['released']:
        raise HTTPException(403 if 'owned by' in result['reason'] else 404,
                            result['reason'])

    manager = get_agent_manager(request)
    manager._audit_event('claim.released', agent_id=agent_id, operator=operator,
                         message=f"Claim released on {agent_id}")
    return {'agent_id': agent_id, **result}


@router.get("/stats/summary")
async def stats_summary(request: Request):
    """Overall C2 statistics."""
    mgr = get_agent_manager(request)
    all_agents = mgr.list_all()
    return {
        "total":     len(all_agents),
        "active":    sum(1 for a in all_agents if a['status'] == 'active'),
        "sleeping":  sum(1 for a in all_agents if a['status'] == 'sleeping'),
        "dead":      sum(1 for a in all_agents if a['status'] == 'dead'),
        "windows":   sum(1 for a in all_agents if a['os_type'] == 'windows'),
        "linux":     sum(1 for a in all_agents if a['os_type'] == 'linux'),
        "admin":     sum(1 for a in all_agents if a['icon_state'] == 'admin'),
        "compromised": sum(1 for a in all_agents if a['icon_state'] == 'compromised'),
    }


# ── Enrolment and revocation ─────────────────────────────────────────────────

class EnrollRequest(BaseModel):
    agent_id: str = Field(..., min_length=1, max_length=64)


@router.post("/enroll")
async def enroll_agent(body: EnrollRequest, request: Request,
                       _actor: dict = operator_only):
    """Issue the per-agent beacon key for a planned implant.

    Derivation is deterministic, so this endpoint is a convenience: the operator
    pre-creates the identity, bakes the returned key into the implant, and the
    server never has to store a per-agent secret.
    """
    root_key = getattr(request.app.state.config, 'agent_key', '') or ''
    if not root_key:
        raise HTTPException(503, "No agent root key configured")
    try:
        key = agent_keys.derive_agent_key(root_key, body.agent_id)
    except agent_keys.AgentKeyError as exc:
        raise HTTPException(400, str(exc)) from exc

    payload = {
        'agent_id':   body.agent_id,
        'agent_key':  key,
        'fingerprint': agent_keys.key_fingerprint(key),
        'usage': (
            "Set X-Agent-Key to agent_key on every beacon. Send X-Agent-Seq "
            "with a monotonically increasing counter to block replay."
        ),
    }
    get_agent_manager(request)._audit_event(
        'agent.enrolled', agent_id=body.agent_id,
        operator=_actor.get('sub', ''),
        message=f"Beacon key issued for {body.agent_id}",
    )
    return payload


@router.post("/{agent_id}/revoke")
async def revoke_agent(agent_id: str, request: Request,
                       _actor: dict = operator_only):
    """Revoke an agent: its derived key stops working immediately."""
    mgr = get_agent_manager(request)
    if not mgr.get(agent_id) and not mgr.is_revoked(agent_id):
        # Allowing revocation of a not-yet-seen identity blocks a stolen
        # implant from ever enrolling.
        pass
    mgr.revoke(agent_id, operator=_actor.get('sub', ''))
    return {"agent_id": agent_id, "revoked": True}


@router.get("/{agent_id}/key")
async def agent_key_info(agent_id: str, request: Request,
                         _actor: dict = Depends(require_admin)):
    """Fingerprint (never the key) of an agent's derived key."""
    root_key = getattr(request.app.state.config, 'agent_key', '') or ''
    try:
        key = agent_keys.derive_agent_key(root_key, agent_id)
    except agent_keys.AgentKeyError as exc:
        raise HTTPException(400, str(exc)) from exc
    mgr = get_agent_manager(request)
    return {
        "agent_id":    agent_id,
        "fingerprint": agent_keys.key_fingerprint(key),
        "revoked":     mgr.is_revoked(agent_id),
    }
