#!/usr/bin/env python3
"""
NexShell v3 — Plugins API  (c2/api/plugins.py)

REST endpoints for plugin discovery and execution.

Execution model
---------------
A plugin runs on the C2 side but drives the *target*, so it is handed a
:class:`ManagedAgent` — the same object the CLI hands a live ``Session``. For
beacon agents that means every ``self._exec(session, cmd)`` call is queued as a
task and resolved when the implant reports back, which is what makes plugins
work against HTTP/WebSocket implants that have no socket session.

Each run is registered in ``c2_tasks`` up front so the operator can poll
``GET /agents/{id}/tasks/{task_id}`` while the plugin is still working.
"""

import asyncio
import copy
import logging
import threading

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from typing import Any, Dict, List, Optional

from c2.auth import require_auth, require_admin, require_operator

logger = logging.getLogger('nexshell.c2.plugins')

router = APIRouter(prefix="/plugins", tags=["plugins"],
                   dependencies=[Depends(require_auth)])

#: Plugin execution runs code against a target — operator rights required.
operator_only = Depends(require_operator)


# ── Pydantic models ────────────────────────────────────────────────────────────

class PluginExecuteRequest(BaseModel):
    agent_id:    str
    plugin_name: str
    args:        List[str] = []
    parameters:  Dict[str, Any] = {}


class PluginExecuteResult(BaseModel):
    task_id:    str
    status:     str
    plugin:     str
    agent_id:   str


# ── Dependencies ──────────────────────────────────────────────────────────────

def get_plugin_registry(request: Request):
    """Get the shared PluginRegistry instance (loaded during startup)."""
    registry = getattr(request.app.state, 'plugin_registry', None)
    if registry:
        return registry
    try:
        from core.plugin import PluginRegistry
        registry = PluginRegistry()
        registry.discover()
        request.app.state.plugin_registry = registry
        return registry
    except Exception as e:
        raise HTTPException(500, f"Plugin system unavailable: {e}") from e


def get_agent_manager(request: Request):
    return request.app.state.agent_manager


def get_db(request: Request):
    return request.app.state.nex_db


# ── Endpoints ────────────────────────────────────────────────────────────────

@router.get("/")
async def list_plugins(
    request:  Request,
    category: Optional[str] = None,
    platform: Optional[str] = None,
):
    """List all auto-discovered plugins, optionally filtered."""
    def _get_plugins():
        reg = get_plugin_registry(request)
        plugins = []
        for p in _iter_plugins(reg):
            if category and getattr(p, 'category', '') != category:
                continue
            if platform and getattr(p, 'platform', 'all') not in ('all', platform):
                continue
            plugins.append({
                "name":        getattr(p, 'name',        ''),
                "description": getattr(p, 'description', ''),
                "author":      getattr(p, 'author',      'unknown'),
                "version":     getattr(p, 'version',     '1.0'),
                "platform":    getattr(p, 'platform',    'all'),
                "category":    getattr(p, 'category',    'custom'),
                "mitre_id":    getattr(p, 'mitre_id',    ''),
            })
        return sorted(plugins, key=lambda item: item['name'])

    loop = asyncio.get_running_loop()
    plugins = await loop.run_in_executor(None, _get_plugins)
    return {
        "total":   len(plugins),
        "plugins": plugins,
    }


@router.get("/integrity")
async def integrity_status(request: Request,
                           _actor: dict = Depends(require_admin)):
    """Verification report for the loaded plugin set and payload templates.

    Declared before ``/{plugin_name}`` so it is not swallowed by the
    plugin-detail route.
    """
    registry = get_plugin_registry(request)
    report = registry.integrity_report() if hasattr(registry, 'integrity_report') else []

    payload_report = []
    try:
        from payloads import PayloadLibrary
        payload_report = PayloadLibrary.verify()
    except Exception as exc:
        logger.warning("[integrity] payload verification failed: %s", exc)

    def _summarise(rows):
        counts = {}
        for row in rows:
            status = str(row.get('status', 'unknown'))
            counts[status] = counts.get(status, 0) + 1
        return counts

    return {
        'plugins': {
            'mode': registry._integrity_mode if hasattr(registry, '_integrity_mode') else None,
            'summary': _summarise(report),
            'files': report,
        },
        'payloads': {
            'summary': _summarise(payload_report),
            'files': payload_report,
        },
    }


@router.get("/categories/list")
async def list_categories(request: Request):
    """List every plugin category present in the registry."""
    reg = get_plugin_registry(request)
    return sorted({getattr(p, 'category', 'custom') for p in _iter_plugins(reg)})


@router.get("/{plugin_name}")
async def get_plugin(plugin_name: str, request: Request):
    """Get detailed information about a specific plugin."""
    reg    = get_plugin_registry(request)
    plugin = _find_plugin(reg, plugin_name)

    if not plugin:
        raise HTTPException(404, f"Plugin '{plugin_name}' not found")

    return {
        "name":        getattr(plugin, 'name',        ''),
        "description": getattr(plugin, 'description', ''),
        "author":      getattr(plugin, 'author',      'unknown'),
        "version":     getattr(plugin, 'version',     '1.0'),
        "platform":    getattr(plugin, 'platform',    'all'),
        "category":    getattr(plugin, 'category',    'custom'),
        "mitre_id":    getattr(plugin, 'mitre_id',    ''),
    }


@router.post("/execute")
async def execute_plugin(
    body:     PluginExecuteRequest,
    request:  Request,
    _actor:   dict = operator_only,
) -> PluginExecuteResult:
    """
    Execute a plugin against a connected agent.

    Returns immediately with a ``task_id``; the plugin runs in a worker thread.
    Poll ``GET /api/v1/agents/{agent_id}/tasks/{task_id}`` for the result.
    """
    reg = get_plugin_registry(request)
    mgr = get_agent_manager(request)

    plugin = _find_plugin(reg, body.plugin_name)
    if not plugin:
        raise HTTPException(404, f"Plugin '{body.plugin_name}' not found")

    agent = mgr.get(body.agent_id)
    if not agent:
        # Same distinction the task endpoint makes: a host found by a scan is a
        # real target, it simply has no implant to run the plugin on.
        from c2.api.agents import _is_discovered_target
        if _is_discovered_target(request, body.agent_id):
            raise HTTPException(
                409,
                "This target was discovered by a scan and has no implant, so a "
                "plugin cannot run on it. Run the plugin from an agent that can "
                "reach it, or deploy an agent on the host first.",
            )
        raise HTTPException(404, f"Agent '{body.agent_id}' not found")

    # Plugin execution is an action on the target: same gates as tasking.
    from c2.api.agents import enforce_claim, enforce_scope
    enforce_scope(request, agent, f'plugin:{plugin.name}')
    enforce_claim(request, agent, f'plugin:{plugin.name}', _actor)

    # Register the run before it starts so the operator can poll it.
    task_id = mgr.create_task_record(
        agent_id  = agent.id,
        command   = f"plugin:{plugin.name}",
        task_type = 'plugin',
        operator  = _actor.get('sub', 'operator'),
        status    = 'running',
    )

    threading.Thread(
        target=_run_plugin,
        kwargs=dict(
            task_id = task_id,
            plugin  = plugin,
            agent   = agent,
            args    = list(body.args or []),
            parameters = dict(body.parameters or {}),
            manager = mgr,
            db      = get_db(request),
        ),
        name=f"nxsh-plugin-{task_id}",
        daemon=True,
    ).start()

    return PluginExecuteResult(
        task_id  = task_id,
        status   = "running",
        plugin   = body.plugin_name,
        agent_id = body.agent_id,
    )


# ── Registry helpers ──────────────────────────────────────────────────────────

def _iter_plugins(reg) -> List[Any]:
    """Return plugin instances from any registry shape."""
    plugins = getattr(reg, '_plugins', None)
    if isinstance(plugins, dict):
        return list(plugins.values())
    plugins = getattr(reg, 'plugins', None)
    if isinstance(plugins, dict):
        return list(plugins.values())
    if hasattr(reg, 'list_all'):
        return list(reg.list_all())
    return []


def _find_plugin(reg, name: str):
    """Find a plugin by exact name, then by normalised name."""
    exact = reg.get(name) if hasattr(reg, 'get') else None
    if exact is not None:
        return exact
    normalised = str(name or '').replace('_', '-').lower()
    for plugin in _iter_plugins(reg):
        candidate = str(getattr(plugin, 'name', '')).replace('_', '-').lower()
        if candidate == normalised:
            return plugin
    return None


# ── Background execution ──────────────────────────────────────────────────────

def _run_plugin(task_id, plugin, agent, args, parameters, manager, db):
    """
    Execute a plugin against a :class:`ManagedAgent`.

    The plugin instance is shallow-copied per run: the registry holds one
    shared instance per plugin, and two concurrent runs must not overwrite each
    other's ``_session``/``_db``.
    """
    from core.event_bus import bus

    instance = copy.copy(plugin)
    instance._session = agent
    instance._db      = db

    bus.emit('plugin.started', plugin=plugin.name, task_id=task_id,
             agent_id=agent.id, severity='info',
             message=f"Plugin {plugin.name} started on "
                     f"{agent.hostname or agent.id}")

    output = ''
    status = 'done'

    try:
        extra_args = list(args) + [f"--{k}={v}" for k, v in parameters.items()]
        result = instance.run(agent, extra_args)
        output = str(result) if result else ''

        bus.emit('plugin.completed', plugin=plugin.name, task_id=task_id,
                 agent_id=agent.id, severity='success',
                 message=f"Plugin {plugin.name} completed",
                 output_preview=output[:500])

    except NotImplementedError:
        status = 'failed'
        output = (f"[!] Plugin {plugin.name} requires a live session "
                  f"(no active agent session)")
        bus.emit('plugin.failed', plugin=plugin.name, task_id=task_id,
                 agent_id=agent.id, severity='warning', message=output)

    except Exception as exc:
        status = 'failed'
        output = f"[!] Plugin error: {exc}"
        logger.exception("[plugins] %s failed on %s", plugin.name, agent.id)
        bus.emit('plugin.failed', plugin=plugin.name, task_id=task_id,
                 agent_id=agent.id, severity='error', message=str(exc))

    # Persist + broadcast the outcome through the manager (scoped to the agent).
    try:
        manager.task_result(agent.id, task_id, output, status)
    except Exception as exc:
        logger.error("[plugins] could not record result for %s: %s", task_id, exc)
