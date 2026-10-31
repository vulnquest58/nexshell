#!/usr/bin/env python3
"""
NexShell v3 — WebSocket API  (c2/api/ws.py)
Real-time bidirectional communication between GUI clients and C2 server.

Endpoints:
    WS /ws/gui              — GUI client connection (receives all events)
    WS /ws/agent/{agent_id} — Agent implant connection (HTTP tunnel upgrade)

Delivery note
-------------
EventBus handlers run on short-lived worker threads, so pushes are marshalled
to the server loop through :mod:`c2.loop` instead of calling
``asyncio.get_event_loop()`` off-thread (which used to fail silently and drop
every live event).
"""

import json
import uuid
import hmac
import logging
from typing import Dict, Any
from datetime import datetime

from c2 import loop as _loop
from core.timeutil import utcnow

logger = logging.getLogger('nexshell.c2.ws')

try:
    from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Depends
    from c2.auth import require_auth
    router = APIRouter(tags=["websocket"])
except ImportError:
    router = None


# ══════════════════════════════════════════════════════════════════════════════
#  Connection Manager
# ══════════════════════════════════════════════════════════════════════════════

class ConnectionManager:
    """Manages all active WebSocket connections."""

    def __init__(self):
        self.gui_clients:   Dict[str, Any] = {}   # client_id → WebSocket
        self.agent_clients: Dict[str, Any] = {}   # agent_id  → WebSocket

    async def connect_gui(self, websocket, client_id: str):
        await websocket.accept()
        self.gui_clients[client_id] = websocket
        logger.info(f"[WS] GUI client connected: {client_id}")

    def disconnect_gui(self, client_id: str):
        self.gui_clients.pop(client_id, None)
        logger.info(f"[WS] GUI client disconnected: {client_id}")

    async def connect_agent(self, websocket, agent_id: str):
        await websocket.accept()
        self.agent_clients[agent_id] = websocket
        logger.info(f"[WS] Agent connected via WS: {agent_id}")

    def disconnect_agent(self, agent_id: str):
        self.agent_clients.pop(agent_id, None)

    async def broadcast_gui(self, message: dict):
        """Send JSON message to all GUI clients."""
        payload = json.dumps(message, default=str)
        dead    = []
        for cid, ws in list(self.gui_clients.items()):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(cid)
        for cid in dead:
            self.disconnect_gui(cid)

    async def send_to_agent(self, agent_id: str, message: dict) -> bool:
        """Send command to specific agent WebSocket."""
        ws = self.agent_clients.get(agent_id)
        if not ws:
            return False
        try:
            await ws.send_text(json.dumps(message, default=str))
            return True
        except Exception:
            self.disconnect_agent(agent_id)
            return False

    @property
    def gui_count(self) -> int:
        return len(self.gui_clients)

    @property
    def agent_count(self) -> int:
        return len(self.agent_clients)


# Global manager instance
ws_manager = ConnectionManager()


# ══════════════════════════════════════════════════════════════════════════════
#  Wire EventBus → WebSocket broadcast
# ══════════════════════════════════════════════════════════════════════════════

def wire_event_bus_to_ws():
    """
    Subscribe to ALL NexShell events and forward them to connected GUI clients.
    Called once on server startup.

    The handler runs on the EventBus worker thread, so the coroutine is handed
to the server loop; if no loop is registered the event is simply skipped.
    """
    try:
        from core.event_bus import bus

        def _broadcast_handler(event):
            if not ws_manager.gui_clients:
                return
            msg = {
                'type':     'event',
                'event':    event.name,
                'ts':       event.ts,
                'severity': event.data.get('severity', 'info'),
                'data':     event.data,
            }
            _loop.submit(ws_manager.broadcast_gui(msg))

        bus.on_any(_broadcast_handler)
        logger.info("[WS] EventBus -> WebSocket bridge active")
        return _broadcast_handler

    except Exception as e:
        logger.debug(f"[WS] EventBus wire failed: {e}")
        return None


def unwire_event_bus_to_ws(handler) -> bool:
    """Detach the bridge created by :func:`wire_event_bus_to_ws`."""
    if handler is None:
        return False
    try:
        from core.event_bus import bus
        bus.off_any(handler)
        return True
    except Exception:
        return False


# ══════════════════════════════════════════════════════════════════════════════
#  FastAPI WebSocket Endpoints
# ══════════════════════════════════════════════════════════════════════════════

def _gui_token_payload(websocket):
    """Validate a GUI WebSocket handshake and return its payload (or None).

    Two mechanisms are accepted, in this order:

    1. ``POST /api/v1/auth/ws-ticket`` issues a single-use ticket with a
       ~30s TTL. The client passes ``?ticket=…`` — it is worthless after the
       handshake, so proxy/access logs cannot replay it.
    2. The legacy ``?token=<JWT>`` / ``Authorization: Bearer`` path is still
       accepted for existing clients, but the dashboard uses tickets.
    """
    store = getattr(websocket.app.state, 'ws_tickets', None)
    ticket = websocket.query_params.get('ticket', '')
    if ticket and store is not None:
        return store.consume(ticket)

    token = websocket.query_params.get('token', '')
    if not token:
        auth = websocket.headers.get('authorization', '')
        if auth.lower().startswith('bearer '):
            token = auth[7:]
    if not token:
        return None
    try:
        return websocket.app.state.jwt_auth.verify_token(token)
    except Exception:
        return None


def _gui_token_valid(websocket) -> bool:
    """Backwards-compatible boolean form of :func:`_gui_token_payload`."""
    return _gui_token_payload(websocket) is not None


def _agent_key_valid(websocket) -> bool:
    """Validate the shared agent key for agent WebSockets."""
    expected = getattr(websocket.app.state.config, 'agent_key', '')
    if not expected:
        return True
    supplied = (websocket.query_params.get('key', '')
                or websocket.headers.get('x-agent-key', ''))
    return hmac.compare_digest(supplied, expected)


if router:
    @router.websocket("/ws/gui")
    async def gui_websocket(websocket: WebSocket):
        """
        GUI client WebSocket endpoint.
        Receives all real-time events from the C2 server.
        """
        payload = _gui_token_payload(websocket)
        if not payload:
            await websocket.close(code=4401)
            return
        role = str(payload.get('role') or '').lower()

        client_id   = str(uuid.uuid4())[:8]
        agent_manager = websocket.app.state.agent_manager

        await ws_manager.connect_gui(websocket, client_id)

        # Register client in AgentManager for direct broadcasts
        agent_manager.add_gui_client(client_id, websocket)

        try:
            # Send initial state
            await websocket.send_text(json.dumps({
                'type':   'init',
                'agents': agent_manager.list_all(),
                'stats':  agent_manager.active_count(),
                'role':   role,
                'ts':     utcnow().isoformat(),
            }, default=str))

            # Keep connection alive — receive pings / GUI commands
            while True:
                try:
                    raw  = await websocket.receive_text()
                    data = json.loads(raw)
                    await _handle_gui_message(data, websocket, agent_manager, role)
                except json.JSONDecodeError:
                    pass

        except WebSocketDisconnect:
            pass
        finally:
            ws_manager.disconnect_gui(client_id)
            agent_manager.remove_gui_client(client_id)


    @router.websocket("/ws/agent/{agent_id}")
    async def agent_websocket(websocket: WebSocket, agent_id: str):
        """
        Agent implant WebSocket endpoint.
        Agents connect here for persistent C2 communication.
        """
        if not _agent_key_valid(websocket):
            await websocket.close(code=4401)
            return

        agent_manager = websocket.app.state.agent_manager

        await ws_manager.connect_agent(websocket, agent_id)

        try:
            # Wait for registration beacon
            raw  = await websocket.receive_text()
            data = json.loads(raw)

            if data.get('type') == 'register':
                agent = agent_manager.register_from_beacon(data, transport_session=None)
                await websocket.send_text(json.dumps({
                    'type':     'registered',
                    'agent_id': agent.id,
                    'sleep':    10,
                    'jitter':   20,
                }))

            # Main agent loop
            while True:
                raw  = await websocket.receive_text()
                data = json.loads(raw)

                msg_type = data.get('type', '')

                if msg_type == 'beacon':
                    # Return pending tasks
                    tasks = agent_manager.get_pending_tasks(agent_id)
                    await websocket.send_text(json.dumps({
                        'type':  'tasks',
                        'tasks': tasks,
                    }))

                elif msg_type == 'task_result':
                    agent_manager.task_result(
                        agent_id = agent_id,
                        task_id  = data.get('task_id', ''),
                        output   = data.get('output', ''),
                        status   = data.get('status', 'done'),
                    )
                    await websocket.send_text(json.dumps({'type': 'ack'}))

                elif msg_type == 'ping':
                    await websocket.send_text(json.dumps({'type': 'pong'}))

        except WebSocketDisconnect:
            pass
        except Exception as e:
            logger.debug(f"[WS] Agent {agent_id} error: {e}")
        finally:
            ws_manager.disconnect_agent(agent_id)
            # Mark agent as dead and persist the transition.
            agent = agent_manager.get(agent_id)
            if agent and agent.status != 'dead':
                agent.status = 'dead'
                try:
                    agent_manager._persist_agent(agent)
                except Exception:
                    pass


    @router.get("/ws/stats", dependencies=[Depends(require_auth)])
    async def ws_stats():
        """WebSocket connection statistics."""
        return {
            'gui_clients':   ws_manager.gui_count,
            'agent_clients': ws_manager.agent_count,
        }


async def _handle_gui_message(data: dict, websocket, agent_manager,
                              role: str = 'viewer'):
    """Handle messages from GUI clients (commands, plugin requests, etc.).

    The GUI protocol applies the same role model as the REST API: only
    operators and admins may task an agent.
    """
    msg_type = data.get('type', '')

    if msg_type == 'task':
        if str(role or '').lower() not in ('admin', 'operator'):
            await websocket.send_text(json.dumps({
                'type':  'error',
                'error': 'operator role required to task an agent',
            }))
            return

        agent_id = data.get('agent_id', '')
        command  = data.get('command', '')
        if agent_id and command:
            task_id = agent_manager.send_task(agent_id, command)
            await websocket.send_text(json.dumps({
                'type':    'task_queued',
                'task_id': task_id,
                'agent_id': agent_id,
            }))

    elif msg_type == 'ping':
        await websocket.send_text(json.dumps({'type': 'pong'}))

    elif msg_type == 'refresh':
        await websocket.send_text(json.dumps({
            'type':   'agents',
            'agents': agent_manager.list_all(),
        }, default=str))
