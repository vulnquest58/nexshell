#!/usr/bin/env python3
"""
NexShell v3 — Emergency Kill Switch  (c2/killswitch.py)

Why this exists
---------------
Every C2 framework needs one control that stops everything at once: the moment
an engagement is discovered, the laptop is lost, or the client says "stop now".
Without it the response is a manual scramble across listeners, tokens and
implants while the operator is under pressure.

What it does
------------
:meth:`KillSwitch.engage` performs a fixed, auditable sequence:

1. rotate the JWT secret — every issued operator token becomes invalid;
2. drop every GUI WebSocket client and clear the agent registry;
3. mark the application *sealed*, so middleware refuses all further API calls;
4. append a ``killswitch.engaged`` entry to the tamper-evident audit chain.

The seal is deliberately **not** reversible from the API: recovery requires a
process restart (and therefore local access), which is the property you want
when the reason you pressed it is "someone else may have my session".

Scope of "sealed"
-----------------
Only ``/api/v1/system/status`` and ``/api/v1/system/killswitch`` stay reachable
(reporting the sealed state). Everything else returns 503 with an explanatory
body, so an attacker holding a stolen cookie learns nothing new.
"""

import logging
import secrets
from datetime import datetime, timezone
from typing import Any, Dict, Optional

logger = logging.getLogger('nexshell.c2.killswitch')

#: Paths that stay reachable while sealed (prefixed, matched with startswith).
PUBLIC_WHEN_SEALED = (
    '/api/v1/system/status',
    '/api/v1/system/killswitch',
)

CONFIRM_TOKEN = 'SEAL'


class KillSwitch:
    """Holds the sealed state for one application instance."""

    def __init__(self):
        self.sealed = False
        self.sealed_at: Optional[str] = None
        self.sealed_by: str = ''
        self.reason: str = ''
        self.jwt_rotations = 0

    # ── State ────────────────────────────────────────────────────────────────

    def status(self) -> Dict[str, Any]:
        return {
            'sealed':      self.sealed,
            'sealed_at':   self.sealed_at,
            'sealed_by':   self.sealed_by,
            'reason':      self.reason,
            'jwt_rotations': self.jwt_rotations,
            'unseal':      'restart the C2 process',
        }

    def allows(self, path: str) -> bool:
        """True when ``path`` may still be served while sealed."""
        if not self.sealed:
            return True
        return any(str(path).startswith(prefix) for prefix in PUBLIC_WHEN_SEALED)

    # ── Engage ───────────────────────────────────────────────────────────────

    def engage(self, app, operator: str = '', reason: str = '',
               confirm: str = '') -> Dict[str, Any]:
        """Seal the deployment. Returns a summary of the actions taken."""
        if confirm != CONFIRM_TOKEN:
            raise ValueError(
                f"Confirmation must be the literal string '{CONFIRM_TOKEN}'"
            )
        if self.sealed:
            return {'already_sealed': True, **self.status()}

        actions = []

        # 1. Invalidate every issued operator token.
        try:
            jwt_auth = getattr(app.state, 'jwt_auth', None)
            if jwt_auth is not None:
                jwt_auth.secret = secrets.token_bytes(32)
                self.jwt_rotations += 1
                actions.append('rotated JWT secret (all tokens invalid)')
        except Exception as exc:                       # pragma: no cover
            logger.error("[killswitch] JWT rotation failed: %s", exc)

        # 2. Disconnect the operator surface and forget the fleet.
        manager = getattr(app.state, 'agent_manager', None)
        if manager is not None:
            try:
                cleared = len(manager.gui_clients_snapshot())
                manager.drop_all_clients()
                actions.append(f'disconnected {cleared} GUI client(s)')
            except Exception as exc:                   # pragma: no cover
                logger.error("[killswitch] WS teardown failed: %s", exc)
            try:
                agents = manager.list_all()
                manager.forget_all()
                actions.append(f'cleared {len(agents)} agent registration(s)')
            except Exception as exc:                   # pragma: no cover
                logger.error("[killswitch] agent clear failed: %s", exc)

        # 3. Seal.
        self.sealed = True
        self.sealed_at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        self.sealed_by = operator or 'unknown'
        self.reason = reason or 'operator initiated'
        actions.append('sealed: all API endpoints now return 503')

        # 4. Audit — the last entry before the seal.
        if manager is not None:
            try:
                manager._audit_event(
                    'killswitch.engaged', operator=operator, severity='critical',
                    message=f"Kill switch engaged by {operator or 'unknown'} "
                            f"({self.reason})",
                    data={'reason': self.reason, 'actions': actions},
                )
            except Exception:                          # pragma: no cover
                pass

        logger.critical("[killswitch] ENGAGED by %s — %s",
                        self.sealed_by, self.reason)
        return {'sealed': True, 'actions': actions, **self.status()}
