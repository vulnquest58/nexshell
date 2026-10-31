#!/usr/bin/env python3
"""
NexShell v3 — Operator Deconfliction  (c2/claims.py)

Why this exists
---------------
An engagement is usually run by more than one operator. Nothing stopped two of
them from tasking the same host at the same time: duplicated enumeration, two
implants fighting over one box, and an audit trail that cannot answer "who was
working that target?".

A *claim* is an advisory lease on one target:

* the first operator to claim a target owns it until the lease expires;
* a second operator receives 409 with the owner and the expiry, instead of
  silently colliding;
* the owner can renew, release, or let it lapse;
* claims are advisory **by policy**, not by force: ``NEXSHELL_CLAIM_ENFORCE=1``
  makes a foreign claim block tasking; otherwise the colliding task is allowed
  but a ``claim.conflict`` entry is written to the audit chain.

Design notes
------------
* Lease-based, never permanent: an operator whose session dies must not freeze a
  target. Default TTL is 30 minutes, renewed on each claim.
* Claims live in SQLite so they survive a server restart and are visible to every
  operator regardless of which client they use (dashboard, TUI, CLI).
* The table is optional: when it is missing the registry degrades to "no
  claims", which is the pre-existing behaviour rather than a hard failure.
"""

import logging
import threading
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from core.timeutil import utcnow

logger = logging.getLogger('nexshell.c2.claims')

DEFAULT_TTL_MIN = 30
MAX_TTL_MIN = 8 * 60
ENFORCE_ENV = 'NEXSHELL_CLAIM_ENFORCE'


def _utcnow() -> datetime:
    """Naive UTC now — single source of truth in core.timeutil.

    Kept as a local alias because the rest of this module reads better with it;
    the lease comparison logic depends on naive values (see core/timeutil).
    """
    return utcnow()


def _stamp(moment: datetime) -> str:
    return moment.strftime('%Y-%m-%d %H:%M:%S')


def _parse(stamp: str) -> Optional[datetime]:
    try:
        return datetime.strptime(str(stamp), '%Y-%m-%d %H:%M:%S')
    except (TypeError, ValueError):
        return None


def enforce_enabled() -> bool:
    import os
    return str(os.environ.get(ENFORCE_ENV, '')).strip().lower() in (
        '1', 'true', 'yes', 'on')


def clamp_ttl(minutes) -> int:
    try:
        value = int(minutes)
    except (TypeError, ValueError):
        return DEFAULT_TTL_MIN
    return max(1, min(MAX_TTL_MIN, value))


class ClaimRegistry:
    """Lease-based target ownership backed by ``c2_claims``."""

    def __init__(self, db):
        self._db = db
        self._lock = threading.RLock()
        self._available: Optional[bool] = None

    # ── availability ─────────────────────────────────────────────────────────

    def available(self) -> bool:
        if self._available is not None:
            return self._available
        if self._db is None:
            self._available = False
            return False
        try:
            self._db._fetchone('SELECT agent_id FROM c2_claims LIMIT 1')
            self._available = True
        except Exception:
            self._available = False
        return self._available

    def reset_cache(self):
        self._available = None

    # ── reads ────────────────────────────────────────────────────────────────

    def _row(self, agent_id: str) -> Optional[Dict[str, Any]]:
        if not self.available():
            return None
        try:
            row = self._db._fetchone(
                'SELECT * FROM c2_claims WHERE agent_id=?', (agent_id,)
            )
        except Exception as exc:
            logger.debug('[claims] read failed: %s', exc)
            return None
        return dict(row) if row else None

    def _is_live(self, row: Optional[Dict[str, Any]]) -> bool:
        if not row:
            return False
        expires = _parse(row.get('expires_at', ''))
        return bool(expires and expires > _utcnow())

    def get(self, agent_id: str) -> Optional[Dict[str, Any]]:
        """Return the live claim for a target, or None."""
        row = self._row(agent_id)
        if not self._is_live(row):
            if row:
                self._purge(agent_id)          # expired: clear it lazily
            return None
        expires = _parse(row['expires_at'])
        return {
            'agent_id':   row['agent_id'],
            'operator':   row['operator'],
            'note':       row.get('note', ''),
            'claimed_at': row.get('claimed_at', ''),
            'expires_at': row.get('expires_at', ''),
            'expires_in': int((expires - _utcnow()).total_seconds()),
        }

    def list_all(self) -> List[Dict[str, Any]]:
        """Every live claim, newest first."""
        if not self.available():
            return []
        try:
            rows = self._db._fetchall(
                'SELECT * FROM c2_claims ORDER BY claimed_at DESC'
            )
        except Exception:
            return []
        claims = []
        for row in rows:
            claim = self.get(row['agent_id'])
            if claim:
                claims.append(claim)
        return claims

    # ── writes ───────────────────────────────────────────────────────────────

    def _purge(self, agent_id: str) -> None:
        try:
            self._db._execute(
                'DELETE FROM c2_claims WHERE agent_id=?', (agent_id,)
            )
        except Exception:
            pass

    def claim(self, agent_id: str, operator: str, note: str = '',
              ttl_min: int = DEFAULT_TTL_MIN) -> Dict[str, Any]:
        """Acquire or renew the lease on a target.

        Returns ``{acquired, claim, owner, reason}``. ``acquired`` is False when
        a different operator holds a live lease.
        """
        if not self.available():
            return {'acquired': True, 'claim': None, 'owner': '',
                    'reason': 'claims unavailable'}
        if not agent_id or not operator:
            return {'acquired': False, 'claim': None, 'owner': '',
                    'reason': 'agent_id and operator are required'}

        ttl = clamp_ttl(ttl_min)
        with self._lock:
            existing = self.get(agent_id)
            if existing and existing['operator'] != operator:
                return {
                    'acquired': False,
                    'claim': existing,
                    'owner': existing['operator'],
                    'reason': (f"{agent_id} is claimed by {existing['operator']} "
                               f"for another {max(0, existing['expires_in']) // 60}"
                               f" min"),
                }

            expires = _utcnow() + timedelta(minutes=ttl)
            try:
                self._db._execute("""
                    INSERT INTO c2_claims (agent_id, operator, note, claimed_at,
                                           expires_at)
                    VALUES (?,?,?,?,?)
                    ON CONFLICT(agent_id) DO UPDATE SET
                        operator   = excluded.operator,
                        note       = excluded.note,
                        claimed_at = excluded.claimed_at,
                        expires_at = excluded.expires_at
                """, (agent_id, operator, note or '', _stamp(_utcnow()),
                      _stamp(expires)))
            except Exception as exc:
                return {'acquired': False, 'claim': None, 'owner': '',
                        'reason': f'claim write failed: {exc}'}

        renewed = self.get(agent_id)
        return {'acquired': True, 'claim': renewed, 'owner': operator,
                'reason': 'renewed' if existing else 'acquired'}

    def release(self, agent_id: str, operator: str,
                force: bool = False) -> Dict[str, Any]:
        """Release a lease. Only the owner (or an admin pass) may release."""
        with self._lock:
            existing = self.get(agent_id)
            if not existing:
                return {'released': False, 'reason': 'not claimed'}
            if existing['operator'] != operator and not force:
                return {'released': False,
                        'reason': f"owned by {existing['operator']}"}
            self._purge(agent_id)
        return {'released': True, 'reason': 'released'}

    # ── enforcement ──────────────────────────────────────────────────────────

    def check(self, agent_id: str, operator: str) -> Dict[str, Any]:
        """Decide whether ``operator`` may act on ``agent_id``.

        Returns ``{allowed, owner, claim}``. A foreign live claim blocks only
        when enforcement is enabled; otherwise it is reported for the audit
        chain and the action proceeds.
        """
        claim = self.get(agent_id)
        if not claim or claim['operator'] == operator:
            return {'allowed': True, 'owner': claim['operator'] if claim else '',
                    'claim': claim}
        return {
            'allowed': not enforce_enabled(),
            'owner': claim['operator'],
            'claim': claim,
            'reason': (f"{agent_id} is claimed by {claim['operator']} "
                       f"({max(0, claim['expires_in']) // 60} min left)"),
        }

    def sweep_expired(self) -> int:
        """Drop lapsed leases. Returns how many were removed."""
        if not self.available():
            return 0
        removed = 0
        try:
            rows = self._db._fetchall('SELECT agent_id, expires_at FROM c2_claims')
        except Exception:
            return 0
        for row in rows:
            expires = _parse(row['expires_at'])
            if expires is None or expires <= _utcnow():
                self._purge(row['agent_id'])
                removed += 1
        return removed
