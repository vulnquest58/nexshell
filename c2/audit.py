#!/usr/bin/env python3
"""
NexShell v3 — Tamper-Evident Audit Trail  (c2/audit.py)

Why this exists
---------------
An engagement log is only worth something if it can be shown that nobody edited
it. A signed-off Red Team report that says "we touched these four hosts, in this
order, between these times" is defensible evidence; a mutable table is not.

Construction
------------
Every security-relevant action is appended to ``c2_audit`` as a hash-chained
entry::

    entry_hash = SHA-256(prev_hash + canonical(entry_without_hash))

``prev_hash`` of the first row is 64 zeros (genesis). Modifying, reordering or
deleting any row breaks the chain from that point on, and
:meth:`AuditTrail.verify` reports the first broken link.

The chain is not a substitute for an external timestamp: an attacker who can
rewrite the whole file can also recompute the whole chain. It *does* make silent
edits detectable when the head hash is recorded elsewhere (the report header, a
ticket, a signed evidence bundle — see :func:`head_fingerprint`).

Concurrency
-----------
Appends take the database write lock and read the current head inside it, so two
worker threads cannot fork the chain.
"""

import hashlib
import json
import logging
import threading
from datetime import datetime
from typing import Any, Dict, List, Optional

from core.timeutil import stamp

logger = logging.getLogger('nexshell.c2.audit')

GENESIS = '0' * 64

#: Events worth committing to the tamper-evident chain. Everything else stays in
#: the (cheap) ``c2_events`` log.
AUDITED_EVENTS = frozenset({
    'agent.registered', 'agent.removed', 'agent.revoked', 'agent.dead',
    'task.queued', 'task.done', 'task.failed', 'task.timeout',
    'plugin.started', 'plugin.completed', 'plugin.failed',
    'cred.added', 'cred.removed', 'cred.exported',
    'auth.login', 'auth.login.failed', 'operator.created',
    'scope.violation', 'scope.updated',
    'killswitch.engaged', 'audit.verify',
})


def _canonical(payload: Dict[str, Any]) -> str:
    """Deterministic serialisation — key order and spacing must never vary."""
    return json.dumps(payload, sort_keys=True, separators=(',', ':'),
                     default=str, ensure_ascii=False)


def _hash_entry(prev_hash: str, payload: Dict[str, Any]) -> str:
    material = (prev_hash + _canonical(payload)).encode()
    return hashlib.sha256(material).hexdigest()


def _now() -> str:
    """Audit timestamp — ``YYYY-MM-DD HH:MM:SS`` naive UTC (core.timeutil)."""
    return stamp()


def entry_payload(row: Dict[str, Any]) -> Dict[str, Any]:
    """The part of a row that the hash commits to (everything but the hashes)."""
    return {
        'event_type': str(row.get('event_type', '')),
        'source':     str(row.get('source', '')),
        'agent_id':   str(row.get('agent_id', '')),
        'operator':   str(row.get('operator', '')),
        'severity':   str(row.get('severity', 'info')),
        'message':    str(row.get('message', '')),
        'data':       row.get('data', '{}'),
        'ts':         str(row.get('ts', '')),
    }


# ══════════════════════════════════════════════════════════════════════════════
#  AuditTrail
# ══════════════════════════════════════════════════════════════════════════════

class AuditTrail:
    """Append-only, hash-chained log backed by ``c2_audit``."""

    def __init__(self, db):
        self._db = db
        self._lock = threading.RLock()
        self._available: Optional[bool] = None

    # ── Availability ───────────────────────────────��─────────────────────────

    def available(self) -> bool:
        """True when the ``c2_audit`` table exists."""
        if self._available is not None:
            return self._available
        if self._db is None:
            self._available = False
            return False
        try:
            self._db._fetchone("SELECT id FROM c2_audit LIMIT 1")
            self._available = True
        except Exception:
            self._available = False
        return self._available

    def reset_cache(self):
        self._available = None

    # ── Append ───────────────────────────────────────────────────────────────

    def head_hash(self) -> str:
        if not self.available():
            return GENESIS
        row = self._db._fetchone(
            "SELECT entry_hash FROM c2_audit ORDER BY id DESC LIMIT 1"
        )
        return row['entry_hash'] if row else GENESIS

    def append(self, event_type: str, *, source: str = '', agent_id: str = '',
               operator: str = '', severity: str = 'info', message: str = '',
               data: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        """Commit one entry. Returns the stored row, or None when unavailable."""
        if not event_type or not self.available():
            return None

        payload = entry_payload({
            'event_type': event_type,
            'source': source,
            'agent_id': agent_id,
            'operator': operator,
            'severity': str(severity or 'info').lower(),
            'message': message,
            'data': _canonical(data or {}),
            'ts': _now(),
        })

        with self._lock:
            try:
                with self._db._lock:
                    conn = self._db._conn()
                    # Read the head inside the write lock: two threads must not
                    # build their entry on the same predecessor.
                    row = conn.execute(
                        "SELECT entry_hash FROM c2_audit ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                    prev = row['entry_hash'] if row else GENESIS
                    entry_hash = _hash_entry(prev, payload)
                    conn.execute("""
                        INSERT INTO c2_audit
                            (event_type, source, agent_id, operator, severity,
                             message, data, ts, prev_hash, entry_hash)
                        VALUES (?,?,?,?,?,?,?,?,?,?)
                    """, (
                        payload['event_type'], payload['source'],
                        payload['agent_id'], payload['operator'],
                        payload['severity'], payload['message'],
                        payload['data'], payload['ts'], prev, entry_hash,
                    ))
                    conn.commit()
                return {**payload, 'prev_hash': prev,
                        'entry_hash': entry_hash}
            except Exception as exc:
                logger.error("[audit] append failed for %s: %s", event_type, exc)
                return None

    def append_event(self, event_name: str, data: Optional[Dict[str, Any]] = None):
        """Append if the event is in :data:`AUDITED_EVENTS`."""
        if event_name not in AUDITED_EVENTS:
            return None
        data = data or {}
        return self.append(
            event_name,
            source=str(data.get('source', '') or ''),
            agent_id=str(data.get('agent_id', '') or ''),
            operator=str(data.get('operator', '') or ''),
            severity=str(data.get('severity', 'info') or 'info'),
            message=str(data.get('message', '') or ''),
            data={k: v for k, v in data.items()
                  if k not in ('source', 'agent_id', 'operator', 'severity',
                               'message')},
        )

    # ── Read ─────────────────────────────────────────────────────────────────

    def recent(self, limit: int = 100, agent_id: Optional[str] = None,
               event_type: Optional[str] = None) -> List[Dict[str, Any]]:
        if not self.available():
            return []
        query = "SELECT * FROM c2_audit WHERE 1=1"
        params: list = []
        if agent_id:
            query += " AND agent_id=?"
            params.append(agent_id)
        if event_type:
            query += " AND event_type=?"
            params.append(event_type)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))
        try:
            rows = self._db._fetchall(query, tuple(params))
        except Exception as exc:
            logger.error("[audit] read failed: %s", exc)
            return []
        entries = []
        for row in rows:
            item = dict(row)
            try:
                item['data'] = json.loads(item.get('data') or '{}')
            except (TypeError, ValueError):
                item['data'] = {}
            entries.append(item)
        return entries

    def count(self) -> int:
        if not self.available():
            return 0
        row = self._db._fetchone("SELECT COUNT(*) AS n FROM c2_audit")
        return int(row['n']) if row else 0

    # ── Verify ───────────────────────────────────────────────────────────────

    def verify(self) -> Dict[str, Any]:
        """Walk the chain and report integrity.

        Returns ``{ok, entries, first_bad_id, reason, head_hash}``. ``ok`` is
        False as soon as one link does not match, which is what a deleted,
        edited or reordered row looks like.
        """
        if not self.available():
            return {'ok': False, 'entries': 0, 'first_bad_id': None,
                    'reason': 'audit table unavailable', 'head_hash': None}

        try:
            rows = self._db._fetchall("SELECT * FROM c2_audit ORDER BY id ASC")
        except Exception as exc:
            return {'ok': False, 'entries': 0, 'first_bad_id': None,
                    'reason': f'read failed: {exc}', 'head_hash': None}

        prev = GENESIS
        for row in rows:
            item = dict(row)
            if item.get('prev_hash') != prev:
                return {
                    'ok': False, 'entries': len(rows),
                    'first_bad_id': item.get('id'),
                    'reason': 'prev_hash does not match the previous entry',
                    'head_hash': prev,
                }
            expected = _hash_entry(prev, entry_payload(item))
            if item.get('entry_hash') != expected:
                return {
                    'ok': False, 'entries': len(rows),
                    'first_bad_id': item.get('id'),
                    'reason': 'entry_hash mismatch (row edited)',
                    'head_hash': prev,
                }
            prev = item['entry_hash']

        return {'ok': True, 'entries': len(rows), 'first_bad_id': None,
                'reason': '', 'head_hash': prev}


def head_fingerprint(head_hash: str) -> str:
    """Short display form of a chain head (for reports and tickets)."""
    if not head_hash:
        return 'genesis'
    return f"{head_hash[:16]}…{head_hash[-8:]}"
