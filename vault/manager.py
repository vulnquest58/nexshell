#!/usr/bin/env python3
"""
NexShell v3 — Credential Vault Manager  (vault/manager.py)
Encrypted credential storage built on top of existing SQLite DB.

Usage:
    from vault.manager import CredentialVault
    from db import get_db

    vault = CredentialVault(get_db())
    cred_id = vault.add("agent-001", "password", "administrator", "P@ssw0rd", domain="corp.local")
    creds   = vault.get_all()
    results = vault.search("admin")
"""

import json
import uuid
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Dict

from vault.crypto import VaultKeyManager


# Fallback no-op context manager when db has no _lock
@contextmanager
def _NOOP_LOCK():
    yield


# ══════════════════════════════════════════════════════════════════════════════
#  CredentialVault
# ══════════════════════════════════════════════════════════════════════════════

class CredentialVault:
    """
    Encrypted credential store built on top of the NexShell SQLite DB.
    All secrets are encrypted with Fernet before storage.
    Works with the existing NexDB instance — no extra DB file needed.
    """

    CRED_TYPES = {'password', 'hash', 'ticket', 'token', 'key', 'cookie', 'other'}

    def __init__(self, db, key_path: str = None):
        """
        Args:
            db: NexDB instance (from db.database)
            key_path: path to vault.key (default: ~/.nexshell/vault.key)
        """
        self.db = db

        if key_path is None:
            from pathlib import Path
            key_path = str(Path.home() / '.nexshell' / 'vault.key')

        km          = VaultKeyManager(key_path)
        self.cipher = km.load_or_create()
        # One lock for the whole vault: the previous per-call RLock gave no
        # mutual exclusion at all (a fresh lock cannot exclude anything).
        self._lock  = threading.RLock()

    @property
    def available(self) -> bool:
        """True when the vault can encrypt/decrypt secrets."""
        return self.cipher is not None

    # ── Private helpers ───────────────────────────────────────────────────────

    def _get_conn(self):
        """Get SQLite connection from NexDB."""
        c = getattr(self.db, '_conn', None)
        if callable(c):
            return c()
        if c is not None:
            return c
        for attr in ('conn', '_db', '_connection', 'connection'):
            v = getattr(self.db, attr, None)
            if v is not None and not callable(v):
                return v
        raise RuntimeError("Cannot access NexDB internal connection")

    def _exec(self, sql: str, params: tuple = ()):
        """Execute a write query using NexDB's connection and lock."""
        db_lock = getattr(self.db, '_lock', None)
        with self._lock:
            if db_lock is not None:
                with db_lock:
                    conn = self._get_conn()
                    conn.execute(sql, params)
                    conn.commit()
                return
            conn = self._get_conn()
            conn.execute(sql, params)
            conn.commit()

    def _fetchall(self, sql: str, params: tuple = ()) -> list:
        """Execute a read query and return list of sqlite3.Row."""
        conn = self._get_conn()
        conn.row_factory = sqlite3.Row
        return conn.execute(sql, params).fetchall()

    def _fetchone(self, sql: str, params: tuple = ()):
        """Execute a read query and return first row."""
        rows = self._fetchall(sql, params)
        return rows[0] if rows else None

    def _decrypt_row(self, row: dict) -> dict:
        """Decrypt the secret_enc field in a credential dict."""
        enc = row.pop('secret_enc', None)
        if enc:
            row['secret'] = self.cipher.try_decrypt(
                enc if isinstance(enc, bytes) else enc.encode()
            ) or '<decryption failed>'
        else:
            row['secret'] = ''
        return row

    def _row_to_dict(self, row) -> dict:
        """Convert sqlite3.Row to a plain dict with decrypted secret."""
        d = dict(row)
        return self._decrypt_row(d)

    # ── CRUD ─────────────────────────────────────────────────────────────────

    def add(self, agent_id: str, cred_type: str, username: str, secret: str,
            domain: str = '', hash_type: str = '', source: str = 'manual',
            verified: bool = False, reusable: bool = False,
            expires_at: str = '', metadata: dict = None) -> str:
        """
        Add an encrypted credential.
        Returns the new credential ID.
        """
        if cred_type not in self.CRED_TYPES:
            cred_type = 'other'

        cred_id   = str(uuid.uuid4())
        secret_enc = self.cipher.encrypt(secret)

        self._exec("""
            INSERT INTO c2_credentials
            (id, agent_id, cred_type, username, domain, secret_enc,
             hash_type, source, verified, reusable, expires_at, metadata)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            cred_id, agent_id or '', cred_type, username, domain,
            secret_enc,
            hash_type, source,
            int(verified), int(reusable),
            expires_at,
            json.dumps(metadata or {})
        ))

        # Log to event bus if available
        try:
            from core.event_bus import bus
            bus.emit('cred.added', cred_id=cred_id, cred_type=cred_type,
                     username=username, agent_id=agent_id, source=source)
        except Exception:
            pass

        return cred_id

    def get(self, cred_id: str) -> Optional[Dict]:
        """Get a single credential by ID (decrypted)."""
        row = self._fetchone(
            "SELECT * FROM c2_credentials WHERE id = ?", (cred_id,)
        )
        return self._row_to_dict(dict(row)) if row else None

    def get_all(self, agent_id: Optional[str] = None,
                cred_type: Optional[str] = None,
                verified: Optional[bool] = None) -> List[Dict]:
        """Get credentials with optional filters (all decrypted)."""
        query  = "SELECT * FROM c2_credentials WHERE 1=1"
        params: list = []

        if agent_id:
            query += " AND agent_id = ?"
            params.append(agent_id)
        if cred_type:
            query += " AND cred_type = ?"
            params.append(cred_type)
        if verified is not None:
            query += " AND verified = ?"
            params.append(int(verified))

        query += " ORDER BY created_at DESC"
        rows   = self._fetchall(query, tuple(params))
        return [self._row_to_dict(dict(r)) for r in rows]

    def search(self, query_str: str) -> List[Dict]:
        """Full-text search across username, domain, source."""
        like = f"%{query_str}%"
        rows = self._fetchall("""
            SELECT * FROM c2_credentials
            WHERE username LIKE ? OR domain LIKE ? OR source LIKE ?
            ORDER BY created_at DESC LIMIT 200
        """, (like, like, like))
        return [self._row_to_dict(dict(r)) for r in rows]

    def update(self, cred_id: str, **kwargs) -> bool:
        """Update credential fields (re-encrypt if secret changes)."""
        allowed = {'username', 'domain', 'hash_type', 'source',
                   'verified', 'reusable', 'expires_at', 'metadata', 'secret'}
        sets, params = [], []

        for k, v in kwargs.items():
            if k not in allowed:
                continue
            if k == 'secret':
                sets.append("secret_enc = ?")
                params.append(self.cipher.encrypt(str(v)))
            elif k in ('verified', 'reusable'):
                sets.append(f"{k} = ?")
                params.append(int(v))
            elif k == 'metadata':
                sets.append("metadata = ?")
                params.append(json.dumps(v))
            else:
                sets.append(f"{k} = ?")
                params.append(v)

        if not sets:
            return False

        params.append(cred_id)
        self._exec(
            f"UPDATE c2_credentials SET {', '.join(sets)} WHERE id = ?",
            tuple(params)
        )
        return True

    def delete(self, cred_id: str) -> bool:
        """Delete a credential by ID."""
        self._exec("DELETE FROM c2_credentials WHERE id = ?", (cred_id,))
        return True

    def delete_all(self, agent_id: Optional[str] = None):
        """Delete all credentials, optionally filtered by agent."""
        if agent_id:
            self._exec("DELETE FROM c2_credentials WHERE agent_id = ?", (agent_id,))
        else:
            self._exec("DELETE FROM c2_credentials")

    # ── Bulk import ───────────────────────────────────────────────────────────

    def import_from_loot(self, agent_id: str = '') -> int:
        """
        Import credentials from existing v2 loot table.
        Parses common credential patterns.
        """
        import re
        rows = self._fetchall(
            "SELECT * FROM loot WHERE category IN ('credentials','creds','hash')"
        )

        count = 0
        patterns = [
            # username:password
            (r'^([^:]+):(.{4,})$',         'password'),
            # NTLM hash  aad3b435b51404eeaad3b435b51404ee:...
            (r'^([^:]+):([a-f0-9]{32}:[a-f0-9]{32})$', 'hash'),
        ]

        for row in rows:
            data = str(row['data']) if row else ''
            for line in data.splitlines():
                line = line.strip()
                for pattern, ctype in patterns:
                    m = re.match(pattern, line)
                    if m:
                        try:
                            self.add(
                                agent_id=str(row['session_id'] or agent_id),
                                cred_type=ctype,
                                username=m.group(1),
                                secret=m.group(2),
                                source=str(row['source'] or 'loot_import'),
                                hash_type='ntlm' if ctype == 'hash' else ''
                            )
                            count += 1
                        except Exception:
                            pass
                        break

        return count

    # ── Export ────────────────────────────────────────────────────────────────

    def export_csv(self, path: str, include_secrets: bool = True):
        """Export credentials to CSV."""
        import csv
        creds = self.get_all()
        if not creds:
            return 0

        if not include_secrets:
            for c in creds:
                c['secret'] = '***'

        with open(path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=[
                'id','agent_id','cred_type','username','domain',
                'secret','hash_type','source','verified','reusable','created_at'
            ])
            writer.writeheader()
            for c in creds:
                writer.writerow({k: c.get(k, '') for k in writer.fieldnames})

        return len(creds)

    def export_hashes(self, path: str):
        """Export NTLM hashes in hashcat format (user:hash)."""
        hashes = self.get_all(cred_type='hash')
        with open(path, 'w', encoding='utf-8') as f:
            for h in hashes:
                f.write(f"{h['username']}:{h['secret']}\n")
        return len(hashes)

    # ── Stats ─────────────────────────────────────────────────────────────────

    def stats(self) -> Dict[str, int]:
        """Count credentials by type."""
        rows = self._fetchall("""
            SELECT cred_type, COUNT(*) as cnt
            FROM c2_credentials GROUP BY cred_type
        """)
        result = {r['cred_type']: r['cnt'] for r in rows}
        result['total'] = sum(result.values())
        return result
