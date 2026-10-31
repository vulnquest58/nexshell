#!/usr/bin/env python3
"""
NexShell — Evidence Framework  (evidence/collector.py)
Chain-of-custody evidence collection: SHA256 + timestamp + operator + host.

CLI:
    evidence add command "cat /etc/passwd" --output "<output>"
    evidence add file /path/to/file.txt
    evidence list
    evidence export /path/to/evidence_bundle.zip
"""

import os
import io
import json
import hashlib
import logging
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger('nexshell.evidence')

try:
    from db import get_db
    _DB_AVAILABLE = True
except ImportError:
    get_db = None
    _DB_AVAILABLE = False

from models import Evidence
from core.timeutil import utcnow

EVIDENCE_DIR = Path.home() / '.nexshell' / 'evidence'


# ══════════════════════════════════════════════════════════════════════════════
#  STORED EVIDENCE  — a row reloaded from the database
# ══════════════════════════════════════════════════════════════════════════════

class StoredEvidence:
    """A persisted evidence row.

    ``models.Evidence`` exposes ``sha256`` and ``id`` as *computed read-only
    properties* (hash of the in-memory content). Reloading a row into it raised
    ``AttributeError`` while setting those names, which a bare ``except``
    swallowed — so every restart silently emptied the evidence store and export
    bundles came out with zero items.

    This wrapper keeps the recorded hash verbatim (chain of custody must reflect
    what was captured, not what survived truncation) while offering the same
    surface the rest of the module uses.
    """

    __slots__ = ('id', 'type', 'sha256', 'data_text', 'host', 'session_id',
                 'operator', 'filename', 'note', 'ts', 'data')

    def __init__(self, row: Dict[str, Any]):
        self.id         = str(row.get('id') or '')
        self.type       = str(row.get('type') or 'unknown')
        self.sha256     = str(row.get('sha256') or '')
        self.data_text  = str(row.get('data_text') or '')
        self.host       = str(row.get('host') or '')
        self.session_id = int(row.get('session_id') or 0)
        self.operator   = str(row.get('operator') or '')
        self.filename   = str(row.get('filename') or '')
        self.note       = str(row.get('note') or '')
        self.ts         = str(row.get('ts') or '')
        self.data       = b''

    def to_dict(self) -> Dict[str, Any]:
        return {
            'id': self.id, 'type': self.type, 'sha256': self.sha256,
            'host': self.host, 'session_id': self.session_id,
            'operator': self.operator, 'filename': self.filename,
            'note': self.note, 'ts': self.ts,
            'data_preview': self.data_text[:200] if self.data_text else '',
        }


# ══════════════════════════════════════════════════════════════════════════════
#  EVIDENCE COLLECTOR
# ══════════════════════════════════════════════════════════════════════════════

class EvidenceCollector:
    """
    Collects, hashes, and stores evidence with full chain of custody.
    Every piece of evidence has: SHA256 + timestamp + operator + host + session.
    """

    def __init__(self):
        self._items: Dict[str, Evidence] = {}   # id → Evidence
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        self._load_from_db()

    # ── Collection methods ────────────────────────────────────────────────────

    def add_command(self, command: str, output: str,
                    host: str = "", session_id: int = 0,
                    operator: str = "", note: str = "") -> Evidence:
        """Capture a command + its output as evidence."""
        data_text = f"Command: {command}\n{'─'*60}\n{output}"
        e = Evidence(
            type='command',
            data_text=data_text,
            host=host,
            session_id=session_id,
            operator=operator,
            filename=f"cmd_{utcnow():%Y%m%d_%H%M%S}.txt",
            note=note or command[:80],
        )
        return self._store(e)

    def add_file(self, path: str,
                 host: str = "", session_id: int = 0,
                 operator: str = "", note: str = "") -> Evidence:
        """Capture a local file as evidence."""
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"File not found: {path}")
        data = p.read_bytes()
        e = Evidence(
            type='file',
            data=data,
            data_text=data.decode('utf-8', errors='replace')[:500],
            host=host,
            session_id=session_id,
            operator=operator,
            filename=p.name,
            note=note or str(p),
        )
        return self._store(e)

    def add_text(self, text: str, ev_type: str = "note",
                 host: str = "", session_id: int = 0,
                 operator: str = "", note: str = "") -> Evidence:
        """Capture any text snippet as evidence."""
        e = Evidence(
            type=ev_type,
            data_text=text,
            host=host,
            session_id=session_id,
            operator=operator,
            filename=f"{ev_type}_{utcnow():%Y%m%d_%H%M%S}.txt",
            note=note,
        )
        return self._store(e)

    def add_hash(self, hash_value: str, hash_type: str = "SHA256",
                 filename: str = "", host: str = "",
                 session_id: int = 0, operator: str = "") -> Evidence:
        """Record a file hash as evidence."""
        data_text = f"{hash_type}: {hash_value}\nFile: {filename}"
        e = Evidence(
            type='hash',
            data_text=data_text,
            host=host,
            session_id=session_id,
            operator=operator,
            filename=filename or f"hash_{hash_value[:8]}.txt",
            note=f"{hash_type} of {filename}",
        )
        return self._store(e)

    # ── Storage ───────────────────────────────────────────────────────────────

    def _store(self, e: Evidence) -> Evidence:
        self._items[e.id] = e
        # Save to disk
        ev_path = EVIDENCE_DIR / e.filename
        content = e.data or e.data_text.encode('utf-8', errors='replace')
        ev_path.write_bytes(content if isinstance(content, bytes) else content.encode())
        # Save metadata JSON
        meta_path = EVIDENCE_DIR / f"{e.id}_meta.json"
        meta_path.write_text(json.dumps(e.to_dict(), indent=2), encoding='utf-8')
        # Persist to DB
        self._persist(e)
        # Emit event
        try:
            from core.event_bus import bus, Events
            bus.emit(Events.EVIDENCE_ADDED,
                     ev_type=e.type, host=e.host, sha256=e.sha256[:16])
        except Exception:
            pass
        return e

    def _persist(self, e: Evidence):
        if not (_DB_AVAILABLE and get_db):
            return
        try:
            db = get_db()
            if hasattr(db, 'add_evidence'):
                db.add_evidence(e.to_dict())
        except Exception:
            pass

    def _load_from_db(self):
        if not (_DB_AVAILABLE and get_db):
            return
        try:
            db = get_db()
            if not hasattr(db, 'list_evidence'):
                return
            for row in db.list_evidence():
                record = StoredEvidence(row)
                if record.id:
                    self._items[record.id] = record
        except Exception as exc:
            # Never silently: an empty evidence store after a restart is a
            # chain-of-custody failure, not a cosmetic issue.
            logger.error("could not reload evidence from the database: %s", exc)

    # ── Export ────────────────────────────────────────────────────────────────

    def export_bundle(self, output_path: str) -> str:
        """
        Export all evidence as a ZIP bundle with manifest.
        Each file is named by its SHA256 for integrity verification.
        """
        manifest = {
            'exported': utcnow().isoformat(),
            'count':    len(self._items),
            'items':    [e.to_dict() for e in self._items.values()],
        }
        out = Path(output_path)
        with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as zf:
            # Add manifest
            zf.writestr('MANIFEST.json', json.dumps(manifest, indent=2))
            # Add each evidence file
            for e in self._items.values():
                content = e.data or e.data_text.encode('utf-8', errors='replace')
                if isinstance(content, str):
                    content = content.encode('utf-8', errors='replace')
                fname = f"{e.type}/{e.sha256[:16]}_{e.filename}"
                zf.writestr(fname, content)
                # Add per-item meta
                zf.writestr(f"meta/{e.sha256[:16]}.json",
                             json.dumps(e.to_dict(), indent=2))
        return str(out)

    # ── Signed export ─────────────────────────────────────────────────────────

    def export_signed_bundle(self, output_path: str,
                             operator: str = '',
                             extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Export evidence and *sign* the bundle with the operator key.

        The ZIP is written as usual, then a detached ``MANIFEST.sig`` is created:
        an Ed25519 signature over ``"<zip-name>:<sha256-of-zip>"``. A recipient
        holding the operator's public key can prove the bundle was produced by
        that operator and has not been altered since — which is what makes an
        evidence package admissible rather than merely convenient.

        Also records the audit-chain head inside the manifest, pinning the
        tamper-evident log at delivery time.

        Returns ``{path, sha256, signature, signed, ...}``.
        """
        bundle_path = Path(self.export_bundle(output_path))

        # Attach a manifest supplement *before* hashing, so the signature covers
        # the audit head and operator identity.
        head = self._audit_head()
        supplement = {
            'operator': operator,
            'exported': utcnow().isoformat(),
            'bundle':   bundle_path.name,
            'audit_head': head.get('fingerprint', ''),
            'audit_entries': head.get('entries', 0),
            'extra':    extra or {},
        }
        try:
            with zipfile.ZipFile(bundle_path, 'a') as zf:
                zf.writestr('BUNDLE.json', json.dumps(supplement, indent=2))
        except Exception:
            logger.debug("could not append BUNDLE.json to %s", bundle_path)

        digest = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
        result: Dict[str, Any] = {
            'path': bundle_path,
            'filename': bundle_path.name,
            'sha256': digest,
            'signed': False,
            'audit_head': supplement['audit_head'],
            'entries': len(self._items),
        }

        try:
            from core import integrity
            private_key = integrity.load_private_key()
            signature = integrity.sign_message(
                private_key, f"{bundle_path.name}:{digest}"
            )
            sig_path = bundle_path.with_suffix(bundle_path.suffix + '.sig')
            sig_path.write_text(json.dumps({
                'algorithm': 'ed25519',
                'subject':   f"{bundle_path.name}:{digest}",
                'signature': signature,
                'operator':  operator,
                'ts':        supplement['exported'],
            }, indent=2), encoding='utf-8')
            result.update({'signed': True, 'signature': signature,
                           'signature_file': str(sig_path)})
        except Exception as exc:
            # Unsigned is still a valid export; the caller reports the difference.
            result['sign_error'] = str(exc)
            logger.warning("evidence bundle not signed: %s", exc)

        if result['signed']:
            try:
                from core.event_bus import bus
                bus.emit('evidence.exported', operator=operator,
                         bundle=bundle_path.name, signed=True,
                         severity='success',
                         message=f"Signed evidence bundle {bundle_path.name} "
                                 f"({result['entries']} items)")
            except Exception:
                pass
        return result

    @staticmethod
    def _audit_head() -> Dict[str, Any]:
        """Best-effort audit-chain head for bundle pinning."""
        try:
            from db import get_db
            from c2.audit import AuditTrail, head_fingerprint
            trail = AuditTrail(get_db())
            head = trail.head_hash()
            return {'head_hash': head,
                    'fingerprint': head_fingerprint(head),
                    'entries': trail.count()}
        except Exception:
            return {}


    # ── Display ───────────────────────────────────────────────────────────────

    def list_all(self) -> str:
        if not self._items:
            return "  No evidence collected."
        lines = [
            f"\n  {'ID':<16} {'Type':<12} {'Host':<16} {'SHA256':<20} {'Note'}",
            f"  {'─'*16} {'─'*12} {'─'*16} {'─'*20} {'─'*30}",
        ]
        for e in sorted(self._items.values(), key=lambda x: x.ts):
            lines.append(
                f"  {e.id:<16} {e.type:<12} {(e.host or '—'):<16} "
                f"{e.sha256[:18]:<20} {(e.note or e.filename)[:30]}"
            )
        lines.append(f"\n  Total: {len(self._items)} items\n")
        return '\n'.join(lines)

    def get(self, ev_id: str) -> Optional[Evidence]:
        return self._items.get(ev_id)


# ══════════════════════════════════════════════════════════════════════════════
#  GLOBAL SINGLETON
# ══════════════════════════════════════════════════════════════════════════════

collector = EvidenceCollector()
