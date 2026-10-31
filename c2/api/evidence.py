#!/usr/bin/env python3
"""
NexShell v3 — Loot & Evidence API  (c2/api/evidence.py)

Exposes the collection half of the data model that the dashboard could not see:
harvested loot, findings and chain-of-custody evidence — plus a signed bundle
export.

Loot bodies may be encrypted at rest (:mod:`core.atrest`); the database layer
decrypts transparently, so responses here are always the plaintext view. A value
sealed with a different key is returned as an explicit marker rather than being
hidden, which keeps a wrong-key deployment diagnosable.
"""

import logging
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from c2.auth import require_auth, require_operator

logger = logging.getLogger('nexshell.c2.evidence')

router = APIRouter(tags=["evidence"],
                   dependencies=[Depends(require_auth)])

operator_only = Depends(require_operator)


def _db(request: Request):
    db = getattr(request.app.state, 'nex_db', None)
    if db is None:
        raise HTTPException(503, "Database unavailable")
    return db


# ── Loot ──────────────────────────────────────────────────────────────────────

@router.get("/loot/")
async def list_loot(
    request: Request,
    category: Optional[str] = None,
    host: Optional[str] = None,
    limit: int = Query(200, ge=1, le=2000),
):
    """Loot items with encrypted bodies transparently decrypted."""
    db = _db(request)
    rows = db.search_loot(category=category, host=host)
    return {
        'total': len(rows),
        'loot': rows[:limit],
        'encrypted_at_rest': _atrest_policy(),
    }


@router.get("/loot/summary")
async def loot_summary(request: Request):
    db = _db(request)
    return {
        'by_category': db.get_loot_summary(),
        'encrypted_at_rest': _atrest_policy(),
    }


def _atrest_policy() -> Dict[str, Any]:
    try:
        from core import atrest
        return {'available': atrest.available(), 'policy': atrest.policy()}
    except Exception:
        return {'available': False, 'policy': 'unknown'}


# ── Findings ──────────────────────────────────────────────────────────────────

@router.get("/findings/")
async def list_findings(
    request: Request,
    severity: Optional[str] = None,
    host: Optional[str] = None,
    limit: int = Query(300, ge=1, le=2000),
):
    db = _db(request)
    rows = db.list_findings(severity=severity, host=host)
    return {'total': len(rows), 'findings': rows[:limit]}


# ── Evidence ──────────────────────────────────────────────────────────────────

@router.get("/evidence/")
async def list_evidence(
    request: Request,
    host: Optional[str] = None,
    ev_type: Optional[str] = None,
    limit: int = Query(200, ge=1, le=2000),
):
    """Chain-of-custody items (previews decrypted for operators)."""
    db = _db(request)
    rows = db.list_evidence(host=host, ev_type=ev_type)
    return {'total': len(rows), 'evidence': rows[:limit]}


class EvidenceExportRequest(BaseModel):
    operator: Optional[str] = Field(default='', max_length=64)
    note: Optional[str] = Field(default='', max_length=200)


@router.post("/evidence/export")
async def export_evidence(request: Request, body: EvidenceExportRequest,
                          _actor: dict = operator_only):
    """Build a ZIP bundle and sign it with the operator's Ed25519 key.

    Returns the signature metadata plus a one-shot download token; the caller
    then fetches ``GET /evidence/download/{token}``.
    """
    db = _db(request)

    # Point the collector at this application's database rather than the
    # process-wide singleton, so a multi-instance deployment cannot cross-read.
    #
    # TRAP: ``evidence.collector`` is shadowed on the package by the singleton
    # instance of the same name, so ``import evidence.collector as m`` binds the
    # instance. Resolve the real module through ``sys.modules``.
    try:
        import importlib
        import sys

        collector_mod = sys.modules.get('evidence.collector') or \
            importlib.import_module('evidence.collector')
        from evidence import EvidenceCollector

        collector_mod.get_db = lambda: db
        collector = EvidenceCollector()
    except Exception as exc:
        raise HTTPException(500, f"Evidence collector unavailable: {exc}") from exc

    token = uuid.uuid4().hex
    target = Path(tempfile.gettempdir()) / f"nexshell-evidence-{token}.zip"

    try:
        result = collector.export_signed_bundle(
            str(target),
            operator=body.operator or _actor.get('sub', ''),
            extra={'note': body.note or '',
                   'requested_by': _actor.get('sub', '')},
        )
    except Exception as exc:
        logger.exception("[evidence] export failed")
        raise HTTPException(500, f"Export failed: {exc}") from exc

    cache = _download_cache(request)
    cache[token] = {
        'path': str(result['path']),
        'filename': result['filename'],
        'sha256': result['sha256'],
        'signature': result.get('signature'),
        'signed': result.get('signed', False),
    }

    manager = getattr(request.app.state, 'agent_manager', None)
    if manager is not None:
        manager._audit_event(
            'evidence.exported', operator=_actor.get('sub', ''),
            severity='success' if result.get('signed') else 'warning',
            message=f"Evidence bundle exported "
                    f"({'signed' if result.get('signed') else 'UNSIGNED'})",
            data={'sha256': result['sha256'], 'entries': result['entries'],
                  'signed': result.get('signed', False)},
        )

    return {
        'token':      token,
        'filename':   result['filename'],
        'sha256':     result['sha256'],
        'signed':     bool(result.get('signed')),
        'signature':  result.get('signature'),
        'sign_error': result.get('sign_error'),
        'entries':    result['entries'],
        'audit_head': result.get('audit_head', ''),
        'download':   f"/api/v1/evidence/download/{token}",
    }


@router.get("/evidence/download/{token}")
async def download_evidence(token: str, request: Request,
                            _actor: dict = operator_only):
    """Serve a previously built bundle exactly once."""
    cache = _download_cache(request)
    item = cache.pop(token, None)
    if not item:
        raise HTTPException(404, "Export not found or already downloaded")
    path = Path(item['path'])
    if not path.exists():
        raise HTTPException(410, "Bundle no longer on disk")
    return FileResponse(path, media_type='application/zip',
                        filename=item['filename'])


def _download_cache(request: Request) -> Dict[str, Dict[str, Any]]:
    cache = getattr(request.app.state, 'evidence_downloads', None)
    if cache is None:
        cache = {}
        request.app.state.evidence_downloads = cache
    return cache
