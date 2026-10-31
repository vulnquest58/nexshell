#!/usr/bin/env python3
"""
NexShell v3 — Credentials API  (c2/api/credentials.py)
REST endpoints for the encrypted credential vault.
"""

from fastapi import APIRouter, HTTPException, Request, Query, Depends
from pydantic import BaseModel
from typing import List, Optional, Dict
import asyncio

from c2.auth import require_auth, require_operator

router = APIRouter(prefix="/credentials", tags=["credentials"],
                   dependencies=[Depends(require_auth)])

#: Reading or mutating secrets is an operator action, never a viewer one.
operator_only = Depends(require_operator)

#: Roles allowed to see decrypted secrets in list/detail responses.
SECRET_ROLES = ('admin', 'operator')


# ── Pydantic models ────────────────────────────────────────────────────────────

class CredentialCreate(BaseModel):
    agent_id:  Optional[str] = ''
    cred_type: str            = 'password'   # password/hash/ticket/token/key
    username:  str
    domain:    Optional[str]  = ''
    secret:    str
    hash_type: Optional[str]  = ''
    source:    Optional[str]  = 'manual'
    verified:  Optional[bool] = False
    reusable:  Optional[bool] = False

class CredentialUpdate(BaseModel):
    username:  Optional[str]  = None
    domain:    Optional[str]  = None
    secret:    Optional[str]  = None
    hash_type: Optional[str]  = None
    source:    Optional[str]  = None
    verified:  Optional[bool] = None
    reusable:  Optional[bool] = None


# ── Dependency ────────────────────────────────────────────────────────────────

def get_vault(request: Request):
    vault = getattr(request.app.state, 'vault', None)
    if vault is None:
        raise HTTPException(
            503,
            "Credential vault unavailable — install the 'cryptography' "
            "package and restart the C2 server",
        )
    return vault

async def _run_sync(fn, *args, **kwargs):
    """Run a synchronous blocking function in a thread pool."""
    loop = asyncio.get_running_loop()
    import functools
    return await loop.run_in_executor(None, functools.partial(fn, *args, **kwargs))


def _mask_secret(cred: dict, token_data: dict) -> dict:
    """Hide the decrypted secret from read-only operators."""
    role = str(token_data.get('role') or '').lower()
    if role in SECRET_ROLES:
        return cred
    masked = dict(cred)
    masked['secret'] = '***' if cred.get('secret') else ''
    return masked


# ── Endpoints ────────────────────────────────────────────────────────────────

@router.get("/")
async def list_credentials(
    request:    Request,
    token_data: dict = Depends(require_auth),
    agent_id:   Optional[str] = None,
    cred_type:  Optional[str] = None,
    verified:   Optional[bool] = None,
    limit:      int = Query(200, le=1000),
):
    """List credentials with optional filters (secrets masked for viewers)."""
    vault = get_vault(request)
    creds = await _run_sync(vault.get_all, agent_id=agent_id,
                            cred_type=cred_type, verified=verified)
    creds = [_mask_secret(cred, token_data) for cred in creds[:limit]]
    return {
        "total":       len(creds),
        "credentials": creds,
    }


@router.get("/search")
async def search_credentials(
    request:    Request,
    token_data: dict = Depends(require_auth),
    q: str = Query(..., min_length=1),
):
    """Search credentials by username, domain, or source."""
    vault = get_vault(request)
    creds = await _run_sync(vault.search, q)
    creds = [_mask_secret(cred, token_data) for cred in creds]
    return {"total": len(creds), "credentials": creds}


@router.get("/stats")
async def credential_stats(request: Request):
    """Credential count by type."""
    vault = get_vault(request)
    return await _run_sync(vault.stats)


@router.get("/{cred_id}")
async def get_credential(cred_id: str, request: Request,
                         token_data: dict = Depends(require_auth)):
    """Get a single credential by ID (secret masked for viewers)."""
    vault = get_vault(request)
    cred  = await _run_sync(vault.get, cred_id)
    if not cred:
        raise HTTPException(404, f"Credential '{cred_id}' not found")
    return _mask_secret(cred, token_data)


@router.post("/", status_code=201)
async def add_credential(body: CredentialCreate, request: Request,
                         _actor: dict = operator_only):
    """Add an encrypted credential to the vault (operator+)."""
    vault = get_vault(request)
    cred_id = await _run_sync(
        vault.add,
        agent_id  = body.agent_id or '',
        cred_type = body.cred_type,
        username  = body.username,
        secret    = body.secret,
        domain    = body.domain or '',
        hash_type = body.hash_type or '',
        source    = body.source or 'manual',
        verified  = body.verified or False,
        reusable  = body.reusable or False,
    )
    return {"id": cred_id, "status": "added"}


@router.patch("/{cred_id}")
async def update_credential(cred_id: str, body: CredentialUpdate, request: Request,
                            _actor: dict = operator_only):
    """Update credential fields (operator+)."""
    vault = get_vault(request)

    if not vault.get(cred_id):
        raise HTTPException(404, f"Credential '{cred_id}' not found")

    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    await _run_sync(vault.update, cred_id, **updates)
    return {"id": cred_id, "status": "updated"}


@router.delete("/{cred_id}")
async def delete_credential(cred_id: str, request: Request,
                            _actor: dict = operator_only):
    """Delete a credential (operator+)."""
    vault = get_vault(request)
    if not vault.get(cred_id):
        raise HTTPException(404, f"Credential '{cred_id}' not found")
    vault.delete(cred_id)
    return {"deleted": cred_id}


@router.post("/import/loot")
async def import_from_loot(request: Request, agent_id: Optional[str] = '',
                           _actor: dict = operator_only):
    """Import credentials from existing v2 loot table (operator+)."""
    vault = get_vault(request)
    count = await _run_sync(vault.import_from_loot, agent_id or '')
    return {"imported": count, "source": "loot_table"}


@router.get("/export/hashes")
async def export_hashes(request: Request, _actor: dict = operator_only):
    """Export NTLM hashes in hashcat format (operator+)."""
    from fastapi.responses import PlainTextResponse
    vault  = get_vault(request)
    hashes = await _run_sync(vault.get_all, cred_type='hash')
    lines  = [f"{h['username']}:{h['secret']}" for h in hashes]
    return PlainTextResponse("\n".join(lines), media_type="text/plain")


@router.get("/export/csv")
async def export_csv(request: Request, _actor: dict = operator_only):
    """Export all credentials as CSV including secrets (operator+)."""
    from fastapi.responses import StreamingResponse
    import csv, io

    vault = get_vault(request)
    creds = await _run_sync(vault.get_all)

    buf = io.StringIO()
    if creds:
        fields = ['id', 'agent_id', 'cred_type', 'username', 'domain',
                  'secret', 'hash_type', 'source', 'verified', 'reusable', 'created_at']
        writer = csv.DictWriter(buf, fieldnames=fields)
        writer.writeheader()
        for c in creds:
            writer.writerow({k: c.get(k, '') for k in fields})

    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=credentials.csv"}
    )
