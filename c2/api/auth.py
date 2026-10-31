#!/usr/bin/env python3
"""
NexShell v3 — Auth API  (c2/api/auth.py)
Login, token refresh, operator management endpoints.
"""

from fastapi import APIRouter, HTTPException, Request, Depends
from pydantic import BaseModel
import re
from c2.auth import PasswordHasher, require_admin, require_auth

router = APIRouter(prefix="/auth", tags=["auth"])

# Verified against when the username does not exist so login timing does not
# reveal whether an account is present.
_DUMMY_HASH = PasswordHasher.hash("nexshell-dummy-password")


# ── Models ────────────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type:   str = "bearer"
    expires_in:   int
    username:     str
    role:         str

class CreateOperatorRequest(BaseModel):
    username: str
    password: str
    role:     str = "operator"   # admin / operator / viewer


# ── Helpers ───────────────────────────────────────────────────────────────────

def get_jwt_auth(request: Request):
    return request.app.state.jwt_auth

def get_db(request: Request):
    return request.app.state.nex_db

def get_config(request: Request):
    return request.app.state.config


# ── Endpoints ────────────────────────────────────────────────────────────────

@router.post("/login", response_model=TokenResponse)
async def login(body: LoginRequest, request: Request):
    """Authenticate operator and return JWT token."""
    jwt_auth = get_jwt_auth(request)
    db       = get_db(request)

    username = body.username.strip()
    if not username or not body.password:
        raise HTTPException(401, "Invalid credentials")

    limiter = getattr(request.app.state, 'login_limiter', None)
    client = request.client.host if request.client else 'unknown'
    limiter_key = f"{client}:{username.lower()}"
    if limiter:
        retry_after = limiter.retry_after(limiter_key)
        if retry_after:
            raise HTTPException(
                429, "Too many failed login attempts",
                headers={"Retry-After": str(retry_after)},
            )

    row = db.get_operator(username)
    stored = row.get('password_hash', '') if row else _DUMMY_HASH
    password_ok = PasswordHasher.verify(body.password, stored)
    if not row or not password_ok:
        if limiter:
            limiter.record_failure(limiter_key)
        raise HTTPException(401, "Invalid credentials")

    if limiter:
        limiter.reset(limiter_key)
    db.update_operator_login(username)

    token = jwt_auth.create_token(username, role=row.get('role', 'operator'))
    return TokenResponse(
        access_token = token,
        expires_in   = jwt_auth.expire_sec,
        username     = username,
        role         = row.get('role', 'operator'),
    )


@router.post("/refresh")
async def refresh_token(request: Request, token_data: dict = Depends(require_auth)):
    """Refresh the current token (get a new one with extended expiry)."""
    jwt_auth = get_jwt_auth(request)
    new_token = jwt_auth.create_token(
        token_data['sub'], role=token_data.get('role', 'operator')
    )
    return {"access_token": new_token, "token_type": "bearer"}


@router.post("/ws-ticket")
async def issue_ws_ticket(request: Request,
                         token_data: dict = Depends(require_auth)):
    """Issue a single-use, short-lived WebSocket handshake ticket.

    The dashboard exchanges its JWT for this ticket so the long-lived token
    never appears in a URL (proxy logs, browser history, Referer).
    """
    store = getattr(request.app.state, 'ws_tickets', None)
    if store is None:
        raise HTTPException(503, "WebSocket tickets unavailable")
    issued = store.issue(token_data.get('sub', ''),
                         token_data.get('role', 'operator'))
    return {
        'ticket':     issued['ticket'],
        'expires_in': issued['expires_in'],
        'ws_url':     "/ws/gui",
    }


@router.get("/me")
async def get_current_user(token_data: dict = Depends(require_auth)):
    """Get current operator info from token."""
    return {
        "username": token_data.get('sub'),
        "role":     token_data.get('role'),
        "exp":      token_data.get('exp'),
    }


@router.get("/operators")
async def list_operators(request: Request,
                         token_data: dict = Depends(require_admin)):
    """List operator accounts (admin only)."""
    return {"operators": get_db(request).list_operators()}


@router.post("/operators", status_code=201)
async def create_operator(body: CreateOperatorRequest, request: Request,
                          token_data: dict = Depends(require_admin)):
    """Create a new operator account (admin only)."""
    username = body.username.strip()
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,32}', username):
        raise HTTPException(400, "Username must be 3-32 chars: letters, digits, . _ -")
    if len(body.password) < 12:
        raise HTTPException(400, "Password must be at least 12 characters")
    if body.role not in ('admin', 'operator', 'viewer'):
        raise HTTPException(400, "Role must be admin, operator, or viewer")

    db = get_db(request)
    try:
        op_id = db.add_operator(username, PasswordHasher.hash(body.password), body.role)
    except Exception as e:
        if 'UNIQUE' in str(e).upper():
            raise HTTPException(409, f"Username '{username}' already exists")
        raise HTTPException(500, "Failed to create operator")

    return {"id": op_id, "username": username, "role": body.role}


@router.post("/apikey/generate")
async def generate_api_key(request: Request,
                           token_data: dict = Depends(require_admin)):
    """Generate a new API key (admin only)."""
    cfg = get_config(request)
    key = cfg.add_api_key()
    return {"api_key": key, "note": "Store this key securely — it won't be shown again"}
