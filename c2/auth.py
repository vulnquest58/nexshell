#!/usr/bin/env python3
"""
NexShell v3 — JWT Authentication  (c2/auth.py)
JWT token creation + verification + API key support.
"""

import hashlib
import hmac
import json
import time
import base64
import secrets
import threading
from typing import Optional, Dict


# ══════════════════════════════════════════════════════════════════════════════
#  Simple JWT implementation (no external deps for stdlib fallback)
# ══════════════════════════════════════════════════════════════════════════════

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()

def _b64url_decode(s: str) -> bytes:
    pad = 4 - len(s) % 4
    return base64.urlsafe_b64decode(s + '=' * pad)


class JWTAuth:
    """
    Minimal JWT HS256 implementation — zero external dependencies.
    Falls back to python-jose if installed.
    """

    ALGORITHM = 'HS256'

    def __init__(self, secret_key: str, expire_hours: int = 12):
        self.secret     = secret_key.encode()
        self.expire_sec = expire_hours * 3600

    def _sign(self, message: str) -> str:
        sig = hmac.new(self.secret, message.encode(), hashlib.sha256).digest()
        return _b64url_encode(sig)

    def create_token(self, username: str, role: str = 'operator') -> str:
        """Create a signed JWT token."""
        header  = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        payload = _b64url_encode(json.dumps({
            "sub":  username,
            "role": role,
            "iat":  int(time.time()),
            "exp":  int(time.time()) + self.expire_sec,
        }).encode())
        message   = f"{header}.{payload}"
        signature = self._sign(message)
        return f"{message}.{signature}"

    def verify_token(self, token: str) -> Optional[Dict]:
        """Verify token signature and expiry. Returns payload dict or None."""
        try:
            parts = token.split('.')
            if len(parts) != 3:
                return None
            header, payload, sig = parts
            header_data = json.loads(_b64url_decode(header))
            if (header_data.get('alg') != self.ALGORITHM
                    or header_data.get('typ') != 'JWT'):
                return None
            expected = self._sign(f"{header}.{payload}")
            if not hmac.compare_digest(sig, expected):
                return None
            data = json.loads(_b64url_decode(payload))
            if data.get('exp', 0) < int(time.time()):
                return None   # expired
            return data
        except Exception:
            return None

    def extract_username(self, token: str) -> Optional[str]:
        data = self.verify_token(token)
        return data.get('sub') if data else None

    def extract_role(self, token: str) -> Optional[str]:
        data = self.verify_token(token)
        return data.get('role') if data else None


# ══════════════════════════════════════════════════════════════════════════════
#  Password Hashing (bcrypt-compatible via hashlib PBKDF2)
# ══════════════════════════════════════════════════════════════════════════════

class PasswordHasher:
    """PBKDF2-SHA256 password hashing (no external deps)."""

    ITERATIONS = 260_000
    ALGO       = 'sha256'

    @classmethod
    def hash(cls, password: str) -> str:
        salt = secrets.token_bytes(32)
        key  = hashlib.pbkdf2_hmac(
            cls.ALGO, password.encode(), salt, cls.ITERATIONS
        )
        return f"pbkdf2:{cls.ALGO}:{cls.ITERATIONS}:{base64.b64encode(salt).decode()}:{base64.b64encode(key).decode()}"

    @classmethod
    def verify(cls, password: str, stored: str) -> bool:
        try:
            _, algo, iters, salt_b64, key_b64 = stored.split(':')
            salt     = base64.b64decode(salt_b64)
            expected = base64.b64decode(key_b64)
            actual   = hashlib.pbkdf2_hmac(algo, password.encode(), salt, int(iters))
            return hmac.compare_digest(actual, expected)
        except Exception:
            return False


# ══════════════════════════════════════════════════════════════════════════════
#  Login rate limiting (in-process, per app instance)
# ══════════════════════════════════════════════════════════════════════════════

class LoginRateLimiter:
    """Sliding-window failed-login limiter keyed by client IP and username."""

    def __init__(self, max_attempts: int = 5, window_sec: int = 300):
        self.max_attempts = max_attempts
        self.window_sec = window_sec
        self._failures: Dict[str, list] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float):
        cutoff = now - self.window_sec
        attempts = [ts for ts in self._failures.get(key, []) if ts > cutoff]
        if attempts:
            self._failures[key] = attempts
        else:
            self._failures.pop(key, None)

    def retry_after(self, key: str) -> int:
        """Seconds until the key may retry, or 0 if it is not blocked."""
        now = time.monotonic()
        with self._lock:
            self._prune(key, now)
            attempts = self._failures.get(key, [])
            if len(attempts) < self.max_attempts:
                return 0
            return max(1, int(attempts[0] + self.window_sec - now) + 1)

    def record_failure(self, key: str):
        now = time.monotonic()
        with self._lock:
            self._prune(key, now)
            self._failures.setdefault(key, []).append(now)

    def reset(self, key: str):
        with self._lock:
            self._failures.pop(key, None)


# ══════════════════════════════════════════════════════════════════════════════
#  WebSocket tickets
# ══════════════════════════════════════════════════════════════════════════════

class WSTicketStore:
    """Single-use, short-lived tickets for the GUI WebSocket handshake.

    A browser cannot set headers on a WebSocket handshake, so the JWT used to be
    passed in the query string — where it lands in proxy/access logs and browser
    history. The client now exchanges its JWT for a one-time ticket that expires
    in seconds and is consumed on first use.
    """

    def __init__(self, ttl_sec: int = 30):
        self.ttl_sec = ttl_sec
        self._tickets: Dict[str, dict] = {}
        self._lock = threading.Lock()

    def _prune(self, now: float):
        expired = [key for key, item in self._tickets.items()
                   if item['expires'] <= now]
        for key in expired:
            self._tickets.pop(key, None)

    def issue(self, username: str, role: str) -> dict:
        """Create a ticket bound to the operator identity."""
        now = time.monotonic()
        ticket = secrets.token_urlsafe(32)
        with self._lock:
            self._prune(now)
            self._tickets[ticket] = {
                'sub': username,
                'role': role,
                'expires': now + self.ttl_sec,
            }
        return {'ticket': ticket, 'expires_in': self.ttl_sec}

    def consume(self, ticket: str):
        """Validate and burn a ticket. Returns the identity or None."""
        if not ticket:
            return None
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            item = self._tickets.pop(str(ticket), None)
        if not item or item['expires'] <= now:
            return None
        return {'sub': item['sub'], 'role': item['role']}


# ══════════════════════════════════════════════════════════════════════════════
#  FastAPI Integration (only if FastAPI is installed)
# ══════════════════════════════════════════════════════════════════════════════

try:
    from fastapi import Depends, HTTPException, status, Request
    from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

    _bearer = HTTPBearer(auto_error=False)

    def get_jwt_auth(request: Request) -> JWTAuth:
        """FastAPI dependency — injects JWTAuth from app state."""
        return request.app.state.jwt_auth

    async def require_auth(
        request: Request,
        credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
    ) -> dict:
        """
        FastAPI dependency — validates Bearer token OR X-API-Key header.
        Returns payload dict with 'sub' (username) and 'role'.
        """
        jwt_auth = get_jwt_auth(request)
        cfg      = request.app.state.config

        # 1. Try X-API-Key header (constant-time comparison)
        api_key = request.headers.get('X-API-Key', '')
        if api_key:
            for configured_key in cfg.api_keys:
                if hmac.compare_digest(api_key, configured_key):
                    return {'sub': 'api_key_user', 'role': 'operator'}

        # 2. Try Bearer JWT
        if credentials:
            payload = jwt_auth.verify_token(credentials.credentials)
            if payload:
                db = getattr(request.app.state, 'nex_db', None)
                username = payload.get('sub')
                if db is not None and username:
                    row = db.get_operator(username)
                    if not row:
                        raise HTTPException(
                            status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Operator no longer exists",
                            headers={"WWW-Authenticate": "Bearer"},
                        )
                    payload['role'] = row.get('role', payload.get('role'))
                return payload

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    async def require_admin(token_data: dict = Depends(require_auth)) -> dict:
        """Admin-only endpoints."""
        if token_data.get('role') != 'admin':
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin role required"
            )
        return token_data

    # ── Role-based authorisation ──────────────────────────────────────────────
    # Operator actions execute commands on targets and expose plaintext
    # secrets, so they must not be reachable with a read-only (viewer) token.
    # `viewer` is limited to descriptive views of the operation.
    ROLE_VIEWER   = 'viewer'
    ROLE_OPERATOR = 'operator'
    ROLE_ADMIN    = 'admin'
    ALL_ROLES     = (ROLE_VIEWER, ROLE_OPERATOR, ROLE_ADMIN)

    def require_role(*roles: str):
        """Build a dependency that accepts only the given roles."""
        allowed = tuple(roles) or ALL_ROLES

        async def _dependency(token_data: dict = Depends(require_auth)) -> dict:
            role = str(token_data.get('role') or '').lower()
            if role not in allowed:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=(
                        f"Role '{role or 'unknown'}' is not allowed here; "
                        f"requires one of {sorted(allowed)}"
                    ),
                )
            return token_data

        return _dependency

    async def require_operator(token_data: dict = Depends(require_auth)) -> dict:
        """Any role that may act on targets (operator or admin)."""
        role = str(token_data.get('role') or '').lower()
        if role not in (ROLE_OPERATOR, ROLE_ADMIN):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Operator role required for active operations",
            )
        return token_data

except ImportError:
    # FastAPI not installed — auth functions unavailable but won't crash import
    pass
