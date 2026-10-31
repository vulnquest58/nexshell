#!/usr/bin/env python3
"""
NexShell v3 — Per-Agent Beacon Keys  (c2/agent_keys.py)

Why this exists
---------------
Implants authenticated with a single shared ``X-Agent-Key``. Capturing one
implant — or reading it off a disk — yielded a credential that could impersonate
*every* agent in the fleet: forge beacons, inject tasks, and claim results for
targets the attacker does not control.

Each agent now gets its own key, derived deterministically:

    agent_key = HKDF-SHA256(root_key, salt, info="nxsh-agent-key/v1|<agent_id>")

Deterministic derivation means the server stores no per-agent secret (nothing to
leak from the database) while the operator can still bake the key into an
implant ahead of time. Rotating the root key invalidates the whole fleet, which
is exactly what a compromise response should do.

Replay protection
-----------------
Beacons may carry ``X-Agent-Seq`` (a monotonically increasing counter). The
server records the highest sequence seen per agent and rejects anything lower,
so a captured beacon cannot be replayed to re-queue old tasks.
"""

import base64
import hashlib
import hmac
import logging
import os
from typing import Optional

logger = logging.getLogger('nexshell.c2.agent_keys')

KEY_PREFIX = 'nxak_'
KDF_SALT = b'nexshell-agent-keys-v1'
KDF_INFO = b'nxsh-agent-key/v1|'
KEY_BYTES = 32
MIN_ROOT_LEN = 16

#: Environment switch that disables the legacy shared-key fallback.
STRICT_ENV = 'NEXSHELL_AGENT_KEY_STRICT'


class AgentKeyError(RuntimeError):
    """Raised when key derivation cannot proceed safely."""


# ══════════════════════════════════════════════════════════════════════════════
#  HKDF (RFC 5869) — stdlib only
# ══════════════════════════════════════════════════════════════════════════════

def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Extract + HKDF-Expand with HMAC-SHA256."""
    # Extract
    prk = hmac.new(salt or b'\x00' * hashlib.sha256().digest_size,
                   ikm, hashlib.sha256).digest()
    # Expand
    output = b''
    block = b''
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


# ══════════════════════════════════════════════════════════════════════════════
#  Derivation
# ══════════════════════════════════════════════════════════════════════════════

def _root_bytes(root_key: str) -> bytes:
    if not root_key:
        raise AgentKeyError("No agent root key configured")
    raw = root_key.encode()
    if len(raw) < MIN_ROOT_LEN:
        raise AgentKeyError(
            f"Agent root key must be at least {MIN_ROOT_LEN} characters; "
            "generate one with: python -c \"import secrets; print(secrets.token_urlsafe(32))\""
        )
    return raw


def derive_agent_key(root_key: str, agent_id: str) -> str:
    """Derive the per-agent beacon key for ``agent_id``.

    Deterministic: the same root + id always yields the same key, so the server
    needs to persist nothing and the operator can pre-build an implant.
    """
    if not agent_id or not str(agent_id).strip():
        raise AgentKeyError("agent_id is required to derive a beacon key")

    material = _hkdf_sha256(
        _root_bytes(root_key),
        KDF_SALT,
        KDF_INFO + str(agent_id).strip().encode(),
        KEY_BYTES,
    )
    return KEY_PREFIX + base64.urlsafe_b64encode(material).decode().rstrip('=')


def key_fingerprint(agent_key: str) -> str:
    """Short, non-reversible identifier for a key (safe to display/log)."""
    if not agent_key:
        return ''
    digest = hashlib.sha256(agent_key.encode()).hexdigest()
    return digest[:16]


def verify_agent_key(root_key: str, agent_id: str, supplied: str) -> bool:
    """Constant-time check of a supplied per-agent key."""
    if not supplied:
        return False
    try:
        expected = derive_agent_key(root_key, agent_id)
    except AgentKeyError:
        return False
    return hmac.compare_digest(str(supplied).strip(), expected)


def verify_root_key(root_key: str, supplied: str) -> bool:
    """Constant-time check of the legacy shared key (compatibility path)."""
    if not root_key or not supplied:
        return False
    return hmac.compare_digest(str(supplied).strip(), str(root_key))


def strict_mode() -> bool:
    """True when the legacy shared-key fallback is disabled."""
    return str(os.environ.get(STRICT_ENV, '')).strip().lower() in (
        '1', 'true', 'yes', 'on'
    )


# ══════════════════════════════════════════════════════════════════════════════
#  Replay window
# ══════════════════════════════════════════════════════════════════════════════

def parse_sequence(value) -> Optional[int]:
    """Parse an ``X-Agent-Seq`` header. Returns None when absent or invalid."""
    if value is None:
        return None
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


def sequence_acceptable(sequence: Optional[int], last_seen: Optional[int]) -> bool:
    """Accept strictly increasing counters; equal is allowed (idempotent retry).

    A ``None`` sequence means the implant does not send one — that is a
    downgrade the caller decides how to treat, not this helper.
    """
    if sequence is None:
        return True
    if last_seen is None:
        return True
    return sequence >= last_seen


# ══════════════════════════════════════════════════════════════════════════════
#  Self-test (python -m c2.agent_keys)
# ══════════════════════════════════════════════════════════════════════════════

def _self_test() -> int:
    root = 'test-root-key-0123456789abcdef'
    first = derive_agent_key(root, 'alpha')
    again = derive_agent_key(root, 'alpha')
    other = derive_agent_key(root, 'beta')

    checks = [
        ('deterministic', first == again),
        ('distinct per agent', first != other),
        ('prefixed', first.startswith(KEY_PREFIX)),
        ('verifies', verify_agent_key(root, 'alpha', first)),
        ('rejects wrong agent', not verify_agent_key(root, 'beta', first)),
        ('rejects root key', not verify_agent_key(root, 'alpha', root)),
        ('rejects empty', not verify_agent_key(root, 'alpha', '')),
        ('sequence monotonic', sequence_acceptable(5, 4)),
        ('sequence equal ok', sequence_acceptable(4, 4)),
        ('sequence replay blocked', not sequence_acceptable(3, 4)),
    ]
    for name, ok in checks:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == '__main__':
    raise SystemExit(_self_test())
