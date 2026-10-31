#!/usr/bin/env python3
"""
NexShell — Encryption at Rest  (core/atrest.py)

Field-level authenticated encryption for data that leaves the target and lands
in the operator's SQLite database: loot items, credentials found by plugins, and
evidence previews.

Why this exists
---------------
``nexshell.db`` accumulated harvested credentials and loot in plaintext. A
stolen laptop, a synced backup, a shared engagement VM or a mis-set file mode
exposed the entire engagement's secrets. The database is now useless without the
key file.

Design
------
* AES-256-GCM, one random 96-bit nonce per record (never reused: a fresh nonce
  is generated per encryption, so identical plaintexts produce distinct
  ciphertexts).
* AAD binds each ciphertext to ``category:host`` so a value cannot be moved
  between records or attributed to a different host without failing the tag.
* The key is derived with HKDF-SHA256 from ``~/.nexshell/atrest.key``; domain
  separated from the credential vault key.
* Detection is by prefix (``enc:v1:``), so pre-existing plaintext rows keep
  working and the migration is incremental — no rewrite required.

Policy (``NEXSHELL_ATREST``):

    off        — store everything in plaintext (legacy)
    sensitive  — encrypt credentials/hashes/keys/tokens (default)
    all        — encrypt every loot item and every evidence preview
"""

import base64
import logging
import os
import threading
from pathlib import Path
from typing import Optional

logger = logging.getLogger('nexshell.atrest')

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    HAS_CRYPTOGRAPHY = True
except ImportError:                                   # pragma: no cover
    HAS_CRYPTOGRAPHY = False

PREFIX = 'enc:v1:'
KEY_FILE = Path.home() / '.nexshell' / 'atrest.key'
HKDF_INFO = b'nexshell/atrest/v1'
NONCE_BYTES = 12
KEY_BYTES = 32

POLICIES = ('off', 'sensitive', 'all')
DEFAULT_POLICY = 'sensitive'

#: Loot categories that carry secrets; matched case-insensitively as substrings
#: so plugin-specific names ("api_tokens", "private_keys", "creds") are covered.
SENSITIVE_CATEGORIES = (
    'credential', 'creds', 'hash', 'key', 'secret', 'token', 'password',
    'cookie', 'ticket', 'wallet', 'database_uri', 'connection_string',
)

UNDECRYPTABLE = '<undecryptable: wrong key or corrupted record>'

_lock = threading.Lock()
_cipher: Optional['AESGCM'] = None
_initialised = False


class AtRestError(RuntimeError):
    """Raised when a value cannot be decrypted."""


# ═══════════════════════════════════════════════════════════════════════════��══
#  Key management
# ══════════════════════════════════════════════════════════════════════════════

def _load_or_create_key(path: Path) -> bytes:
    if path.exists():
        raw = path.read_bytes().strip()
        try:
            key = base64.b64decode(raw, validate=True)
        except Exception as exc:
            raise AtRestError(f"Invalid at-rest key {path}: {exc}") from exc
        if len(key) < KEY_BYTES:
            raise AtRestError(
                f"At-rest key {path} is too short ({len(key)} bytes)"
            )
        return key[:KEY_BYTES]

    import secrets
    key = secrets.token_bytes(KEY_BYTES)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(base64.b64encode(key))
    try:
        from core.fileperm import restrict
        restrict(path, 0o600)
    except Exception:
        logger.debug("could not restrict permissions on %s", path)
    logger.info("[atrest] new encryption key generated: %s", path)
    return key


def _derive(data_key: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=KEY_BYTES, salt=None, info=HKDF_INFO,
    ).derive(data_key)


def get_cipher(key_path=None) -> Optional['AESGCM']:
    """Return the shared AESGCM instance, creating the key on first use.

    The key path can be overridden per call or through
    ``NEXSHELL_ATREST_KEY`` (used by tests and by deployments that keep the
    key on separate media).
    """
    global _cipher, _initialised
    with _lock:
        if _initialised and key_path is None:
            return _cipher
        if not HAS_CRYPTOGRAPHY:
            logger.warning(
                "[atrest] 'cryptography' is not installed — loot stays in "
                "plaintext. Install it with: pip install 'nexshell[c2]'"
            )
            _cipher, _initialised = None, True
            return None
        try:
            explicit = key_path or os.environ.get('NEXSHELL_ATREST_KEY')
            material = _load_or_create_key(
                Path(explicit).expanduser() if explicit else KEY_FILE
            )
            _cipher = AESGCM(_derive(material))
        except Exception as exc:
            logger.error("[atrest] encryption disabled: %s", exc)
            _cipher = None
        _initialised = True
        return _cipher


def reset(key_path=None) -> None:
    """Drop the cached cipher (tests and key rotation)."""
    global _cipher, _initialised
    with _lock:
        _cipher = None
        _initialised = False
    if key_path is not None:
        get_cipher(key_path)


def available() -> bool:
    return get_cipher() is not None


# ══════════════════════════════════════════════════════════════════════════════
#  Policy
# ══════════════════════════════════════════════════════════════════════════════

def policy() -> str:
    raw = (os.environ.get('NEXSHELL_ATREST') or DEFAULT_POLICY).strip().lower()
    return raw if raw in POLICIES else DEFAULT_POLICY


def is_sensitive_category(category: str) -> bool:
    lowered = str(category or '').lower()
    return any(marker in lowered for marker in SENSITIVE_CATEGORIES)


def should_encrypt(category: str) -> bool:
    """Decide whether a loot category is encrypted under the current policy."""
    mode = policy()
    if mode == 'off' or not HAS_CRYPTOGRAPHY:
        return False
    if mode == 'all':
        return True
    return is_sensitive_category(category)


# ══════════════════════════════════════════════════════════════════════════════
#  Primitives
# ══════════════════════��═��═════════════════════════════════════════════════════

def is_encrypted(value) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def _aad(category: str = '', host: str = '') -> bytes:
    """Bind a ciphertext to the record it belongs to."""
    return f"{category}|{host}".encode()


def encrypt_text(plaintext: str, category: str = '', host: str = '') -> str:
    """Encrypt a string. Returns the plaintext unchanged if crypto is missing."""
    cipher = get_cipher()
    if cipher is None:
        return plaintext
    data = str(plaintext).encode()
    nonce = os.urandom(NONCE_BYTES)
    sealed = cipher.encrypt(nonce, data, _aad(category, host))
    return PREFIX + base64.urlsafe_b64encode(nonce + sealed).decode()


def decrypt_text(token: str, category: str = '', host: str = '') -> str:
    """Decrypt a value produced by :func:`encrypt_text`."""
    if not is_encrypted(token):
        return token
    cipher = get_cipher()
    if cipher is None:
        raise AtRestError("encryption key unavailable")
    try:
        raw = base64.urlsafe_b64decode(token[len(PREFIX):])
    except Exception as exc:
        raise AtRestError(f"malformed ciphertext: {exc}") from exc
    try:
        return cipher.decrypt(raw[:NONCE_BYTES], raw[NONCE_BYTES:],
                              _aad(category, host)).decode()
    except InvalidTag as exc:
        raise AtRestError("authentication failed (wrong key or edited record)") from exc
    except Exception as exc:
        raise AtRestError(str(exc)) from exc


def try_decrypt(token: str, category: str = '', host: str = '') -> str:
    """Decrypt or return a visible marker — never raises (UI safety)."""
    try:
        return decrypt_text(token, category, host)
    except AtRestError as exc:
        logger.warning("[atrest] %s", exc)
        return UNDECRYPTABLE


# ══════════════════════════════════════════════════════════════════════════════
#  Record helpers used by the persistence layer
# ══════════════════════════════════════════════════════════════════════════════

def protect_loot(data: str, category: str, host: str) -> str:
    """Encrypt a loot body according to policy (idempotent)."""
    if not data or is_encrypted(data):
        return data
    if not should_encrypt(category):
        return data
    try:
        return encrypt_text(data, category, host)
    except Exception as exc:                 # never lose loot over crypto
        logger.error("[atrest] encryption failed for %s: %s", category, exc)
        return data


def reveal_loot(value: str, category: str, host: str) -> str:
    """Decrypt a loot body if it is encrypted; leave plaintext untouched."""
    if not is_encrypted(value):
        return value
    return try_decrypt(value, category, host)


def protect_evidence(data_text: str, ev_type: str = '', host: str = '') -> str:
    """Evidence previews are always protected unless the policy is ``off``."""
    if not data_text or is_encrypted(data_text):
        return data_text
    if policy() == 'off' or not HAS_CRYPTOGRAPHY:
        return data_text
    try:
        return encrypt_text(data_text, f'evidence:{ev_type}', host)
    except Exception as exc:
        logger.error("[atrest] evidence encryption failed: %s", exc)
        return data_text


def reveal_evidence(value: str, ev_type: str = '', host: str = '') -> str:
    if not is_encrypted(value):
        return value
    return try_decrypt(value, f'evidence:{ev_type}', host)
