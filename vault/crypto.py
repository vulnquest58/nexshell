#!/usr/bin/env python3
"""
NexShell v3 — Credential Vault Crypto  (vault/crypto.py)

Secret storage is AES-128-CBC + HMAC-SHA256 (Fernet) provided by the
``cryptography`` package.

There is deliberately **no** pure-stdlib fallback. An earlier revision shipped
a XOR-based "simulation" cipher that could be key-recovered from a single known
plaintext while claiming AES-equivalent security. Silently downgrading the
vault is worse than refusing to run, so when ``cryptography`` is unavailable the
vault fails closed with an actionable error.
"""

import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger('nexshell.vault.crypto')

_INSTALL_HINT = (
    "Credential vault requires the 'cryptography' package "
    "(pip install 'nexshell[c2]'). Refusing to store secrets without "
    "authenticated encryption."
)


class VaultUnavailable(RuntimeError):
    """Raised when the vault cannot provide authenticated encryption."""


try:
    from cryptography.fernet import Fernet as _Fernet, InvalidToken

    HAS_CRYPTOGRAPHY = True
except ImportError:                                   # pragma: no cover
    _Fernet = None
    InvalidToken = Exception
    HAS_CRYPTOGRAPHY = False


def require_cryptography() -> None:
    """Fail loudly when authenticated encryption is unavailable."""
    if not HAS_CRYPTOGRAPHY:
        raise VaultUnavailable(_INSTALL_HINT)


class VaultCipher:
    """Thin wrapper around ``cryptography.fernet.Fernet``."""

    def __init__(self, key: bytes):
        require_cryptography()
        try:
            self._f = _Fernet(key)
        except Exception as exc:
            raise VaultUnavailable(
                f"Invalid vault key: {exc}. Delete the key file to generate a "
                f"new one (existing secrets become unrecoverable)."
            ) from exc

    @staticmethod
    def generate_key() -> bytes:
        require_cryptography()
        return _Fernet.generate_key()

    def encrypt(self, plaintext: str) -> bytes:
        return self._f.encrypt(str(plaintext).encode())

    def decrypt(self, token: bytes) -> str:
        return self._f.decrypt(token).decode()

    def try_decrypt(self, token: bytes) -> Optional[str]:
        """Decrypt or return None (tampered / truncated / wrong key)."""
        try:
            return self.decrypt(token)
        except (InvalidToken, Exception):
            return None


# ══════════════════════════════════════════════════════════════════════════════
#  Key Management
# ══════════════════════════════════════════════════════════════════════════════

class VaultKeyManager:
    """Manages the master encryption key stored on disk."""

    def __init__(self, key_path: str):
        self.key_path = Path(key_path)

    def load_or_create(self) -> VaultCipher:
        """Load the existing key or generate a new one.

        Raises :class:`VaultUnavailable` when ``cryptography`` is missing, so a
        deployment never silently runs with weaker crypto.
        """
        require_cryptography()
        self.key_path.parent.mkdir(parents=True, exist_ok=True)

        if self.key_path.exists():
            key = self.key_path.read_bytes().strip()
            if not key:
                raise VaultUnavailable(
                    f"Vault key file {self.key_path} is empty"
                )
        else:
            key = VaultCipher.generate_key()
            self.key_path.write_bytes(key)
            # Restrict before anything can read it: os.chmod is a no-op for
            # access control on Windows, so use the native helper.
            try:
                from core.fileperm import restrict
                restrict(self.key_path, 0o600)
            except Exception:
                logger.debug("could not restrict %s", self.key_path)
            logger.info("New encryption key generated: %s", self.key_path)

        return VaultCipher(key)

    def rotate(self, old_cipher: VaultCipher) -> VaultCipher:
        """
        Rotate the encryption key.

        Caller must re-encrypt all vault entries using the old + new cipher.
        """
        require_cryptography()
        new_key = VaultCipher.generate_key()
        backup  = self.key_path.with_suffix('.key.bak')
        if self.key_path.exists():
            self.key_path.rename(backup)
        self.key_path.write_bytes(new_key)
        try:
            from core.fileperm import restrict
            restrict(self.key_path, 0o600)
        except Exception:
            pass        # best effort: the write already succeeded
        return VaultCipher(new_key)
