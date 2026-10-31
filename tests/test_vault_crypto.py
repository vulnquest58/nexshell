"""Credential vault crypto guarantees.

The vault must never silently degrade to weaker encryption. An earlier
revision fell back to a XOR "AES simulation" when ``cryptography`` was missing;
that cipher leaked every secret once one plaintext was known, so the fallback
is now a hard failure.
"""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import vault.crypto as crypto
from vault.crypto import VaultCipher, VaultKeyManager, VaultUnavailable, HAS_CRYPTOGRAPHY

FAST = {"msg": "cryptography is not installed"}


class VaultCryptoAvailableTests(unittest.TestCase):
    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography must be installed")
    def test_roundtrip_and_key_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = str(Path(tmp) / "vault.key")
            cipher = VaultKeyManager(key_path).load_or_create()
            token = cipher.encrypt("s3cr3t")
            self.assertNotIn(b"s3cr3t", token)
            self.assertEqual(cipher.decrypt(token), "s3cr3t")

            # A second manager must load the same key and read the same token.
            same = VaultKeyManager(key_path).load_or_create()
            self.assertEqual(same.decrypt(token), "s3cr3t")

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography must be installed")
    def test_tampered_ciphertext_is_rejected(self):
        cipher = VaultCipher(VaultCipher.generate_key())
        token = cipher.encrypt("value")
        tampered = bytearray(token)
        tampered[-1] ^= 0xFF
        self.assertIsNone(cipher.try_decrypt(bytes(tampered)))

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography must be installed")
    def test_wrong_key_cannot_decrypt(self):
        first = VaultCipher(VaultCipher.generate_key())
        second = VaultCipher(VaultCipher.generate_key())
        self.assertIsNone(second.try_decrypt(first.encrypt("value")))

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography must be installed")
    def test_ciphertext_is_not_degrades_to_xor(self):
        """Two encryptions of the same value must differ (random IV)."""
        cipher = VaultCipher(VaultCipher.generate_key())
        self.assertNotEqual(cipher.encrypt("same"), cipher.encrypt("same"))


class VaultFailsClosedTests(unittest.TestCase):
    def test_missing_cryptography_raises(self):
        with mock.patch.object(crypto, "HAS_CRYPTOGRAPHY", False):
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(VaultUnavailable):
                    VaultKeyManager(str(Path(tmp) / "vault.key")).load_or_create()

    def test_vault_cipher_constructor_refuses_without_cryptography(self):
        with mock.patch.object(crypto, "HAS_CRYPTOGRAPHY", False):
            with self.assertRaises(VaultUnavailable):
                VaultCipher(b"not-a-real-key")

    def test_error_message_is_actionable(self):
        with mock.patch.object(crypto, "HAS_CRYPTOGRAPHY", False):
            with self.assertRaises(VaultUnavailable) as ctx:
                VaultCipher.generate_key()
        self.assertIn("cryptography", str(ctx.exception))
        self.assertIn("pip install", str(ctx.exception))

    def test_no_stdlib_cipher_class_is_exported(self):
        self.assertFalse(hasattr(crypto, "_SimpleCipher"))
        self.assertNotIn("_SimpleCipher", sys.modules)

    def test_empty_key_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / "vault.key"
            key_path.write_bytes(b"")
            with self.assertRaises(VaultUnavailable):
                VaultKeyManager(str(key_path)).load_or_create()


if __name__ == "__main__":
    unittest.main()
