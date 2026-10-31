"""Encryption at rest for loot and evidence.

``nexshell.db`` used to hold harvested credentials in plaintext. Loot bodies and
evidence previews are now AES-256-GCM sealed, with the ciphertext bound to its
record via AAD so values cannot be swapped between rows.
"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import atrest
from db.database import NexDB


class AtRestTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.key = self.root / 'atrest.key'

        self._saved_env = {k: os.environ.pop(k, None)
                           for k in ('NEXSHELL_ATREST', 'NEXSHELL_ATREST_KEY')}
        self.addCleanup(self._restore)
        os.environ['NEXSHELL_ATREST_KEY'] = str(self.key)
        atrest.reset()

    def _restore(self):
        atrest.reset()
        os.environ.pop('NEXSHELL_ATREST', None)
        os.environ.pop('NEXSHELL_ATREST_KEY', None)
        for key, value in self._saved_env.items():
            if value is not None:
                os.environ[key] = value

    # ── primitives ───────────────────────────────────────────────────────────

    @unittest.skipUnless(atrest.HAS_CRYPTOGRAPHY, "cryptography missing")
    def test_roundtrip_and_prefix(self):
        token = atrest.encrypt_text('hunter2', 'credentials', '10.0.0.5')
        self.assertTrue(token.startswith(atrest.PREFIX))
        self.assertNotIn('hunter2', token)
        self.assertEqual(
            atrest.decrypt_text(token, 'credentials', '10.0.0.5'), 'hunter2'
        )

    @unittest.skipUnless(atrest.HAS_CRYPTOGRAPHY, "cryptography missing")
    def test_same_plaintext_produces_different_ciphertexts(self):
        first = atrest.encrypt_text('same', 'credentials', 'h')
        second = atrest.encrypt_text('same', 'credentials', 'h')
        self.assertNotEqual(first, second)
        self.assertEqual(atrest.decrypt_text(first, 'credentials', 'h'), 'same')
        self.assertEqual(atrest.decrypt_text(second, 'credentials', 'h'), 'same')

    @unittest.skipUnless(atrest.HAS_CRYPTOGRAPHY, "cryptography missing")
    def test_aad_binds_ciphertext_to_its_record(self):
        token = atrest.encrypt_text('secret', 'credentials', '10.0.0.5')

        # Moving the value to another host or category must fail the tag.
        for category, host in (('credentials', '10.0.0.6'),
                               ('custom', '10.0.0.5')):
            with self.assertRaises(atrest.AtRestError):
                atrest.decrypt_text(token, category, host)
            self.assertEqual(
                atrest.try_decrypt(token, category, host),
                atrest.UNDECRYPTABLE,
            )

    def test_plaintext_passthrough(self):
        self.assertFalse(atrest.is_encrypted('root:x:0:0'))
        self.assertEqual(
            atrest.decrypt_text('root:x:0:0', 'credentials', 'h'), 'root:x:0:0'
        )

    @unittest.skipUnless(atrest.HAS_CRYPTOGRAPHY, "cryptography missing")
    def test_key_file_is_created_and_reused(self):
        atrest.get_cipher()
        self.assertTrue(self.key.exists())
        material = self.key.read_bytes()

        atrest.reset()
        atrest.get_cipher()
        self.assertEqual(self.key.read_bytes(), material)

        if os.name != 'nt':
            self.assertEqual(self.key.stat().st_mode & 0o777, 0o600)

    # ── policy ───────────────────────────────────────────────────────────────

    def test_policy_selects_sensitive_categories(self):
        self.assertTrue(atrest.should_encrypt('credentials'))
        self.assertTrue(atrest.should_encrypt('api_tokens'))
        self.assertTrue(atrest.should_encrypt('private_keys'))
        self.assertFalse(atrest.should_encrypt('network'))
        self.assertFalse(atrest.should_encrypt('custom'))

    def test_policy_all_and_off(self):
        with mock.patch.dict(os.environ, {'NEXSHELL_ATREST': 'all'}):
            self.assertTrue(atrest.should_encrypt('network'))
        with mock.patch.dict(os.environ, {'NEXSHELL_ATREST': 'off'}):
            self.assertFalse(atrest.should_encrypt('credentials'))
        with mock.patch.dict(os.environ, {'NEXSHELL_ATREST': 'bogus'}):
            self.assertEqual(atrest.policy(), atrest.DEFAULT_POLICY)

    @unittest.skipUnless(atrest.HAS_CRYPTOGRAPHY, "cryptography missing")
    def test_protect_and_reveal_are_idempotent(self):
        sealed = atrest.protect_loot('id_rsa-bytes', 'private_keys', 'h')
        self.assertTrue(atrest.is_encrypted(sealed))
        self.assertEqual(atrest.protect_loot(sealed, 'private_keys', 'h'), sealed)
        self.assertEqual(atrest.reveal_loot(sealed, 'private_keys', 'h'),
                         'id_rsa-bytes')

    def test_missing_cryptography_degrades_to_plaintext(self):
        with mock.patch.object(atrest, 'HAS_CRYPTOGRAPHY', False):
            atrest.reset()
            self.assertFalse(atrest.should_encrypt('credentials'))
            self.assertEqual(
                atrest.protect_loot('root:hash', 'credentials', 'h'), 'root:hash'
            )
        atrest.reset()


class DatabaseEncryptionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.key = self.root / 'atrest.key'

        self._saved = {k: os.environ.pop(k, None)
                       for k in ('NEXSHELL_ATREST', 'NEXSHELL_ATREST_KEY')}
        self.addCleanup(self._restore)
        os.environ['NEXSHELL_ATREST_KEY'] = str(self.key)
        atrest.reset()

        self.db = NexDB(str(self.root / 'nexshell.db'))
        self.addCleanup(self.db.close)

    def _restore(self):
        atrest.reset()
        os.environ.pop('NEXSHELL_ATREST', None)
        os.environ.pop('NEXSHELL_ATREST_KEY', None)
        for key, value in self._saved.items():
            if value is not None:
                os.environ[key] = value

    def _raw_loot(self, loot_id: str):
        return self.db._fetchone("SELECT data FROM loot WHERE id=?", (loot_id,))

    @unittest.skipUnless(atrest.HAS_CRYPTOGRAPHY, "cryptography missing")
    def test_credentials_are_sealed_on_disk(self):
        loot_id = self.db.add_loot(
            category='credentials', data='root:$6$abc', host='10.0.0.5',
            source='auto-enum',
        )
        stored = self._raw_loot(loot_id)['data']
        self.assertTrue(stored.startswith(atrest.PREFIX))
        self.assertNotIn('$6$abc', stored)
        self.assertNotIn('abc', stored)

        rows = self.db.search_loot(category='credentials')
        self.assertEqual(rows[0]['data'], 'root:$6$abc')

    def test_non_sensitive_categories_stay_readable(self):
        loot_id = self.db.add_loot(category='network', data='eth0 10.0.0.5',
                                   host='10.0.0.5')
        self.assertEqual(self._raw_loot(loot_id)['data'], 'eth0 10.0.0.5')

    @unittest.skipUnless(atrest.HAS_CRYPTOGRAPHY, "cryptography missing")
    def test_repeat_insert_is_deduplicated(self):
        first = self.db.add_loot(category='credentials', data='a:b', host='h')
        second = self.db.add_loot(category='credentials', data='a:b', host='h')
        self.assertEqual(first, second)
        self.assertEqual(len(self.db.search_loot(category='credentials')), 1)

    @unittest.skipUnless(atrest.HAS_CRYPTOGRAPHY, "cryptography missing")
    def test_wrong_key_does_not_crash_reads(self):
        loot_id = self.db.add_loot(category='credentials', data='a:b', host='h')

        # Rotate to a different key: the record must decode to a visible marker
        # rather than raising into the UI.
        atrest.reset(str(self.root / 'other.key'))
        rows = self.db.search_loot(category='credentials')
        self.assertEqual(rows[0]['data'], atrest.UNDECRYPTABLE)
        self.assertIsNotNone(self._raw_loot(loot_id))

    @unittest.skipUnless(atrest.HAS_CRYPTOGRAPHY, "cryptography missing")
    def test_export_decrypts_loot(self):
        self.db.add_loot(category='credentials', data='svc:P@ss', host='h')
        out = self.root / 'export.json'
        self.db.export_json(str(out))
        self.assertIn('svc:P@ss', out.read_text(encoding='utf-8'))

    @unittest.skipUnless(atrest.HAS_CRYPTOGRAPHY, "cryptography missing")
    def test_evidence_preview_is_sealed(self):
        self.db.add_evidence({
            'id': 'ev-1', 'type': 'file', 'sha256': 'f' * 64,
            'data_preview': 'PRIVATE KEY BLOCK', 'host': 'h1',
        })
        stored = self.db._fetchone(
            "SELECT data_text FROM evidence WHERE id='ev-1'"
        )['data_text']
        self.assertTrue(stored.startswith(atrest.PREFIX))

        rows = self.db.list_evidence(host='h1')
        self.assertEqual(rows[0]['data_text'], 'PRIVATE KEY BLOCK')

    def test_policy_off_leaves_the_database_readable(self):
        with mock.patch.dict(os.environ, {'NEXSHELL_ATREST': 'off'}):
            loot_id = self.db.add_loot(category='credentials', data='a:b',
                                       host='h')
            self.assertEqual(self._raw_loot(loot_id)['data'], 'a:b')


if __name__ == '__main__':
    unittest.main()
