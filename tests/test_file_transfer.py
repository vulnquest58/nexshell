import hashlib
import tempfile
import unittest
from pathlib import Path

from plugins.file_transfer_engine import (
    IntegrityChecker,
    TransferEngine,
    TransferMethod,
)


class FileTransferIntegrityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.file = Path(self._tmp.name) / "artifact.bin"
        self.file.write_bytes(b"integrity-check")

    def test_local_checksums(self):
        expected = hashlib.sha256(b"integrity-check").hexdigest()
        self.assertEqual(IntegrityChecker.local_sha256(str(self.file)), expected)
        self.assertEqual(
            IntegrityChecker.local_md5(str(self.file)),
            hashlib.md5(b"integrity-check").hexdigest(),
        )

    def test_matching_remote_checksum_succeeds(self):
        digest = hashlib.sha256(b"integrity-check").hexdigest()

        def exec_fn(session, command):
            if "sha256sum" in command:
                return digest
            return ""

        method = TransferMethod(
            name="test", description="test", direction="upload",
            upload_template="true",
        )
        result = TransferEngine.execute_transfer(
            exec_fn, object(), method, "upload",
            str(self.file), "/tmp/artifact.bin", "127.0.0.1", 8080,
        )
        self.assertTrue(result.success)
        self.assertTrue(result.checksum_match)
        self.assertEqual(result.bytes_transferred, len(b"integrity-check"))

    def test_mismatched_checksum_fails(self):
        def exec_fn(session, command):
            if "sha256sum" in command:
                return "0" * 64
            return ""

        method = TransferMethod(
            name="test", description="test", direction="upload",
            upload_template="true",
        )
        result = TransferEngine.execute_transfer(
            exec_fn, object(), method, "upload",
            str(self.file), "/tmp/artifact.bin", "127.0.0.1", 8080,
        )
        self.assertFalse(result.success)
        self.assertIn("Checksum mismatch", result.error)


if __name__ == "__main__":
    unittest.main()
