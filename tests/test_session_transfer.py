import base64
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import nexshell


class RecordingSession(nexshell.Session):
    def __init__(self, os_name="Linux"):
        self.OS = os_name
        self.name = "target"
        self.id = 1
        self.commands = []
        self.sent = []
        self.upload_size = 0

    def exec(self, cmd, timeout=10, value=True, raw=False, **kwargs):
        self.commands.append(cmd)
        if cmd.startswith("for f in"):
            return "/tmp/report.txt"
        if cmd.startswith("echo __NEXB64_START__"):
            payload = base64.b64encode(b"remote-data").decode()
            return f"__NEXB64_START__\n{payload}\n__NEXB64_END__"
        if "wc -c <" in cmd or "Get-Item -LiteralPath" in cmd:
            return str(self.upload_size)
        return ""

    def send(self, data, stdin=False):
        self.sent.append(data)


class SessionTransferTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        patcher = patch.object(nexshell.options, "basedir", Path(self._tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_download_decodes_marked_base64(self):
        session = RecordingSession()
        result = session.download("/tmp/report.txt")
        self.assertEqual(len(result), 1)
        self.assertEqual(Path(result[0]).read_bytes(), b"remote-data")
        self.assertTrue(any("base64" in command for command in session.commands))

    def test_upload_sends_chunks_and_verifies_size(self):
        session = RecordingSession()
        payload = b"exfil-data" * 100
        session.upload_size = len(payload)
        local = Path(self._tmp.name) / "artifact.bin"
        local.write_bytes(payload)

        uploaded = session.upload(str(local), remote_path="/tmp/")

        self.assertEqual(uploaded, ["/tmp/artifact.bin"])
        self.assertTrue(session.sent)
        self.assertTrue(any("base64 -d" in data.decode() for data in session.sent))
        self.assertIn("wc -c <", session.commands[-1])

    def test_script_uses_matching_interpreter(self):
        session = RecordingSession()
        local = Path(self._tmp.name) / "task.sh"
        local.write_bytes(b"echo hello")

        session.script(str(local))

        joined = "\n".join(session.commands)
        self.assertIn("| bash", joined)
        self.assertNotIn("| python3", joined)

    def test_windows_upload_path_uses_backslash(self):
        session = RecordingSession(os_name="Windows")
        session.upload_size = 4
        local = Path(self._tmp.name) / "a.txt"
        local.write_bytes(b"data")

        uploaded = session.upload(str(local), remote_path="C:\\Temp\\")

        self.assertEqual(uploaded, ["C:\\Temp\\a.txt"])

    def test_reverse_shell_command_embeds_target(self):
        command = nexshell.Session._reverse_shell_command("10.0.0.1", 4444)
        self.assertIn("base64 -d", command)
        encoded = command.split("echo ", 1)[1].split(" |", 1)[0]
        decoded = base64.b64decode(encoded).decode()
        self.assertIn("10.0.0.1", decoded)
        self.assertIn("4444", decoded)

    def test_decode_marked_payload_tolerates_prompt_noise(self):
        encoded = base64.b64encode(b"abc123").decode()
        text = f"noise\n__NEXB64_START__\n{encoded}\nuser@host:~$ __NEXB64_END__\n"
        self.assertEqual(
            nexshell.Session._decode_marked_payload(text), b"abc123"
        )

    def test_without_markers_returns_none(self):
        self.assertIsNone(
            nexshell.Session._decode_marked_payload("just output")
        )


if __name__ == "__main__":
    unittest.main()
