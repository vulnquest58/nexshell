"""Importing the REPL module must not disturb the host process.

``nexshell.py`` forces UTF-8 on Windows by rewrapping ``sys.stdout``. The first
implementation rewrapped *whatever* stream was installed, so importing the
module closed (or detached) a stream owned by the host — pytest's capture
crashed on teardown with ``ValueError: I/O operation on closed file``. The
rewrap is now limited to the interpreter's own streams.

These tests run in subprocesses because the behaviour is decided once, at
import time.
"""

import subprocess
import sys
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

_PREAMBLE = textwrap.dedent(
    """
    import io, sys
    sys.path.insert(0, r"%s")

    class HostStream(io.TextIOBase):
        \"\"\"Stand-in for pytest capture: owns a buffer-like object.\"\"\"
        def __init__(self):
            self.chunks = []
        def write(self, text):
            self.chunks.append(text)
            return len(text)
        def flush(self):
            pass
    """
    % REPO_ROOT
)


def _run(body: str) -> subprocess.CompletedProcess:
    script = _PREAMBLE + textwrap.dedent(body)
    return subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True, text=True, timeout=120,
        cwd=str(REPO_ROOT),
    )


class ImportSafetyTests(unittest.TestCase):
    def test_import_does_not_replace_a_host_owned_stream(self):
        result = _run(
            """
            host = HostStream()
            sys.stdout = host
            try:
                import nexshell  # noqa: F401
                kept = sys.stdout is host
                host.write("reachable")
                verdict = "kept" if kept else "replaced"
            except Exception as exc:
                verdict = "raised: %r" % (exc,)

            real = sys.__stdout__
            real.write(verdict)
            real.write("|" + ",".join(host.chunks))
            real.flush()
            """
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("kept"), result.stdout)
        self.assertIn("reachable", result.stdout)

    def test_import_leaves_a_working_stdout_behind(self):
        """Whatever stream is in place afterwards must still accept writes."""
        result = _run(
            """
            host = HostStream()
            sys.stdout = host
            import nexshell  # noqa: F401
            try:
                print("still writable")
                ok = True
            except Exception as exc:
                ok = repr(exc)
            real = sys.__stdout__
            real.write("ok" if ok is True else "fail: %s" % ok)
            real.flush()
            """
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "ok", result.stdout)

    def test_import_is_quiet_when_stdout_lacks_a_buffer(self):
        result = _run(
            """
            import io
            sys.stdout = io.StringIO()
            try:
                import nexshell  # noqa: F401
                verdict = "ok"
            except Exception as exc:
                verdict = "raised: %r" % (exc,)
            sys.__stdout__.write(verdict)
            sys.__stdout__.flush()
            """
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "ok", result.stdout)

    def test_module_still_loads_its_public_surface(self):
        result = _run(
            """
            import nexshell
            names = [n for n in ("Session", "PortForward", "PayloadGenerator",
                                 "Core", "main", "print_banner")
                     if hasattr(nexshell, n)]
            sys.__stdout__.write(",".join(names))
            sys.__stdout__.flush()
            """
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.split(","),
            ["Session", "PortForward", "PayloadGenerator", "Core", "main",
             "print_banner"],
        )


if __name__ == "__main__":
    unittest.main()
