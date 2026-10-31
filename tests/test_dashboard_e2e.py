"""End-to-end dashboard test: dossier rendering and post-scan auto-refresh.

Unlike ``test_dashboard_api.py`` (which exercises the JSON contract), this test
boots a real C2 server, seeds a target with loot/evidence/credentials, and
drives the shipped dashboard in headless Chromium. It is the only test that
proves the *browser* wiring: selecting a node loads the full dossier, and a
scan-completion event re-reads it (and flags the node for its pulse) without a
page reload.

Skipped automatically when Playwright or a Chrome/Edge binary is unavailable.
"""
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except Exception:  # pragma: no cover - optional dependency
    PLAYWRIGHT_AVAILABLE = False

try:
    import httpx
    HTTPX_AVAILABLE = True
except Exception:  # pragma: no cover - optional dependency
    HTTPX_AVAILABLE = False

ROOT = Path(__file__).resolve().parents[1]
ADMIN_PASSWORD = "correct-horse-battery-staple"
AGENT_KEY = "agent-key-" + "x" * 32
BROWSER_CHANNELS = ("chrome", "msedge")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _browser_available() -> bool:
    if not PLAYWRIGHT_AVAILABLE:
        return False
    try:  # pragma: no cover - environment probe
        with sync_playwright() as pw:
            for channel in BROWSER_CHANNELS:
                try:
                    browser = pw.chromium.launch(channel=channel)
                except Exception:
                    continue
                browser.close()
                return True
    except Exception:
        return False
    return False


BROWSER_AVAILABLE = _browser_available()


@unittest.skipUnless(
    PLAYWRIGHT_AVAILABLE and HTTPX_AVAILABLE and BROWSER_AVAILABLE,
    "Playwright with a Chrome/Edge channel is required",
)
class DashboardDossierE2ETests(unittest.TestCase):
    """Drive the real dashboard; nothing here is mocked."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        root = Path(cls._tmp.name)
        cls.db_path = str(root / "nexshell.db")
        cls.port = _free_port()
        cls.base = f"http://127.0.0.1:{cls.port}"
        env = dict(os.environ)
        env.update({
            "NEXSHELL_C2_HOST": "127.0.0.1",
            "NEXSHELL_C2_PORT": str(cls.port),
            "NEXSHELL_DB_PATH": cls.db_path,
            "NEXSHELL_AGENT_KEY": AGENT_KEY,
            "NEXSHELL_ADMIN_PASSWORD": ADMIN_PASSWORD,
            "NEXSHELL_LOG_LEVEL": "WARNING",
        })
        cls._log = open(root / "server.log", "wb")
        cls.server = subprocess.Popen(
            [sys.executable, "-m", "c2.server"],
            cwd=str(ROOT), env=env,
            stdout=cls._log, stderr=subprocess.STDOUT,
        )
        cls.addClassCleanup(cls._stop)

        deadline = time.time() + 90
        while time.time() < deadline:
            if cls.server.poll() is not None:
                raise RuntimeError("C2 server exited during startup")
            try:
                with urllib.request.urlopen(f"{cls.base}/dashboard/", timeout=1):
                    return
            except (urllib.error.URLError, OSError):
                time.sleep(0.4)
        raise RuntimeError("C2 server did not become ready")

    @classmethod
    def _stop(cls):
        cls.server.terminate()
        try:
            cls.server.wait(timeout=15)
        except Exception:  # pragma: no cover - defensive
            cls.server.kill()
        cls._log.close()
        cls._tmp.cleanup()

    def _enrol(self, services):
        response = httpx.post(
            f"{self.base}/api/v1/agents/beacon",
            json={
                "agent_id": "external-dc01",
                "hostname": "dc01",
                "ip": "10.10.10.7",
                "user": "svc_backup",
                "os": "windows",
                "os_version": "Server 2022",
                "arch": "x64",
                "integrity": "system",
                "target_type": "domain controller",
                "tags": ["tier0", "domain"],
                "services": services,
            },
            headers={"X-Agent-Key": AGENT_KEY},
            timeout=15,
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["agent_id"]

    def _seed(self, agent_id):
        conn = sqlite3.connect(self.db_path, timeout=15)
        try:
            conn.execute(
                "INSERT INTO c2_credentials "
                "(id, agent_id, cred_type, username, domain, secret_enc) "
                "VALUES (?,?,?,?,?,?)",
                ("cred-1", agent_id, "password", "svc_backup", "CORP", b"x"),
            )
            conn.execute(
                "INSERT INTO loot (id, host, category, source, data, confidence) "
                "VALUES (?,?,?,?,?,?)",
                ("loot-1", "10.10.10.7", "hash", "secretsdump",
                 '{"user":"svc_backup"}', "high"),
            )
            conn.execute(
                "INSERT INTO evidence (id, type, sha256, data_text, host, "
                "session_id, operator, filename, note, ts) "
                "VALUES (?,?,?,?,?,?,?,?,?,datetime('now'))",
                ("ev-1", "screenshot", "b" * 64, "screen capture", "10.10.10.7",
                 0, "admin", "dc01-login.png", ""),
            )
            conn.commit()
        finally:
            conn.close()

    def _add_loot(self):
        conn = sqlite3.connect(self.db_path, timeout=15)
        try:
            conn.execute(
                "INSERT INTO loot (id, host, category, source, data, confidence) "
                "VALUES (?,?,?,?,?,?)",
                ("loot-2", "10.10.10.7", "credential", "lsass",
                 '{"user":"administrator"}', "high"),
            )
            conn.commit()
        finally:
            conn.close()

    def _launch(self, pw):
        last = None
        for channel in BROWSER_CHANNELS:
            try:
                return pw.chromium.launch(channel=channel)
            except Exception as exc:  # pragma: no cover - environment probe
                last = exc
        raise unittest.SkipTest(f"No usable browser: {last}")

    def test_dossier_and_post_scan_refresh(self):
        agent_id = self._enrol([
            {"port": 445, "protocol": "tcp", "service": "smb",
             "version": "3.1.1", "state": "open"},
            {"port": 5985, "protocol": "tcp", "service": "winrm",
             "state": "open"},
        ])
        self._seed(agent_id)

        with sync_playwright() as pw:
            browser = self._launch(pw)
            try:
                self._drive(browser, agent_id)
            finally:
                browser.close()

    def _drive(self, browser, agent_id):
        """Login, open the map, then assert the dossier and post-scan refresh."""
        errors = []
        page = browser.new_page(viewport={"width": 1600, "height": 950})
        page.on("pageerror", lambda exc: errors.append(str(exc)))

        page.goto(f"{self.base}/dashboard/", wait_until="networkidle")
        page.fill("#login-username", "admin")
        page.fill("#login-password", ADMIN_PASSWORD)
        page.click("#login-submit")
        page.wait_for_selector("#app", state="visible", timeout=20000)

        page.click('[data-view="neural"]')
        page.wait_for_function(
            "() => typeof state !== 'undefined' && !!state.graphInstance",
            timeout=20000,
        )
        page.wait_for_timeout(1000)

        # Selecting the node must load and render its full dossier.
        page.evaluate(
            "(id) => { const g = state.graphInstance;"
            " const n = g.nodeMap.get('target:' + id);"
            " g.select(n.id); handleNeuralNodeSelect(n); }",
            agent_id,
        )
        page.wait_for_function(
            "() => document.querySelector('#graph-inspector')"
            ".textContent.includes('TARGET DOSSIER')",
            timeout=20000,
        )
        panel = page.inner_text("#graph-inspector")
        for expected in ("445/tcp", "svc_backup", "hash", "dc01-login.png",
                         "Tasks by status"):
            self.assertIn(expected, panel)
        counters = page.eval_on_selector_all(
            ".dossier-counter strong",
            "els => els.map(e => e.textContent)",
        )
        self.assertEqual(counters[:6], ["2", "1", "0", "1", "1", "0"])

        # The layout requirement: three columns, no sideways scroll.
        layout = page.evaluate("""() => {
          const strip = document.querySelector('.dossier-counters');
          const boxes = [...strip.children]
            .map((el) => el.getBoundingClientRect());
          const rows = new Set(boxes.map((b) => Math.round(b.top)));
          const body = document.querySelector('.inspector-body');
          return {
            columns: boxes.length / rows.size,
            overflow: body.scrollWidth - body.clientWidth,
          };
        }""")
        self.assertEqual(layout["columns"], 3, layout)
        self.assertLessEqual(layout["overflow"], 1, layout)

        # A plugin completion must refresh the dossier with no reload.
        self._add_loot()
        page.evaluate(
            "(id) => refreshAfterScan('plugin.completed', {agent_id: id})",
            agent_id,
        )
        page.wait_for_function(
            "() => { const c = document.querySelectorAll("
            "'.dossier-counter strong');"
            " return c.length && c[3].textContent === '2'; }",
            timeout=20000,
        )

        # ...and flag the node so the "hot" ring pulse fires.
        pulse = page.evaluate(
            "(id) => ({ size: state.graphPulse.size,"
            " hot: !!(state.graphInstance.nodeMap"
            ".get('target:' + id) || {}).hot })",
            agent_id,
        )
        self.assertTrue(pulse["hot"], pulse)
        self.assertGreaterEqual(pulse["size"], 1)
        self.assertEqual(errors, [])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
