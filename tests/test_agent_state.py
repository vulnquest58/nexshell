"""Agent presentation state, beacon cadence and file-permission helpers.

``icon_state`` used to hold an OS icon file name internally while the API
accepted logical states (default/scanned/compromised/admin), so admin and
compromised counters were always zero. The cadence contract (``sleep_sec`` /
``jitter_pct``) is pinned here too because the implant used to read a key the
server never sent.
"""

import os
import tempfile
import unittest
from pathlib import Path

try:
    from fastapi.testclient import TestClient
    from c2.server import create_app
    FASTAPI_AVAILABLE = True
except ImportError:                                   # pragma: no cover
    FASTAPI_AVAILABLE = False

from c2.agents.manager import ManagedAgent
from core.fileperm import ensure_private_dir, restrict

ENV_KEYS = (
    "NEXSHELL_C2_HOST", "NEXSHELL_C2_PORT", "NEXSHELL_C2_DEBUG",
    "NEXSHELL_SECRET_KEY", "NEXSHELL_AGENT_KEY", "NEXSHELL_DB_PATH",
    "NEXSHELL_API_KEYS", "NEXSHELL_ALLOWED_ORIGINS", "NEXSHELL_LOG_LEVEL",
)

ADMIN_PASSWORD = "correct-horse-battery-staple"
AGENT_KEY = "agent-key-" + "x" * 32


class ManagedAgentStateTests(unittest.TestCase):
    """Unit-level checks with no HTTP stack involved."""

    def _agent(self, **metadata) -> ManagedAgent:
        return ManagedAgent("agent-1", metadata=metadata)

    def test_default_state_is_default(self):
        agent = self._agent()
        self.assertEqual(agent.icon_state, "default")
        self.assertEqual(agent.icon_file, "unknown-icon.png")

    def test_icon_state_transitions(self):
        agent = self._agent()

        self.assertEqual(agent.set_icon_state("scanned"), "scanned")
        self.assertEqual(agent.set_icon_state("compromised"), "compromised")
        self.assertEqual(agent.set_icon_state("admin"), "admin")

        # Returning to default clears every derived flag.
        self.assertEqual(agent.set_icon_state("default"), "default")
        for flag in ("scanned", "compromised", "admin"):
            self.assertNotIn(flag, agent.metadata)

    def test_invalid_state_is_rejected(self):
        with self.assertRaises(ValueError):
            self._agent().set_icon_state("root")

    def test_high_integrity_implies_admin_without_overwriting_os_icon(self):
        agent = self._agent()
        agent._os_type = "windows"
        agent._os_version = "10.0.22631"
        agent._integrity = "system"
        agent._refresh_icon_state()

        self.assertEqual(agent.icon_state, "admin")
        self.assertEqual(agent.icon_file, "win11-icon.png")

    def test_explicit_default_survives_a_refresh(self):
        agent = self._agent()
        agent.set_icon_state("compromised")
        agent.set_icon_state("default")
        agent._refresh_icon_state()
        self.assertEqual(agent.icon_state, "default")

    def test_dead_threshold_follows_beacon_cadence(self):
        fast = self._agent(sleep=5)
        slow = self._agent(sleep=120)

        self.assertEqual(fast.dead_after_seconds(), 120)   # floor
        self.assertEqual(slow.dead_after_seconds(), 600)

    def test_serialised_agent_exposes_cadence(self):
        agent = self._agent(sleep=30, jitter=10)
        payload = agent.to_dict()
        self.assertEqual(payload["sleep"], 30)
        self.assertEqual(payload["jitter"], 10)
        self.assertEqual(payload["icon_state"], "default")
        self.assertIn("icon_file", payload)


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI and httpx are required")
class AgentApiStateTests(unittest.TestCase):
    def setUp(self):
        self._saved_env = {key: os.environ.pop(key, None) for key in ENV_KEYS}
        self.addCleanup(self._restore_env)
        os.environ["NEXSHELL_ADMIN_PASSWORD"] = ADMIN_PASSWORD

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)

        from c2.config import C2Config
        self.cfg = C2Config(
            host="127.0.0.1", port=8000, debug=False,
            db_path=str(root / "nexshell.db"),
            vault_key_path=str(root / "vault.key"),
            agent_key=AGENT_KEY,
            allowed_origins=["http://127.0.0.1:8000"],
        )
        self.app = create_app(self.cfg)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(self._stop_client)

        token = self.client.post("/api/v1/auth/login", json={
            "username": "admin", "password": ADMIN_PASSWORD,
        }).json()["access_token"]
        self.headers = {"Authorization": f"Bearer {token}"}
        self.agent_headers = {"X-Agent-Key": AGENT_KEY}

    def _stop_client(self):
        self.client.__exit__(None, None, None)

    def _restore_env(self):
        os.environ.pop("NEXSHELL_ADMIN_PASSWORD", None)
        for key, value in self._saved_env.items():
            if value is not None:
                os.environ[key] = value

    def _beacon(self, payload: dict) -> dict:
        response = self.client.post("/api/v1/agents/beacon", json=payload,
                                    headers=self.agent_headers)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_beacon_returns_both_cadence_key_styles(self):
        body = self._beacon({"agent_id": "ext-1", "hostname": "tgt",
                             "os": "linux"})
        self.assertEqual(body["sleep_sec"], 10)
        self.assertEqual(body["jitter_pct"], 20)
        self.assertEqual(body["sleep"], 10)
        self.assertEqual(body["jitter"], 20)

    def test_icon_endpoint_updates_state_and_counters(self):
        agent_id = self._beacon({"agent_id": "ext-1", "hostname": "tgt",
                                 "os": "windows",
                                 "os_version": "10.0.19045"})["agent_id"]

        response = self.client.post(
            f"/api/v1/agents/{agent_id}/icon", headers=self.headers,
            json={"icon_state": "admin"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["icon_state"], "admin")
        self.assertEqual(response.json()["icon_file"], "win10-8-icon.png")

        stats = self.client.get("/api/v1/agents/stats/summary",
                                headers=self.headers).json()
        self.assertEqual(stats["admin"], 1)
        self.assertEqual(stats["compromised"], 0)

        self.client.post(f"/api/v1/agents/{agent_id}/icon", headers=self.headers,
                         json={"icon_state": "compromised"})
        stats = self.client.get("/api/v1/agents/stats/summary",
                                headers=self.headers).json()
        self.assertEqual(stats["compromised"], 1)

    def test_invalid_icon_state_returns_400(self):
        agent_id = self._beacon({"agent_id": "ext-1", "hostname": "tgt",
                                 "os": "linux"})["agent_id"]
        response = self.client.post(
            f"/api/v1/agents/{agent_id}/icon", headers=self.headers,
            json={"icon_state": "root"},
        )
        self.assertEqual(response.status_code, 400, response.text)

    def test_icon_state_persists_across_beacons(self):
        agent_id = self._beacon({"agent_id": "ext-1", "hostname": "tgt",
                                 "os": "linux"})["agent_id"]
        self.client.post(f"/api/v1/agents/{agent_id}/icon", headers=self.headers,
                         json={"icon_state": "scanned"})
        self._beacon({"agent_id": "ext-1", "hostname": "tgt"})

        target = self.client.get(f"/api/v1/dashboard/targets/{agent_id}",
                                 headers=self.headers).json()
        self.assertEqual(target["icon_state"], "scanned")

    def test_task_list_limit_is_bounded(self):
        agent_id = self._beacon({"agent_id": "ext-1", "hostname": "tgt",
                                 "os": "linux"})["agent_id"]
        too_big = self.client.get(f"/api/v1/agents/{agent_id}/tasks?limit=10000",
                                  headers=self.headers)
        self.assertEqual(too_big.status_code, 422)
        zero = self.client.get(f"/api/v1/agents/{agent_id}/tasks?limit=0",
                               headers=self.headers)
        self.assertEqual(zero.status_code, 422)


class FilePermissionTests(unittest.TestCase):
    def test_private_dir_is_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nested" / ".nexshell"
            self.assertTrue(ensure_private_dir(target))
            self.assertTrue(target.is_dir())

    def test_restrict_applies_platform_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "secret.key"
            path.write_bytes(b"key-material")
            self.assertTrue(restrict(path, 0o600))
            if os.name != 'nt':
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_restrict_on_missing_path_is_false_not_an_exception(self):
        self.assertFalse(restrict(Path(tempfile.gettempdir()) / "does-not-exist-xyz"))

    def test_restrict_never_touches_directories(self):
        """Breaking inheritance on a directory once denied access to its files."""
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "cfg"
            folder.mkdir()
            (folder / "keep.db").write_bytes(b"payload")

            self.assertFalse(restrict(folder, 0o700))
            # The child must still be readable by this process.
            self.assertEqual((folder / "keep.db").read_bytes(), b"payload")

    def test_restrict_keeps_the_file_readable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.key"
            path.write_bytes(b"secret")
            restrict(path, 0o600)
            self.assertEqual(path.read_bytes(), b"secret")
            with open(path, 'r+b'):
                pass


if __name__ == "__main__":
    unittest.main()
