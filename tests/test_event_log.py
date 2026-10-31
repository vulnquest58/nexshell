"""Persistent C2 event log.

``c2_events`` used to be read by the dashboard and never written, so the Event
Stream and the 24h activity chart were permanently empty.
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

ENV_KEYS = (
    "NEXSHELL_C2_HOST", "NEXSHELL_C2_PORT", "NEXSHELL_C2_DEBUG",
    "NEXSHELL_SECRET_KEY", "NEXSHELL_AGENT_KEY", "NEXSHELL_DB_PATH",
    "NEXSHELL_API_KEYS", "NEXSHELL_ALLOWED_ORIGINS", "NEXSHELL_LOG_LEVEL",
)

ADMIN_PASSWORD = "correct-horse-battery-staple"
AGENT_KEY = "agent-key-" + "x" * 32


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI and httpx are required")
class EventLogTests(unittest.TestCase):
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
        self.db = self.app.state.nex_db

    def _stop_client(self):
        self.client.__exit__(None, None, None)

    def _restore_env(self):
        os.environ.pop("NEXSHELL_ADMIN_PASSWORD", None)
        for key, value in self._saved_env.items():
            if value is not None:
                os.environ[key] = value

    def test_agent_registration_is_logged_once(self):
        self.client.post("/api/v1/agents/beacon", headers=self.agent_headers,
                         json={"agent_id": "ext-1", "hostname": "tgt",
                               "ip": "10.0.0.5", "os": "linux"})

        rows = self.db._fetchall(
            "SELECT event_type, source, message FROM c2_events "
            "WHERE event_type='agent.registered'"
        )
        self.assertEqual(len(rows), 1, "event written more than once")
        self.assertEqual(rows[0]["source"], "agent_manager")
        self.assertIn("tgt", rows[0]["message"] or "")

    def test_beacons_do_not_flood_the_log(self):
        for _ in range(3):
            self.client.post("/api/v1/agents/beacon", headers=self.agent_headers,
                             json={"agent_id": "ext-1", "hostname": "tgt",
                                   "os": "linux"})
        beacon_rows = self.db._fetchall(
            "SELECT id FROM c2_events WHERE event_type='agent.beacon'"
        )
        self.assertEqual(len(beacon_rows), 0)

    def test_task_results_are_logged_but_queue_transitions_are_not(self):
        agent_id = self.client.post(
            "/api/v1/agents/beacon", headers=self.agent_headers,
            json={"agent_id": "ext-1", "hostname": "tgt", "os": "linux"},
        ).json()["agent_id"]

        task_id = self.client.post(
            f"/api/v1/agents/{agent_id}/task", headers=self.headers,
            json={"command": "id"},
        ).json()["task_id"]
        self.client.post("/api/v1/agents/beacon", headers=self.agent_headers,
                         json={"agent_id": "ext-1", "hostname": "tgt"})
        self.client.post("/api/v1/agents/beacon", headers=self.agent_headers,
                         json={"agent_id": "ext-1", "hostname": "tgt",
                               "task_result": {"task_id": task_id,
                                               "output": "uid=0", "status": "done"}})

        self.assertEqual(
            len(self.db._fetchall(
                "SELECT id FROM c2_events WHERE event_type='task.queued'")),
            0,
        )
        results = self.db._fetchall(
            "SELECT message FROM c2_events WHERE event_type='task.done'")
        self.assertEqual(len(results), 1)
        self.assertIn(task_id, results[0]["message"])

    def test_dashboard_event_stream_reads_the_log(self):
        self.client.post("/api/v1/agents/beacon", headers=self.agent_headers,
                         json={"agent_id": "ext-1", "hostname": "tgt",
                               "os": "linux"})
        events = self.client.get("/api/v1/dashboard/events",
                                 headers=self.headers).json()
        self.assertGreaterEqual(events["total"], 1)
        self.assertEqual(events["events"][0]["type"], "agent.registered")
        self.assertEqual(events["events"][0]["severity"], "info")

        activity = self.client.get("/api/v1/dashboard/summary",
                                   headers=self.headers).json()["activity"]
        self.assertTrue(activity)
        self.assertGreaterEqual(sum(bucket["events"] for bucket in activity), 1)

    def test_agent_metadata_is_redacted_in_the_agents_api(self):
        self.client.post(
            "/api/v1/agents/beacon", headers=self.agent_headers,
            json={"agent_id": "ext-1", "hostname": "tgt", "os": "linux",
                  "metadata": {"password": "SuperSecret!", "note": "primary"}},
        )
        listed = self.client.get("/api/v1/agents/", headers=self.headers)
        self.assertEqual(listed.status_code, 200, listed.text)
        payload = listed.text
        self.assertNotIn("SuperSecret!", payload)
        self.assertIn("[redacted]", payload)
        self.assertIn("primary", payload)


if __name__ == "__main__":
    unittest.main()
