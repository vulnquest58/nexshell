"""C2 task lifecycle: persistence, scoping and plugin task records.

These tests pin down the behaviour that regressed silently before:

* every beacon used to DELETE the agent row (``INSERT OR REPLACE``), which
  cascaded through ``c2_tasks``/``c2_credentials`` and erased task history;
* ``task_result`` was not scoped to an agent, so any implant could overwrite
  another implant's results.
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

from core.plugin import NexPlugin
from core.timeutil import utcnow

ENV_KEYS = (
    "NEXSHELL_C2_HOST", "NEXSHELL_C2_PORT", "NEXSHELL_C2_DEBUG",
    "NEXSHELL_SECRET_KEY", "NEXSHELL_AGENT_KEY", "NEXSHELL_DB_PATH",
    "NEXSHELL_API_KEYS", "NEXSHELL_ALLOWED_ORIGINS", "NEXSHELL_LOG_LEVEL",
)

ADMIN_PASSWORD = "correct-horse-battery-staple"
AGENT_KEY = "agent-key-" + "x" * 32


class DummyPlugin(NexPlugin):
    """Plugin that needs no live session, so execution completes instantly."""

    name = "test-dummy"
    description = "Return a fixed marker"
    author = "tests"
    version = "1.0"
    platform = "all"
    category = "custom"
    mitre_id = "T0000"

    def run(self, session, args: list):
        self.loot("dummy-loot", category="custom", source="test")
        self.finding("Dummy finding", severity="low")
        return "dummy-ok"


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI and httpx are required")
class TaskLifecycleTests(unittest.TestCase):
    def setUp(self):
        self._saved_env = {key: os.environ.pop(key, None) for key in ENV_KEYS}
        self.addCleanup(self._restore_env)
        os.environ["NEXSHELL_ADMIN_PASSWORD"] = ADMIN_PASSWORD

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)

        from c2.config import C2Config
        self.cfg = C2Config(
            host="127.0.0.1",
            port=8000,
            debug=False,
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
        self.manager = self.app.state.agent_manager
        self.db = self.app.state.nex_db

    def _stop_client(self):
        self.client.__exit__(None, None, None)

    def _restore_env(self):
        os.environ.pop("NEXSHELL_ADMIN_PASSWORD", None)
        for key, value in self._saved_env.items():
            if value is not None:
                os.environ[key] = value

    # ── helpers ───────────────────────────────────────────────────────────────

    def _beacon(self, payload: dict) -> dict:
        response = self.client.post("/api/v1/agents/beacon", json=payload,
                                    headers=self.agent_headers)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def _task_rows(self, agent_id: str) -> list:
        return self.db._fetchall(
            "SELECT id, status, output FROM c2_tasks WHERE agent_id=?",
            (agent_id,),
        )

    # ── tests ─────────────────────────────────────────────────────────────────

    def test_task_survives_beacons_and_records_output(self):
        agent_id = self._beacon({"agent_id": "ext-1", "hostname": "tgt",
                                 "ip": "10.0.0.5", "os": "linux"})["agent_id"]

        queued = self.client.post(
            f"/api/v1/agents/{agent_id}/task", headers=self.headers,
            json={"command": "id"},
        )
        self.assertEqual(queued.status_code, 200, queued.text)
        task_id = queued.json()["task_id"]

        # The beacon that delivers the task must not wipe the task row.
        delivered = self._beacon({"agent_id": "ext-1", "hostname": "tgt"})
        self.assertEqual([t["id"] for t in delivered["tasks"]], [task_id])
        self.assertEqual(len(self._task_rows(agent_id)), 1)

        # The next beacon reports the result; a third beacon must not erase it.
        self._beacon({
            "agent_id": "ext-1", "hostname": "tgt",
            "task_result": {"task_id": task_id, "output": "uid=0(root)",
                            "status": "done"},
        })
        self._beacon({"agent_id": "ext-1", "hostname": "tgt"})

        rows = self._task_rows(agent_id)
        self.assertEqual(len(rows), 1, "task row disappeared between beacons")
        self.assertEqual(rows[0]["status"], "done")
        self.assertEqual(rows[0]["output"], "uid=0(root)")

        listed = self.client.get(f"/api/v1/agents/{agent_id}/tasks",
                                 headers=self.headers).json()["tasks"]
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["output"], "uid=0(root)")

        summary = self.client.get("/api/v1/dashboard/summary",
                                  headers=self.headers).json()
        self.assertEqual(summary["tasks"]["total"], 1)
        self.assertEqual(summary["tasks"]["by_status"].get("done"), 1)

    def test_credentials_keep_their_agent_link_across_beacons(self):
        agent_id = self._beacon({"agent_id": "ext-1", "hostname": "tgt",
                                 "os": "linux"})["agent_id"]
        self.db._execute(
            "INSERT INTO c2_credentials "
            "(id, agent_id, cred_type, username, secret_enc) "
            "VALUES (?,?,?,?,?)",
            ("cred-1", agent_id, "password", "svc", b"x"),
        )
        self._beacon({"agent_id": "ext-1", "hostname": "tgt"})

        summary = self.client.get("/api/v1/dashboard/summary",
                                  headers=self.headers).json()
        self.assertEqual(summary["credentials"]["total"], 1)

    def test_result_from_another_agent_is_rejected(self):
        agent_a = self._beacon({"agent_id": "ext-a", "hostname": "a",
                                "os": "linux"})["agent_id"]
        agent_b = self._beacon({"agent_id": "ext-b", "hostname": "b",
                                "os": "linux"})["agent_id"]

        task_id = self.client.post(
            f"/api/v1/agents/{agent_a}/task", headers=self.headers,
            json={"command": "whoami"},
        ).json()["task_id"]
        self._beacon({"agent_id": "ext-a", "hostname": "a"})

        # Agent B tries to complete (or blank out) agent A's task.
        self.assertFalse(
            self.manager.task_result(agent_b, task_id, "", "done")
        )
        self._beacon({
            "agent_id": "ext-b", "hostname": "b",
            "task_result": {"task_id": task_id, "output": "spoofed",
                            "status": "done"},
        })

        for row in self._task_rows(agent_a):
            self.assertNotEqual(row["output"], "spoofed")
        self.assertNotEqual(
            self.manager.task_status(task_id, agent_a)[0], "done"
        )
        self.assertTrue(self.manager.task_result(agent_a, task_id,
                                                 "root", "done"))

    def test_timeout_sweep_marks_silent_agents_dead(self):
        agent_id = self._beacon({"agent_id": "ext-1", "hostname": "tgt",
                                 "os": "linux"})["agent_id"]
        agent = self.manager.get(agent_id)
        self.assertIsNotNone(agent)

        from datetime import datetime, timedelta
        agent.last_seen = (utcnow()
                           - timedelta(seconds=agent.dead_after_seconds() + 5)
                           ).isoformat()

        dead = self.manager.sweep_dead_agents()
        self.assertEqual(dead, [agent_id])
        self.assertEqual(agent.status, "dead")

        row = self.db._fetchone(
            "SELECT status FROM c2_agents WHERE id=?", (agent_id,)
        )
        self.assertEqual(row["status"], "dead")

    def test_plugin_execution_registers_a_pollable_task(self):
        agent_id = self._beacon({"agent_id": "ext-1", "hostname": "tgt",
                                 "os": "linux"})["agent_id"]

        registry = self.app.state.plugin_registry
        registry._plugins[DummyPlugin.name] = DummyPlugin()
        self.addCleanup(registry._plugins.pop, DummyPlugin.name, None)

        response = self.client.post(
            "/api/v1/plugins/execute", headers=self.headers,
            json={"agent_id": agent_id, "plugin_name": DummyPlugin.name},
        )
        self.assertEqual(response.status_code, 200, response.text)
        task_id = response.json()["task_id"]

        import time
        deadline = time.time() + 10
        payload = {}
        while time.time() < deadline:
            poll = self.client.get(
                f"/api/v1/agents/{agent_id}/tasks/{task_id}",
                headers=self.headers,
            )
            self.assertEqual(poll.status_code, 200, poll.text)
            payload = poll.json()
            if payload.get("status") in ("done", "failed"):
                break
            time.sleep(0.1)

        self.assertEqual(payload.get("status"), "done", payload)
        self.assertIn("dummy-ok", payload.get("output", ""))
        self.assertEqual(payload.get("task_type"), "plugin")

    def test_plugin_categories_are_listed(self):
        response = self.client.get("/api/v1/plugins/categories/list",
                                   headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        categories = response.json()
        self.assertTrue(categories, "plugin categories must not be empty")
        self.assertIn("recon", categories)

    def test_multiple_v2_sessions_register_without_conflict(self):
        """Session-derived agents have no external_id; UNIQUE must hold NULL."""
        from c2.agents.manager import ManagedAgent

        for index in range(3):
            session_id = self.db.add_session(host=f"10.0.0.{index + 1}",
                                             port=4444, os="Linux")
            agent = ManagedAgent(f"sess-{index}",
                                 metadata={"session_id": session_id})
            self.manager.register(agent)

        rows = self.db._fetchall(
            "SELECT id, external_id FROM c2_agents ORDER BY id"
        )
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(row["external_id"] is None for row in rows))

    def test_loot_without_a_v2_session_row_is_still_stored(self):
        """Plugin loot used to fail the sessions(id) FK and be dropped."""
        plugin = DummyPlugin()
        plugin._db = self.db
        plugin._session = type("Agent", (), {"host": "10.0.0.5",
                                             "id": "abc123"})()
        plugin.loot("evidence-line", category="custom")

        rows = self.db.search_loot()
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["session_id"])

    # ── regressions found by running the lab against live hosts ───────────────

    def test_rebeacon_after_restart_reuses_the_persisted_target(self):
        """A restart must not clone the target or lose its history.

        The registry is in memory, so the first beacon after a restart finds no
        match. Minting a fresh id then collides with the UNIQUE ``external_id``
        column, so the INSERT fails silently: the database keeps a stale row and
        the live agent is never persisted.
        """
        payload = {"agent_id": "ext-stable", "hostname": "dc01",
                   "ip": "10.0.0.7", "os": "windows"}
        first = self._beacon(payload)["agent_id"]

        # Simulate a restart: drop every in-memory agent, keep the database.
        self.manager.db.clear()
        self.manager._by_external.clear()

        second = self._beacon(payload)["agent_id"]
        self.assertEqual(first, second, "beacon identity must survive a restart")

        rows = self.db._fetchall(
            "SELECT id, external_id FROM c2_agents WHERE external_id=?",
            ("ext-stable",),
        )
        self.assertEqual(len(rows), 1, rows)

    def test_beacon_services_reach_the_dashboard_graph(self):
        """A beacon's reported services must become target surface + edges."""
        agent_id = self._beacon({
            "agent_id": "ext-surface", "hostname": "web01", "ip": "10.0.0.9",
            "os": "linux",
            "services": [
                {"port": 22, "protocol": "tcp", "service": "ssh",
                 "state": "open"},
                {"port": 80, "protocol": "tcp", "service": "http",
                 "state": "open"},
            ],
        })["agent_id"]

        dossier = self.client.get(f"/api/v1/dashboard/targets/{agent_id}",
                                  headers=self.headers).json()
        self.assertEqual(len(dossier["services"]), 2)
        self.assertEqual({s["port"] for s in dossier["services"]}, {22, 80})

        graph = self.client.get("/api/v1/dashboard/graph",
                                headers=self.headers).json()
        types = [node["type"] for node in graph["nodes"]]
        self.assertEqual(types.count("service"), 2)
        self.assertEqual(graph["stats"]["edges"], 2)

    def test_task_is_attributed_to_the_queuing_operator(self):
        """The ledger must record who ran the command, not the literal 'operator'."""
        agent_id = self._beacon({"agent_id": "ext-attr", "hostname": "tgt",
                                 "ip": "10.0.0.11", "os": "linux"})["agent_id"]
        response = self.client.post(
            f"/api/v1/agents/{agent_id}/task",
            json={"command": "whoami", "task_type": "shell"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200, response.text)

        rows = self.db._fetchall(
            "SELECT operator FROM c2_tasks WHERE agent_id=?", (agent_id,)
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["operator"], "admin")


if __name__ == "__main__":
    unittest.main()
