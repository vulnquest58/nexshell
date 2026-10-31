import os
import tempfile
import unittest
from pathlib import Path

try:
    from fastapi.testclient import TestClient
    from c2.server import create_app
    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False


ENV_KEYS = (
    "NEXSHELL_C2_HOST",
    "NEXSHELL_C2_PORT",
    "NEXSHELL_C2_DEBUG",
    "NEXSHELL_SECRET_KEY",
    "NEXSHELL_AGENT_KEY",
    "NEXSHELL_DB_PATH",
    "NEXSHELL_API_KEYS",
    "NEXSHELL_ALLOWED_ORIGINS",
    "NEXSHELL_LOG_LEVEL",
)

ADMIN_PASSWORD = "correct-horse-battery-staple"
AGENT_KEY = "agent-key-" + "x" * 32
RICH_BEACON = {
    "agent_id": "external-dc01",
    "hostname": "dc01",
    "ip": "10.10.10.7",
    "user": "svc_backup",
    "os": "windows",
    "os_version": "Server 2022",
    "arch": "x64",
    "integrity": "system",
    "target_type": "domain controller",
    "connection_port": 4444,
    "tags": ["tier0", "domain"],
    "services": [
        {
            "port": 445,
            "protocol": "tcp",
            "service": "smb",
            "version": "3.1.1",
            "state": "open",
        },
        {
            "port": 5985,
            "protocol": "tcp",
            "service": "winrm",
            "state": "open",
        },
    ],
    "metadata": {
        "password": "SuperSecret!",
        "note": "primary DC",
        "managed_by": "infra",
        "nested": {"api_key": "nested-secret", "region": "eu-west"},
    },
}


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI and httpx are required")
class DashboardApiTests(unittest.TestCase):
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
        self.headers = {
            "Authorization": f"Bearer {self._login()}",
        }
        self.agent_headers = {"X-Agent-Key": AGENT_KEY}

    def _stop_client(self):
        self.client.__exit__(None, None, None)

    def _restore_env(self):
        os.environ.pop("NEXSHELL_ADMIN_PASSWORD", None)
        for key, value in self._saved_env.items():
            if value is not None:
                os.environ[key] = value

    def _login(self) -> str:
        response = self.client.post("/api/v1/auth/login", json={
            "username": "admin",
            "password": ADMIN_PASSWORD,
        })
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["access_token"]

    def _register_beacon(self, payload) -> str:
        response = self.client.post(
            "/api/v1/agents/beacon",
            json=payload,
            headers=self.agent_headers,
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["agent_id"]

    def _register_rich_target(self) -> str:
        return self._register_beacon(RICH_BEACON)

    def test_dashboard_requires_auth(self):
        for path in (
            "/api/v1/dashboard/summary",
            "/api/v1/dashboard/targets",
            "/api/v1/dashboard/graph",
            "/api/v1/dashboard/events",
            "/api/v1/dashboard/targets/missing",
        ):
            self.assertEqual(self.client.get(path).status_code, 401, path)

    def test_control_plane_assets_are_served(self):
        index = self.client.get("/dashboard/")
        self.assertEqual(index.status_code, 200)
        self.assertIn("NexShell Control Plane", index.text)
        self.assertIn("assets/app.js", index.text)
        self.assertIn("assets/favicon.svg", index.text)

        script = self.client.get("/dashboard/assets/app.js")
        self.assertEqual(script.status_code, 200)
        self.assertIn("class NeuralGraph", script.text)

        favicon = self.client.get("/dashboard/assets/favicon.svg")
        self.assertEqual(favicon.status_code, 200)
        self.assertIn("image/svg+xml", favicon.headers["content-type"])

    def test_neural_graph_contains_target_intelligence(self):
        agent_id = self._register_rich_target()

        summary = self.client.get(
            "/api/v1/dashboard/summary", headers=self.headers
        )
        self.assertEqual(summary.status_code, 200, summary.text)
        data = summary.json()
        self.assertEqual(data["targets"]["total"], 1)
        self.assertEqual(data["targets"]["by_os"]["windows"], 1)
        self.assertEqual(data["services"]["total"], 2)

        response = self.client.get(
            f"/api/v1/dashboard/targets/{agent_id}/graph",
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200, response.text)
        graph = response.json()
        self.assertEqual(graph["scope"], "target")
        self.assertEqual(graph["target_id"], agent_id)
        self.assertEqual(graph["stats"]["targets"], 1)
        self.assertEqual(graph["stats"]["services"], 2)

        nodes = {node["id"]: node for node in graph["nodes"]}
        self.assertEqual(
            next(n for n in nodes.values() if n["type"] == "target")["label"],
            "dc01",
        )
        self.assertTrue(any(
            node["type"] == "service" and node["label"] == "445/tcp"
            for node in nodes.values()
        ))
        self.assertTrue(any(
            node["type"] == "connection" and "4444" in node["label"]
            for node in nodes.values()
        ))
        self.assertTrue(any(
            node["type"] == "profile" and
            node["label"] == "domain controller"
            for node in nodes.values()
        ))
        self.assertTrue(any(
            node["type"] == "access" and node["label"] == "system"
            for node in nodes.values()
        ))
        self.assertTrue(any(
            node["type"] == "tag" and node["label"] == "tier0"
            for node in nodes.values()
        ))

        target = graph["target"]
        self.assertEqual(target["target_type"], "domain controller")
        self.assertEqual(target["connection_port"], 4444)
        self.assertEqual(target["integrity"], "system")

        payload = response.text
        self.assertNotIn("SuperSecret!", payload)
        self.assertNotIn("nested-secret", payload)
        self.assertIn("[redacted]", payload)

    def test_target_dossier_and_summary_cross_references(self):
        agent_id = self._register_rich_target()
        db = self.app.state.nex_db
        db._execute(
            "INSERT INTO c2_credentials "
            "(id, agent_id, cred_type, username, domain, secret_enc) "
            "VALUES (?,?,?,?,?,?)",
            ("cred-1", agent_id, "password", "svc_backup", "CORP", b"x"),
        )
        db._execute(
            "INSERT INTO c2_events "
            "(event_type, source, agent_id, operator, severity, message, data) "
            "VALUES (?,?,?,?,?,?,?)",
            ("target.access", "test", agent_id, "admin", "success",
             "Operator confirmed access", '{"command":"whoami"}'),
        )
        db._execute(
            "INSERT INTO loot (id, host, category, source, data, confidence) "
            "VALUES (?,?,?,?,?,?)",
            ("loot-1", "10.10.10.7", "hash", "secretsdump",
             '{"user":"svc_backup","ntlm":"8846f7eaee8fb117ad06bdd830b7586c"}',
             "high"),
        )
        db.add_evidence({
            "id": "ev-1",
            "type": "screenshot",
            "sha256": "b" * 64,
            "data_text": "screen capture",
            "host": "10.10.10.7",
            "filename": "dc01-login.png",
            "operator": "admin",
        })
        task_id = self.app.state.agent_manager.send_task(
            agent_id, "whoami", operator="admin"
        )
        self.assertTrue(task_id)

        summary = self.client.get(
            "/api/v1/dashboard/summary", headers=self.headers
        ).json()
        self.assertEqual(summary["credentials"]["total"], 1)
        self.assertEqual(summary["tasks"]["total"], 1)
        # Two rows now: the agent registration recorded by the event-log sink
        # when the beacon above enrolled the target, plus the manual entry.
        self.assertEqual(summary["events"]["total_recent"], 2)
        self.assertEqual(summary["events"]["recent"][0]["message"],
                         "Operator confirmed access")

        target = self.client.get(
            f"/api/v1/dashboard/targets/{agent_id}", headers=self.headers
        )
        self.assertEqual(target.status_code, 200, target.text)
        dossier = target.json()
        self.assertEqual(dossier["credential_count"], 1)
        self.assertEqual(dossier["task_total"], 1)
        self.assertEqual(dossier["recent_tasks"][0]["command"], "whoami")

        # The inspector dossier must carry the full record, not just counts:
        # services, credentials (masked), loot, evidence and task status.
        self.assertEqual(len(dossier["services"]), 2)
        self.assertEqual(dossier["credentials"][0]["username"], "svc_backup")
        self.assertEqual(dossier["credentials"][0]["secret"], "***")
        self.assertEqual(sum(dossier["task_summary"].values()), 1)
        self.assertEqual(dossier["loot_count"], 1)
        self.assertEqual(dossier["evidence_count"], 1)
        self.assertEqual(dossier["loot"][0]["category"], "hash")
        self.assertIn("svc_backup", dossier["loot"][0]["preview"])
        self.assertEqual(dossier["evidence"][0]["filename"], "dc01-login.png")

        graph = self.client.get(
            f"/api/v1/dashboard/targets/{agent_id}/graph",
            headers=self.headers,
        ).json()
        types = [node["type"] for node in graph["nodes"]]
        self.assertIn("credential", types)
        self.assertIn("task", types)

    def test_overview_graph_and_missing_target(self):
        agent_id = self._register_rich_target()

        missing = self.client.get(
            "/api/v1/dashboard/targets/not-a-target/graph",
            headers=self.headers,
        )
        self.assertEqual(missing.status_code, 404)

        overview = self.client.get(
            "/api/v1/dashboard/graph", headers=self.headers
        )
        self.assertEqual(overview.status_code, 200, overview.text)
        graph = overview.json()
        self.assertEqual(graph["scope"], "overview")
        self.assertGreaterEqual(graph["stats"]["targets"], 1)
        self.assertFalse(any(
            node["type"] == "core" for node in graph["nodes"]
        ))
        self.assertEqual(graph["stats"]["connections"], 0)
        services = [
            node for node in graph["nodes"] if node["type"] == "service"
        ]
        self.assertTrue(services)
        self.assertTrue(all(
            service.get("parent") == f"target:{agent_id}"
            for service in services
        ))

        targeted = self.client.get(
            f"/api/v1/dashboard/graph?target_id={agent_id}",
            headers=self.headers,
        )
        self.assertEqual(targeted.status_code, 200, targeted.text)
        self.assertEqual(targeted.json()["scope"], "target")

    def test_overview_links_only_reported_target_relationships(self):
        dc_id = self._register_rich_target()
        web_beacon = {
            "agent_id": "external-web01",
            "hostname": "web01",
            "ip": "10.10.10.8",
            "user": "www-data",
            "os": "linux",
            "os_version": "Ubuntu 24.04",
            "arch": "x64",
            "integrity": "medium",
            "target_type": "web server",
            "services": [{
                "port": 80,
                "protocol": "tcp",
                "service": "http",
                "state": "open",
            }],
        }
        web_id = self._register_beacon(web_beacon)

        graph = self.client.get(
            "/api/v1/dashboard/graph", headers=self.headers
        ).json()
        self.assertEqual(graph["stats"]["connections"], 0)
        self.assertEqual(graph["stats"]["targets"], 2)

        web_beacon["metadata"] = {
            "connections": [{
                "target": "external-dc01",
                "label": "SMB pivot",
                "kind": "lateral movement",
                "confidence": "confirmed",
                "evidence": "operator reported target link",
            }],
        }
        self.assertEqual(self._register_beacon(web_beacon), web_id)

        graph = self.client.get(
            "/api/v1/dashboard/graph", headers=self.headers
        ).json()
        self.assertEqual(graph["stats"]["connections"], 1)
        edges = [
            edge for edge in graph["edges"]
            if edge["type"] == "connection"
        ]
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0]["label"], "SMB pivot")
        self.assertEqual(edges[0]["confidence"], "confirmed")
        self.assertEqual(
            {edges[0]["source"], edges[0]["target"]},
            {f"target:{dc_id}", f"target:{web_id}"},
        )
        linked = {
            node["id"]: node for node in graph["nodes"]
            if node["type"] == "target"
        }
        self.assertEqual(linked[f"target:{dc_id}"]["meta"]["connection_count"], 1)
        self.assertEqual(linked[f"target:{web_id}"]["meta"]["connection_count"], 1)

    def test_beacon_updates_accumulate_services(self):
        agent_id = self._register_rich_target()
        update = {
            "agent_id": "external-dc01",
            "services": [{
                "port": 22,
                "protocol": "tcp",
                "service": "ssh",
                "state": "open",
            }],
        }
        self.assertEqual(self._register_beacon(update), agent_id)

        graph = self.client.get(
            f"/api/v1/dashboard/targets/{agent_id}/graph",
            headers=self.headers,
        ).json()
        self.assertEqual(graph["stats"]["services"], 3)
        labels = {
            node["label"] for node in graph["nodes"]
            if node["type"] == "service"
        }
        self.assertEqual(labels, {"22/tcp", "445/tcp", "5985/tcp"})
        target = next(
            node for node in graph["nodes"] if node["type"] == "target"
        )
        self.assertEqual(target["label"], "dc01")
        self.assertEqual(target["meta"]["ip"], "10.10.10.7")
        self.assertEqual(target["meta"]["target_type"], "domain controller")


if __name__ == "__main__":
    unittest.main()
