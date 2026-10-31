"""Role-based access control for the C2 API.

A ``viewer`` operator is read-only: it must not be able to task an implant,
run plugins, mutate the vault, or pull plaintext secrets out of it. Until
``require_role`` existed every authenticated token had full operator power.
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
VIEWER_PASSWORD = "viewer-password-1234"
VIEWER_USER = "auditor"
AGENT_KEY = "agent-key-" + "x" * 32


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI and httpx are required")
class RoleBasedAccessTests(unittest.TestCase):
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

        self.admin = self._login("admin", ADMIN_PASSWORD)
        self._create_operator(VIEWER_USER, VIEWER_PASSWORD, "viewer")
        self.viewer = self._login(VIEWER_USER, VIEWER_PASSWORD)
        self.agent_headers = {"X-Agent-Key": AGENT_KEY}

    def _stop_client(self):
        self.client.__exit__(None, None, None)

    def _restore_env(self):
        os.environ.pop("NEXSHELL_ADMIN_PASSWORD", None)
        for key, value in self._saved_env.items():
            if value is not None:
                os.environ[key] = value

    # ── helpers ───────────────────────────────────────────────────────────────

    def _login(self, username: str, password: str) -> dict:
        response = self.client.post("/api/v1/auth/login", json={
            "username": username, "password": password,
        })
        self.assertEqual(response.status_code, 200, response.text)
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    def _create_operator(self, username: str, password: str, role: str):
        response = self.client.post(
            "/api/v1/auth/operators", headers=self.admin,
            json={"username": username, "password": password, "role": role},
        )
        self.assertEqual(response.status_code, 201, response.text)

    def _register_agent(self) -> str:
        response = self.client.post("/api/v1/agents/beacon", headers=self.agent_headers,
                                    json={"agent_id": "ext-1", "hostname": "tgt",
                                          "ip": "10.0.0.5", "os": "linux"})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["agent_id"]

    def _add_credential(self, agent_id: str) -> str:
        response = self.client.post(
            "/api/v1/credentials/", headers=self.admin,
            json={"agent_id": agent_id, "cred_type": "password",
                  "username": "svc_backup", "secret": "S3cret-Value!"},
        )
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["id"]

    # ── tests ─────────────────────────────────────────────────────────────────

    def test_viewer_cannot_task_an_agent(self):
        agent_id = self._register_agent()
        response = self.client.post(
            f"/api/v1/agents/{agent_id}/task", headers=self.viewer,
            json={"command": "id"},
        )
        self.assertEqual(response.status_code, 403, response.text)

        # ... while an operator still can.
        allowed = self.client.post(
            f"/api/v1/agents/{agent_id}/task", headers=self.admin,
            json={"command": "id"},
        )
        self.assertEqual(allowed.status_code, 200, allowed.text)

    def test_viewer_cannot_mutate_or_remove_targets(self):
        agent_id = self._register_agent()
        for method, path, body in (
            ("post", f"/api/v1/agents/{agent_id}/tag", {"tags": ["x"]}),
            ("post", f"/api/v1/agents/{agent_id}/icon",
             {"icon_state": "compromised"}),
            ("delete", f"/api/v1/agents/{agent_id}", None),
        ):
            kwargs = {"headers": self.viewer}
            if body is not None:
                kwargs["json"] = body
            response = getattr(self.client, method)(path, **kwargs)
            self.assertEqual(response.status_code, 403, (method, path))

    def test_viewer_cannot_execute_plugins(self):
        agent_id = self._register_agent()
        response = self.client.post(
            "/api/v1/plugins/execute", headers=self.viewer,
            json={"agent_id": agent_id, "plugin_name": "auto-enum-linux"},
        )
        self.assertEqual(response.status_code, 403, response.text)

    def test_viewer_sees_masked_secrets_but_reads_inventory(self):
        agent_id = self._register_agent()
        cred_id = self._add_credential(agent_id)

        listed = self.client.get("/api/v1/credentials/", headers=self.viewer)
        self.assertEqual(listed.status_code, 200, listed.text)
        credential = listed.json()["credentials"][0]
        self.assertEqual(credential["username"], "svc_backup")
        self.assertEqual(credential["secret"], "***")

        single = self.client.get(f"/api/v1/credentials/{cred_id}",
                                 headers=self.viewer)
        self.assertEqual(single.status_code, 200)
        self.assertEqual(single.json()["secret"], "***")

        # Operators still see the real value.
        operator_view = self.client.get(f"/api/v1/credentials/{cred_id}",
                                        headers=self.admin).json()
        self.assertEqual(operator_view["secret"], "S3cret-Value!")

    def test_viewer_cannot_export_secrets(self):
        agent_id = self._register_agent()
        self._add_credential(agent_id)
        for path in ("/api/v1/credentials/export/csv",
                     "/api/v1/credentials/export/hashes"):
            response = self.client.get(path, headers=self.viewer)
            self.assertEqual(response.status_code, 403, path)
            self.assertNotIn("S3cret-Value!", response.text)

    def test_viewer_cannot_write_to_the_vault(self):
        agent_id = self._register_agent()
        created = self.client.post(
            "/api/v1/credentials/", headers=self.viewer,
            json={"agent_id": agent_id, "cred_type": "password",
                  "username": "x", "secret": "y"},
        )
        self.assertEqual(created.status_code, 403)
        self.assertEqual(
            self.client.post("/api/v1/credentials/import/loot",
                             headers=self.viewer).status_code,
            403,
        )

    def test_integrity_report_is_admin_only(self):
        """Verification status is operator-critical but not viewer-visible."""
        self.assertEqual(
            self.client.get("/api/v1/plugins/integrity",
                            headers=self.viewer).status_code,
            403,
        )
        response = self.client.get("/api/v1/plugins/integrity",
                                   headers=self.admin)
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertIn("plugins", payload)
        self.assertIn("payloads", payload)
        self.assertIn("ok", payload["plugins"]["summary"])

    def test_reports_never_include_secrets_unless_requested(self):
        agent_id = self._register_agent()
        self._add_credential(agent_id)

        default = self.client.post("/api/v1/reports/generate",
                                   headers=self.admin,
                                   json={"format": "json"}).json()
        self.assertEqual(default["credentials"], [])

        requested = self.client.post("/api/v1/reports/generate",
                                     headers=self.admin,
                                     json={"format": "json",
                                           "include_creds": True}).json()
        self.assertEqual(len(requested["credentials"]), 1)


if __name__ == "__main__":
    unittest.main()
