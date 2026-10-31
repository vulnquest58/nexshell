import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI and httpx are required")
class C2ApiSecurityTests(unittest.TestCase):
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

    def test_api_docs_are_disabled_by_default(self):
        self.assertEqual(self.client.get("/api/docs").status_code, 404)
        self.assertEqual(self.client.get("/api/openapi.json").status_code, 404)

    def test_operator_endpoints_require_auth(self):
        for path in (
            "/api/v1/agents/",
            "/api/v1/credentials/",
            "/api/v1/decisions/",
            "/api/v1/plugins/",
            "/ws/stats",
        ):
            self.assertEqual(self.client.get(path).status_code, 401, path)

    def test_default_credentials_are_gone(self):
        response = self.client.post("/api/v1/auth/login", json={
            "username": "admin",
            "password": "nexshell",
        })
        self.assertEqual(response.status_code, 401)

    def test_login_and_authenticated_access(self):
        token = self._login()
        headers = {"Authorization": f"Bearer {token}"}

        response = self.client.get("/api/v1/agents/", headers=headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["total"], 0)

        me = self.client.get("/api/v1/auth/me", headers=headers)
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["username"], "admin")

    def test_beacon_requires_agent_key(self):
        body = {
            "agent_id": "agent-1",
            "hostname": "target",
            "ip": "10.10.10.10",
            "user": "root",
            "os": "linux",
        }
        self.assertEqual(
            self.client.post("/api/v1/agents/beacon", json=body).status_code,
            401,
        )
        response = self.client.post(
            "/api/v1/agents/beacon", json=body,
            headers={"X-Agent-Key": AGENT_KEY},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(response.json().get("agent_id"))

    def test_admin_only_operator_creation(self):
        token = self._login()
        headers = {"Authorization": f"Bearer {token}"}
        body = {
            "username": "analyst",
            "password": "another-strong-password",
            "role": "operator",
        }

        self.assertEqual(
            self.client.post("/api/v1/auth/operators", json=body).status_code,
            401,
        )

        first = self.client.post("/api/v1/auth/operators", json=body, headers=headers)
        self.assertEqual(first.status_code, 201, first.text)
        duplicate = self.client.post(
            "/api/v1/auth/operators", json=body, headers=headers
        )
        self.assertEqual(duplicate.status_code, 409)

        weak = dict(body, username="weak", password="short")
        self.assertEqual(
            self.client.post(
                "/api/v1/auth/operators", json=weak, headers=headers
            ).status_code,
            400,
        )

    def test_login_rate_limiter_blocks_bruteforce(self):
        for _ in range(5):
            response = self.client.post("/api/v1/auth/login", json={
                "username": "admin",
                "password": "wrong-password",
            })
            self.assertEqual(response.status_code, 401)

        blocked = self.client.post("/api/v1/auth/login", json={
            "username": "admin",
            "password": ADMIN_PASSWORD,
        })
        self.assertEqual(blocked.status_code, 429)
        self.assertIn("Retry-After", blocked.headers)

    def test_deleted_operator_token_is_rejected(self):
        token = self._login()
        self.app.state.nex_db._execute(
            "DELETE FROM c2_operators WHERE username = ?", ("admin",)
        )
        response = self.client.get(
            "/api/v1/agents/",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 401)

    def test_decisions_current_and_evaluate(self):
        token = self._login()
        headers = {"Authorization": f"Bearer {token}"}

        current = self.client.get("/api/v1/decisions/", headers=headers)
        self.assertEqual(current.status_code, 200, current.text)
        self.assertEqual(current.json()["engine"], "nexshell-decision/1.0")
        self.assertIn("decisions", current.json())

        response = self.client.post(
            "/api/v1/decisions/evaluate",
            headers=headers,
            json={
                "goal": "domain_admin",
                "context": {
                    "sessions": [{
                        "id": 1,
                        "host": "10.10.10.10",
                        "os": "Windows",
                        "user": "alice",
                        "shell_type": "basic",
                    }],
                    "hosts": [{
                        "ip": "10.10.10.10",
                        "domain": "corp.example",
                        "tags": ["dc"],
                    }],
                    "services": [{
                        "host": "10.10.10.10",
                        "port": 389,
                        "service": "ldap",
                    }],
                },
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        decisions = response.json()["decisions"]
        self.assertTrue(decisions)
        self.assertEqual(decisions[0]["plugin"], "ad-attack")
        self.assertTrue(decisions[0]["goal_match"])

        invalid = self.client.post(
            "/api/v1/decisions/evaluate",
            headers=headers,
            json={"goal": "take-over-the-world", "context": {}},
        )
        self.assertEqual(invalid.status_code, 400)

    def test_api_key_lifecycle(self):
        token = self._login()
        headers = {"Authorization": f"Bearer {token}"}
        response = self.client.post("/api/v1/auth/apikey/generate", headers=headers)
        self.assertEqual(response.status_code, 200, response.text)
        api_key = response.json()["api_key"]

        authenticated = self.client.get(
            "/api/v1/agents/", headers={"X-API-Key": api_key}
        )
        self.assertEqual(authenticated.status_code, 200)

        self.assertEqual(
            self.client.get(
                "/api/v1/agents/", headers={"X-API-Key": "wrong"}
            ).status_code,
            401,
        )


if __name__ == "__main__":
    unittest.main()
