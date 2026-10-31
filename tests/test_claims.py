"""Multi-operator deconfliction (target claims).

Two operators working one engagement used to be able to task the same host
simultaneously with no warning. A claim is a lease on a target: the first
operator owns it until expiry, a second gets 409, and a stale lease can never
freeze a target permanently.
"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from fastapi.testclient import TestClient
    from c2.server import create_app
    FASTAPI_AVAILABLE = True
except ImportError:                                   # pragma: no cover
    FASTAPI_AVAILABLE = False

from c2.claims import ClaimRegistry, clamp_ttl, enforce_enabled
from c2.config import C2Config

ENV_KEYS = (
    "NEXSHELL_C2_HOST", "NEXSHELL_C2_PORT", "NEXSHELL_C2_DEBUG",
    "NEXSHELL_SECRET_KEY", "NEXSHELL_AGENT_KEY", "NEXSHELL_DB_PATH",
    "NEXSHELL_API_KEYS", "NEXSHELL_ALLOWED_ORIGINS", "NEXSHELL_LOG_LEVEL",
    "NEXSHELL_CLAIM_ENFORCE", "NEXSHELL_SCOPE_ENFORCE",
)

ADMIN_PASSWORD = "correct-horse-battery-staple"
AGENT_KEY = "agent-key-" + "x" * 32


class ClaimRegistryUnitTests(unittest.TestCase):
    def setUp(self):
        from db.database import NexDB
        from db.schema_v3 import SCHEMA_V3
        import sqlite3

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        path = os.path.join(self._tmp.name, 'nexshell.db')

        conn = sqlite3.connect(path)
        conn.executescript(SCHEMA_V3)
        conn.commit()
        conn.close()

        self.db = NexDB(path)
        self.addCleanup(self.db.close)
        self.registry = ClaimRegistry(self.db)

    def test_claim_then_renew_by_same_operator(self):
        first = self.registry.claim('a1', 'alice', note='enum')
        self.assertTrue(first['acquired'])
        self.assertEqual(first['reason'], 'acquired')
        self.assertEqual(first['claim']['operator'], 'alice')

        second = self.registry.claim('a1', 'alice')
        self.assertTrue(second['acquired'])
        self.assertEqual(second['reason'], 'renewed')

    def test_second_operator_is_refused(self):
        self.registry.claim('a1', 'alice')
        result = self.registry.claim('a1', 'bob')
        self.assertFalse(result['acquired'])
        self.assertEqual(result['owner'], 'alice')
        self.assertIn('alice', result['reason'])

    def test_release_only_by_owner(self):
        self.registry.claim('a1', 'alice')
        self.assertFalse(self.registry.release('a1', 'bob')['released'])
        self.assertTrue(self.registry.release('a1', 'alice')['released'])
        self.assertIsNone(self.registry.get('a1'))

    def test_admin_force_release(self):
        self.registry.claim('a1', 'alice')
        self.assertTrue(self.registry.release('a1', 'admin', force=True)['released'])
        self.assertIsNone(self.registry.get('a1'))

    def test_expired_lease_frees_the_target(self):
        self.registry.claim('a1', 'alice', ttl_min=1)
        # Force expiry rather than sleeping a minute.
        self.db._execute(
            "UPDATE c2_claims SET expires_at='2000-01-01 00:00:00' WHERE agent_id='a1'"
        )
        self.assertIsNone(self.registry.get('a1'))
        self.assertTrue(self.registry.claim('a1', 'bob')['acquired'])

    def test_sweep_expired(self):
        self.registry.claim('a1', 'alice')
        self.registry.claim('a2', 'bob')
        self.db._execute(
            "UPDATE c2_claims SET expires_at='2000-01-01 00:00:00' WHERE agent_id='a1'"
        )
        self.assertEqual(self.registry.sweep_expired(), 1)
        self.assertEqual([c['agent_id'] for c in self.registry.list_all()], ['a2'])

    def test_check_allows_owner_and_reports_foreign(self):
        self.registry.claim('a1', 'alice')
        self.assertTrue(self.registry.check('a1', 'alice')['allowed'])

        with mock.patch.dict(os.environ, {'NEXSHELL_CLAIM_ENFORCE': ''}):
            advisory = self.registry.check('a1', 'bob')
        self.assertTrue(advisory['allowed'])          # advisory by default
        self.assertEqual(advisory['owner'], 'alice')

        with mock.patch.dict(os.environ, {'NEXSHELL_CLAIM_ENFORCE': '1'}):
            strict = self.registry.check('a1', 'bob')
        self.assertFalse(strict['allowed'])
        self.assertIn('alice', strict['reason'])

    def test_ttl_is_clamped(self):
        self.assertEqual(clamp_ttl(None), 30)
        self.assertEqual(clamp_ttl(0), 1)
        self.assertEqual(clamp_ttl(99999), 480)
        self.assertEqual(clamp_ttl('abc'), 30)

    def test_registry_without_table_degrades_to_no_claims(self):
        registry = ClaimRegistry(None)
        self.assertFalse(registry.available())
        self.assertIsNone(registry.get('a1'))
        self.assertTrue(registry.claim('a1', 'alice')['acquired'])
        self.assertTrue(registry.check('a1', 'bob')['allowed'])

    def test_enforce_flag_parsing(self):
        with mock.patch.dict(os.environ, {'NEXSHELL_CLAIM_ENFORCE': 'true'}):
            self.assertTrue(enforce_enabled())
        with mock.patch.dict(os.environ, {'NEXSHELL_CLAIM_ENFORCE': '0'}):
            self.assertFalse(enforce_enabled())


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI and httpx are required")
class ClaimApiTests(unittest.TestCase):
    def setUp(self):
        self._saved_env = {key: os.environ.pop(key, None) for key in ENV_KEYS}
        self.addCleanup(self._restore_env)
        os.environ["NEXSHELL_ADMIN_PASSWORD"] = ADMIN_PASSWORD

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)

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
        self._create_operator("alice", "alice-password-1", "operator")
        self._create_operator("bob", "bob-password-1", "operator")
        self.alice = self._login("alice", "alice-password-1")
        self.bob = self._login("bob", "bob-password-1")
        self.agent_headers = {"X-Agent-Key": AGENT_KEY}

    def _stop_client(self):
        self.client.__exit__(None, None, None)

    def _restore_env(self):
        os.environ.pop("NEXSHELL_ADMIN_PASSWORD", None)
        for key, value in self._saved_env.items():
            if value is not None:
                os.environ[key] = value

    def _login(self, username, password):
        response = self.client.post("/api/v1/auth/login", json={
            "username": username, "password": password})
        self.assertEqual(response.status_code, 200, response.text)
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    def _create_operator(self, username, password, role):
        response = self.client.post("/api/v1/auth/operators", headers=self.admin,
                                    json={"username": username,
                                          "password": password, "role": role})
        self.assertEqual(response.status_code, 201, response.text)

    def _agent(self, external_id='ext-1', ip='10.0.0.5'):
        response = self.client.post("/api/v1/agents/beacon",
                                    headers=self.agent_headers,
                                    json={"agent_id": external_id,
                                          "hostname": external_id, "ip": ip,
                                          "os": "linux"})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["agent_id"]

    def test_claim_reports_owner_and_blocks_second_operator(self):
        agent_id = self._agent()

        claimed = self.client.post(f"/api/v1/agents/{agent_id}/claim",
                                   headers=self.alice, json={"note": "smb enum"})
        self.assertEqual(claimed.status_code, 200, claimed.text)
        self.assertTrue(claimed.json()["acquired"])

        # Bob cannot claim it while Alice holds a live lease.
        second = self.client.post(f"/api/v1/agents/{agent_id}/claim",
                                  headers=self.bob, json={})
        self.assertEqual(second.status_code, 409, second.text)
        self.assertIn('alice', second.text)

        listing = self.client.get("/api/v1/agents/claims",
                                  headers=self.bob).json()
        self.assertEqual(listing['total'], 1)
        self.assertEqual(listing['claims'][0]['operator'], 'alice')

    def test_advisory_mode_allows_tasking_but_audits(self):
        agent_id = self._agent()
        self.client.post(f"/api/v1/agents/{agent_id}/claim", headers=self.alice,
                         json={})

        with mock.patch.dict(os.environ, {'NEXSHELL_CLAIM_ENFORCE': ''}):
            response = self.client.post(f"/api/v1/agents/{agent_id}/task",
                                        headers=self.bob,
                                        json={"command": "id"})
        self.assertEqual(response.status_code, 200, response.text)

        entries = self.app.state.audit.recent(event_type='claim.conflict')
        self.assertTrue(entries)
        self.assertIn('bob', entries[0]['message'])
        self.assertIn('alice', entries[0]['message'])

    def test_enforced_mode_blocks_task_and_plugin(self):
        agent_id = self._agent()
        self.client.post(f"/api/v1/agents/{agent_id}/claim", headers=self.alice,
                         json={})

        with mock.patch.dict(os.environ, {'NEXSHELL_CLAIM_ENFORCE': '1'}):
            task = self.client.post(f"/api/v1/agents/{agent_id}/task",
                                    headers=self.bob, json={"command": "id"})
            self.assertEqual(task.status_code, 409, task.text)
            self.assertIn('alice', task.text)

            plugin = self.client.post(
                "/api/v1/plugins/execute", headers=self.bob,
                json={"agent_id": agent_id, "plugin_name": "auto-enum-linux"})
            self.assertEqual(plugin.status_code, 409, plugin.text)

            # The owner is unaffected.
            own = self.client.post(f"/api/v1/agents/{agent_id}/task",
                                   headers=self.alice, json={"command": "id"})
            self.assertEqual(own.status_code, 200, own.text)

    def test_owner_release_then_other_operator_claims(self):
        agent_id = self._agent()
        self.client.post(f"/api/v1/agents/{agent_id}/claim", headers=self.alice,
                         json={})
        self.assertEqual(
            self.client.delete(f"/api/v1/agents/{agent_id}/claim",
                               headers=self.bob).status_code, 403)

        released = self.client.delete(f"/api/v1/agents/{agent_id}/claim",
                                      headers=self.alice)
        self.assertEqual(released.status_code, 200, released.text)

        taken = self.client.post(f"/api/v1/agents/{agent_id}/claim",
                                 headers=self.bob, json={})
        self.assertEqual(taken.status_code, 200, taken.text)

    def test_viewer_cannot_claim(self):
        agent_id = self._agent()
        self._create_operator("watch", "watch-password-1", "viewer")
        viewer = self._login("watch", "watch-password-1")
        response = self.client.post(f"/api/v1/agents/{agent_id}/claim",
                                    headers=viewer, json={})
        self.assertEqual(response.status_code, 403)

    def test_claim_requires_known_agent(self):
        response = self.client.post("/api/v1/agents/nope/claim",
                                    headers=self.alice, json={})
        self.assertEqual(response.status_code, 404)


if __name__ == '__main__':
    unittest.main()
