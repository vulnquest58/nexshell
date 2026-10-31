"""Settings API: provenance, validation, restart semantics and secrets.

The settings page is only trustworthy if the server enforces the rules it
presents: environment-pinned values must be refused, invalid values rejected
before they reach the config, and secrets never returned.
"""

import json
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

import c2.config as config_module
from c2.config import C2Config

ENV_KEYS = (
    "NEXSHELL_C2_HOST", "NEXSHELL_C2_PORT", "NEXSHELL_C2_DEBUG",
    "NEXSHELL_SECRET_KEY", "NEXSHELL_AGENT_KEY", "NEXSHELL_DB_PATH",
    "NEXSHELL_API_KEYS", "NEXSHELL_ALLOWED_ORIGINS", "NEXSHELL_LOG_LEVEL",
    "NEXSHELL_PLUGIN_INTEGRITY", "NEXSHELL_PAYLOAD_INTEGRITY",
    "NEXSHELL_ATREST", "NEXSHELL_SCOPE_ENFORCE", "NEXSHELL_CLAIM_ENFORCE",
    "NEXSHELL_AGENT_KEY_STRICT",
)

ADMIN_PASSWORD = "correct-horse-battery-staple"
AGENT_KEY = "agent-key-" + "x" * 32


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI and httpx are required")
class SettingsApiTests(unittest.TestCase):
    def setUp(self):
        self._saved_env = {key: os.environ.pop(key, None) for key in ENV_KEYS}
        self.addCleanup(self._restore_env)
        os.environ["NEXSHELL_ADMIN_PASSWORD"] = ADMIN_PASSWORD

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

        # Point the config file at the temp dir so "save" never touches the
        # operator's real configuration.
        self._patch = mock.patch.multiple(
            config_module,
            CONFIG_DIR=self.root / 'config',
            CONFIG_FILE=self.root / 'config' / 'c2_config.json',
            VAULT_KEY=self.root / 'config' / 'vault.key',
        )
        self._patch.start()
        self.addCleanup(self._patch.stop)
        config_module.CONFIG_DIR.mkdir(parents=True, exist_ok=True)

        self.cfg = C2Config(
            host="127.0.0.1", port=8000, debug=False,
            db_path=str(self.root / "nexshell.db"),
            vault_key_path=str(self.root / "vault.key"),
            agent_key=AGENT_KEY,
            allowed_origins=["http://127.0.0.1:8000"],
        )
        self.cfg._loaded_from_disk = True     # behave like a real deployment

        self.app = create_app(self.cfg)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(self._stop_client)

        self.admin = self._login("admin", ADMIN_PASSWORD)

    def _stop_client(self):
        self.client.__exit__(None, None, None)

    def _restore_env(self):
        os.environ.pop("NEXSHELL_ADMIN_PASSWORD", None)
        config_module.POLICY_OVERRIDES = {}
        for key, value in self._saved_env.items():
            if value is not None:
                os.environ[key] = value

    def _login(self, username, password):
        response = self.client.post("/api/v1/auth/login", json={
            "username": username, "password": password})
        self.assertEqual(response.status_code, 200, response.text)
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    def _field(self, document, key):
        for section in document['sections']:
            for field in section['fields']:
                if field['key'] == key:
                    return field
        raise AssertionError(f'{key} not present in settings document')

    # ── document shape ──────────────────────────────────────────────────��────

    def test_document_is_grouped_and_complete(self):
        body = self.client.get('/api/v1/settings/', headers=self.admin).json()
        section_ids = [section['id'] for section in body['sections']]
        for expected in ('server', 'security', 'integrity', 'data', 'beacon',
                         'scope', 'secrets'):
            self.assertIn(expected, section_ids, expected)

        keys = {field['key']
                for section in body['sections'] for field in section['fields']}
        for expected in ('host', 'port', 'jwt_expire_hours', 'log_level',
                         'plugin_integrity', 'payload_integrity',
                         'atrest_policy', 'scope_enforce', 'claim_enforce',
                         'agent_key_strict', 'default_sleep', 'default_jitter',
                         'secret_key', 'agent_key', 'api_keys'):
            self.assertIn(expected, keys, expected)

    def test_every_field_carries_provenance_and_restart_flag(self):
        body = self.client.get('/api/v1/settings/', headers=self.admin).json()
        for section in body['sections']:
            for field in section['fields']:
                self.assertIn(field['source'], ('config', 'env', 'default'),
                              field['key'])
                self.assertIsInstance(field['restart_required'], bool,
                                      field['key'])
                self.assertIsInstance(field['read_only'], bool, field['key'])

    def test_secrets_are_fingerprints_not_values(self):
        body = self.client.get('/api/v1/settings/', headers=self.admin).json()
        secret = self._field(body, 'secret_key')
        self.assertEqual(len(secret['value']), 16)
        self.assertNotIn(self.cfg.secret_key, json.dumps(body))
        self.assertNotIn(self.cfg.agent_key, json.dumps(body))

    # ── validation ───────────────────────────────────────────────────────────

    def test_invalid_values_are_rejected_server_side(self):
        response = self.client.put('/api/v1/settings/', headers=self.admin,
                                   json={'values': {'port': 70000,
                                                    'jwt_expire_hours': 0,
                                                    'log_level': 'LOUD'}})
        self.assertEqual(response.status_code, 200, response.text)
        rejected = {item['key'] for item in response.json()['rejected']}
        self.assertEqual(rejected, {'port', 'jwt_expire_hours', 'log_level'})
        self.assertEqual(response.json()['applied'], [])
        self.assertEqual(self.cfg.port, 8000)      # untouched

    def test_unknown_setting_is_a_400(self):
        response = self.client.put('/api/v1/settings/', headers=self.admin,
                                   json={'values': {'not_a_setting': 1}})
        self.assertEqual(response.status_code, 400)
        self.assertIn('not_a_setting', response.text)

    def test_valid_change_is_applied_and_persisted(self):
        response = self.client.put('/api/v1/settings/', headers=self.admin,
                                   json={'values': {'jwt_expire_hours': 24,
                                                    'default_sleep': 45}})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(sorted(response.json()['applied']),
                         ['default_sleep', 'jwt_expire_hours'])
        self.assertEqual(self.cfg.jwt_expire_hours, 24)
        self.assertEqual(self.cfg.default_sleep, 45)

        saved = json.loads(config_module.CONFIG_FILE.read_text(encoding='utf-8'))
        self.assertEqual(saved['jwt_expire_hours'], 24)

    def test_restart_required_is_reported(self):
        response = self.client.put('/api/v1/settings/', headers=self.admin,
                                   json={'values': {'port': 8899,
                                                    'jwt_expire_hours': 6}})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn('port', response.json()['restart_required'])
        self.assertNotIn('jwt_expire_hours', response.json()['restart_required'])

    def test_unchanged_restart_value_is_not_flagged(self):
        response = self.client.put('/api/v1/settings/', headers=self.admin,
                                   json={'values': {'port': 8000}})
        self.assertEqual(response.json()['restart_required'], [])

    # ── policies ─────────────────────────────────────────────────────────────

    def test_policy_is_applied_live_and_persisted(self):
        response = self.client.put('/api/v1/settings/', headers=self.admin,
                                   json={'values': {'plugin_integrity': 'enforce'}})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn('plugin_integrity', response.json()['applied'])
        self.assertEqual(os.environ['NEXSHELL_PLUGIN_INTEGRITY'], 'enforce')

        saved = json.loads(config_module.CONFIG_FILE.read_text(encoding='utf-8'))
        self.assertEqual(saved['policy_overrides']['plugin_integrity'], 'enforce')

        from core import integrity
        self.assertEqual(integrity.resolve_mode(None), 'enforce')

    def test_invalid_policy_value_is_rejected(self):
        response = self.client.put('/api/v1/settings/', headers=self.admin,
                                   json={'values': {'atrest_policy': 'maybe'}})
        rejected = response.json()['rejected']
        self.assertEqual(rejected[0]['key'], 'atrest_policy')
        self.assertNotIn('NEXSHELL_ATREST', os.environ)

    def test_boolean_policy_round_trip(self):
        response = self.client.put('/api/v1/settings/', headers=self.admin,
                                   json={'values': {'claim_enforce': True}})
        self.assertIn('claim_enforce', response.json()['applied'])
        self.assertEqual(os.environ['NEXSHELL_CLAIM_ENFORCE'], '1')
        body = self.client.get('/api/v1/settings/', headers=self.admin).json()
        self.assertTrue(self._field(body, 'claim_enforce')['value'])

    def test_environment_pinned_policy_is_read_only(self):
        with mock.patch.dict(os.environ, {'NEXSHELL_ATREST': 'all'}):
            body = self.client.get('/api/v1/settings/', headers=self.admin).json()
            field = self._field(body, 'atrest_policy')
            self.assertEqual(field['source'], 'env')
            self.assertTrue(field['read_only'])
            self.assertEqual(field['value'], 'all')

            response = self.client.put('/api/v1/settings/', headers=self.admin,
                                       json={'values': {'atrest_policy': 'off'}})
        rejected = response.json()['rejected']
        self.assertEqual(rejected[0]['key'], 'atrest_policy')
        self.assertIn('NEXSHELL_ATREST', rejected[0]['reason'])

    def test_environment_pinned_config_value_is_read_only(self):
        with mock.patch.dict(os.environ, {'NEXSHELL_C2_HOST': '0.0.0.0'}):
            body = self.client.get('/api/v1/settings/', headers=self.admin).json()
            field = self._field(body, 'host')
            self.assertEqual(field['source'], 'env')
            self.assertTrue(field['read_only'])

    # ── secrets & rotation ───────────────────────────────────────────────────

    def test_rotation_requires_confirmation(self):
        response = self.client.post('/api/v1/settings/rotate', headers=self.admin,
                                    json={'target': 'secret_key', 'confirm': 'yes'})
        self.assertEqual(response.status_code, 400)

    def test_rotating_secret_key_invalidates_tokens(self):
        old = self.cfg.secret_key
        response = self.client.post('/api/v1/settings/rotate', headers=self.admin,
                                    json={'target': 'secret_key', 'confirm': 'ROTATE'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotEqual(self.cfg.secret_key, old)
        self.assertIn('every issued operator token', response.json()['consequence'])

        # The token used for the request is now invalid.
        self.assertEqual(
            self.client.get('/api/v1/settings/', headers=self.admin).status_code,
            401)

    def test_rotating_agent_key_changes_the_fleet(self):
        old = self.cfg.agent_key
        response = self.client.post('/api/v1/settings/rotate', headers=self.admin,
                                    json={'target': 'agent_key', 'confirm': 'ROTATE'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotEqual(self.cfg.agent_key, old)

    def test_api_key_lifecycle(self):
        issued = self.client.post('/api/v1/settings/api-keys', headers=self.admin)
        self.assertEqual(issued.status_code, 201, issued.text)
        key = issued.json()['api_key']
        self.assertTrue(key.startswith('nxsh_'))

        listing = self.client.get('/api/v1/settings/api-keys',
                                  headers=self.admin).json()
        self.assertEqual(listing['total'], 1)
        self.assertNotIn(key, json.dumps(listing))   # fingerprint only

        revoked = self.client.delete('/api/v1/settings/api-keys/0',
                                     headers=self.admin)
        self.assertEqual(revoked.status_code, 200)
        self.assertEqual(revoked.json()['remaining'], 0)
        self.assertEqual(
            self.client.delete('/api/v1/settings/api-keys/5',
                               headers=self.admin).status_code, 404)

    # ── operators ────────────────────────────────────────────────────────────

    def test_operator_creation_enforces_policy(self):
        short = self.client.post('/api/v1/settings/operators', headers=self.admin,
                                 json={'username': 'bob', 'password': 'short',
                                       'role': 'operator'})
        self.assertEqual(short.status_code, 400)

        bad_role = self.client.post('/api/v1/settings/operators',
                                    headers=self.admin,
                                    json={'username': 'bob',
                                          'password': 'long-enough-password',
                                          'role': 'root'})
        self.assertEqual(bad_role.status_code, 400)

        ok = self.client.post('/api/v1/settings/operators', headers=self.admin,
                              json={'username': 'bob',
                                    'password': 'long-enough-password',
                                    'role': 'viewer'})
        self.assertEqual(ok.status_code, 201, ok.text)

    def test_cannot_disable_yourself_or_the_last_admin(self):
        self.assertEqual(
            self.client.delete('/api/v1/settings/operators/admin',
                               headers=self.admin).status_code, 409)
        self.client.post('/api/v1/settings/operators', headers=self.admin,
                         json={'username': 'carol',
                               'password': 'long-enough-password',
                               'role': 'operator'})
        disabled = self.client.delete('/api/v1/settings/operators/carol',
                                      headers=self.admin)
        self.assertEqual(disabled.status_code, 200, disabled.text)

    # ── authorization ────────────────────────────────────────────────────────

    def test_viewer_cannot_read_or_write_settings(self):
        self.client.post('/api/v1/settings/operators', headers=self.admin,
                         json={'username': 'watch',
                               'password': 'long-enough-password',
                               'role': 'viewer'})
        viewer = self._login('watch', 'long-enough-password')
        self.assertEqual(
            self.client.get('/api/v1/settings/', headers=viewer).status_code, 403)
        self.assertEqual(
            self.client.put('/api/v1/settings/', headers=viewer,
                            json={'values': {'debug': True}}).status_code, 403)

    def test_anonymous_is_rejected(self):
        self.assertEqual(self.client.get('/api/v1/settings/').status_code, 401)


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI and httpx are required")
class SettingsProxyPortsAndOperatorEditTests(unittest.TestCase):
    """Proxy configuration, port validation probes and operator editing."""

    def setUp(self):
        self._saved_env = {key: os.environ.pop(key, None) for key in ENV_KEYS}
        self.addCleanup(self._restore_env)
        os.environ["NEXSHELL_ADMIN_PASSWORD"] = ADMIN_PASSWORD

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

        self._patch = mock.patch.multiple(
            config_module,
            CONFIG_DIR=self.root / 'config',
            CONFIG_FILE=self.root / 'config' / 'c2_config.json',
            VAULT_KEY=self.root / 'config' / 'vault.key',
        )
        self._patch.start()
        self.addCleanup(self._patch.stop)
        config_module.CONFIG_DIR.mkdir(parents=True, exist_ok=True)

        self.cfg = C2Config(
            host="127.0.0.1", port=8000, debug=False,
            db_path=str(self.root / "nexshell.db"),
            vault_key_path=str(self.root / "vault.key"),
            agent_key=AGENT_KEY,
            allowed_origins=["http://127.0.0.1:8000"],
        )
        self.cfg._loaded_from_disk = True

        self.app = create_app(self.cfg)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(self._stop_client)
        self.admin = self._login("admin", ADMIN_PASSWORD)

    def _stop_client(self):
        self.client.__exit__(None, None, None)

    def _restore_env(self):
        os.environ.pop("NEXSHELL_ADMIN_PASSWORD", None)
        config_module.POLICY_OVERRIDES = {}
        for key, value in self._saved_env.items():
            if value is not None:
                os.environ[key] = value

    def _login(self, username, password):
        response = self.client.post("/api/v1/auth/login", json={
            "username": username, "password": password})
        self.assertEqual(response.status_code, 200, response.text)
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    def _field(self, document, key):
        for section in document['sections']:
            for field in section['fields']:
                if field['key'] == key:
                    return field
        raise AssertionError(f'{key} missing')

    def _create(self, username, password='long-enough-password', role='operator'):
        response = self.client.post('/api/v1/settings/operators',
                                    headers=self.admin,
                                    json={'username': username,
                                          'password': password, 'role': role})
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    # ── ports section ────────────────────────────────────────────────────────

    def test_ports_section_lists_every_port(self):
        body = self.client.get('/api/v1/settings/', headers=self.admin).json()
        ports = next(section for section in body['sections']
                     if section['id'] == 'ports')
        keys = {field['key'] for field in ports['fields']}
        self.assertEqual(keys, {'port', 'dashboard_port', 'default_listener_port'})
        for field in ports['fields']:
            self.assertEqual(field['type'], 'port')
            self.assertEqual(field['max'], 65535)

    def test_editing_a_port_validates_and_flags_restart(self):
        response = self.client.put('/api/v1/settings/', headers=self.admin,
                                   json={'values': {'default_listener_port': 5555,
                                                    'dashboard_port': 70000}})
        body = response.json()
        self.assertIn('default_listener_port', body['applied'])
        rejected = {item['key'] for item in body['rejected']}
        self.assertEqual(rejected, {'dashboard_port'})
        self.assertEqual(self.cfg.default_listener_port, 5555)
        self.assertNotIn('default_listener_port', body['restart_required'])

    def test_port_probe_reports_availability(self):
        free = self.client.get('/api/v1/settings/probe/port?port=59001',
                               headers=self.admin)
        self.assertEqual(free.status_code, 200, free.text)
        self.assertTrue(free.json()['available'])
        self.assertEqual(free.json()['port'], 59001)

        invalid = self.client.get('/api/v1/settings/probe/port?port=0',
                                  headers=self.admin)
        self.assertEqual(invalid.status_code, 400)

    def test_port_probe_detects_a_busy_port(self):
        import socket
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        busy_port = listener.getsockname()[1]
        self.addCleanup(listener.close)

        response = self.client.get(
            f'/api/v1/settings/probe/port?port={busy_port}', headers=self.admin)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()['available'])

    # ── proxy ────────────────────────────────────────────────────────────────

    def test_proxy_section_present_and_disabled_by_default(self):
        body = self.client.get('/api/v1/settings/', headers=self.admin).json()
        proxy = next(section for section in body['sections']
                     if section['id'] == 'proxy')
        keys = {field['key'] for field in proxy['fields']}
        for expected in ('proxy_enabled', 'proxy_type', 'proxy_host',
                         'proxy_port', 'proxy_username', 'proxy_no_proxy'):
            self.assertIn(expected, keys)
        self.assertFalse(self._field(body, 'proxy_enabled')['value'])

    def test_proxy_can_be_configured_and_is_persisted(self):
        response = self.client.put('/api/v1/settings/', headers=self.admin,
                                   json={'values': {
                                       'proxy_host': 'proxy.corp.local',
                                       'proxy_port': 3128,
                                       'proxy_type': 'socks5',
                                       'proxy_username': 'svc',
                                       'proxy_password': 'Pr0xy-Secret!',
                                       'proxy_enabled': True,
                                   }})
        body = response.json()
        self.assertEqual(sorted(body['applied']), ['proxy_enabled', 'proxy_host',
                                                   'proxy_password', 'proxy_port',
                                                   'proxy_type', 'proxy_username'])
        self.assertEqual(body['rejected'], [])
        self.assertTrue(self.cfg.proxy_enabled)
        self.assertEqual(self.cfg.proxy_host, 'proxy.corp.local')
        self.assertEqual(self.cfg.proxy_type, 'socks5')

        # Credentials are redacted in the rendered URL and in the document.
        self.assertNotIn('Pr0xy-Secret!', self.cfg.proxy_url())
        document = body['settings']
        self.assertNotIn('Pr0xy-Secret!', json.dumps(document))
        self.assertTrue(self._field(document, 'proxy_password')['value'])

        # ... and survive a reload from disk.
        reloaded = C2Config.load()
        self.assertEqual(reloaded.proxy_host, 'proxy.corp.local')
        self.assertEqual(reloaded.proxy_password, 'Pr0xy-Secret!')

    def test_enabling_without_a_host_is_refused(self):
        response = self.client.put('/api/v1/settings/', headers=self.admin,
                                   json={'values': {'proxy_enabled': True}})
        body = response.json()
        self.assertNotIn('proxy_enabled', body['applied'])
        self.assertTrue(body['rejected'])
        self.assertFalse(self.cfg.proxy_enabled)

    def test_invalid_proxy_type_is_rejected(self):
        response = self.client.put('/api/v1/settings/', headers=self.admin,
                                   json={'values': {'proxy_type': 'gopher'}})
        rejected = {item['key'] for item in response.json()['rejected']}
        self.assertEqual(rejected, {'proxy_type'})

    def test_empty_proxy_password_keeps_the_stored_value(self):
        self.client.put('/api/v1/settings/', headers=self.admin,
                        json={'values': {'proxy_host': 'p.local',
                                         'proxy_password': 'keep-me'}})
        self.client.put('/api/v1/settings/', headers=self.admin,
                        json={'values': {'proxy_password': ''}})
        self.assertEqual(self.cfg.proxy_password, 'keep-me')

    def test_proxy_env_is_derived_when_enabled(self):
        self.assertEqual(self.cfg.proxy_env(), {})
        self.client.put('/api/v1/settings/', headers=self.admin,
                        json={'values': {'proxy_host': 'p.local',
                                         'proxy_port': 8080,
                                         'proxy_username': 'u',
                                         'proxy_password': 'pw',
                                         'proxy_enabled': True}})
        env = self.cfg.proxy_env()
        self.assertIn('http://u:pw@p.local:8080', env['HTTPS_PROXY'])
        self.assertIn('NO_PROXY', env)

    def test_proxy_probe_reports_unreachable_cleanly(self):
        response = self.client.post('/api/v1/settings/probe/proxy',
                                    headers=self.admin,
                                    json={'proxy_host': '127.0.0.1',
                                          'proxy_port': 59999})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()['reachable'])

    def test_proxy_probe_requires_host_and_port(self):
        response = self.client.post('/api/v1/settings/probe/proxy',
                                    headers=self.admin, json={})
        self.assertEqual(response.status_code, 400)

    # ── operator editing ─────────────────────────────────────────────────────

    def test_operator_can_be_renamed(self):
        self._create('alice')
        response = self.client.patch('/api/v1/settings/operators/alice',
                                     headers=self.admin,
                                     json={'username': 'alice.lead'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn('username', response.json()['updated'])
        self.assertEqual(response.json()['renamed_to'], 'alice.lead')
        self.assertIsNotNone(self.app.state.nex_db.find_operator('alice.lead'))
        self.assertIsNone(self.app.state.nex_db.find_operator('alice'))

    def test_operator_rename_rejects_conflicts_and_bad_names(self):
        self._create('alice')
        self._create('bob')
        conflict = self.client.patch('/api/v1/settings/operators/alice',
                                     headers=self.admin, json={'username': 'bob'})
        self.assertEqual(conflict.status_code, 409)

        bad = self.client.patch('/api/v1/settings/operators/alice',
                                headers=self.admin, json={'username': 'a'})
        self.assertEqual(bad.status_code, 400)

    def test_operator_password_can_be_changed(self):
        self._create('alice', 'original-password-1')
        response = self.client.patch('/api/v1/settings/operators/alice',
                                     headers=self.admin,
                                     json={'password': 'rotated-password-2'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn('password', response.json()['updated'])

        # The old password no longer authenticates, the new one does.
        old = self.client.post('/api/v1/auth/login', json={
            'username': 'alice', 'password': 'original-password-1'})
        self.assertEqual(old.status_code, 401)
        new = self.client.post('/api/v1/auth/login', json={
            'username': 'alice', 'password': 'rotated-password-2'})
        self.assertEqual(new.status_code, 200, new.text)

    def test_short_password_is_rejected_on_edit(self):
        self._create('alice')
        response = self.client.patch('/api/v1/settings/operators/alice',
                                     headers=self.admin, json={'password': 'short'})
        self.assertEqual(response.status_code, 400)

    def test_operator_role_can_be_changed(self):
        self._create('alice', role='viewer')
        response = self.client.patch('/api/v1/settings/operators/alice',
                                     headers=self.admin, json={'role': 'operator'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(
            self.app.state.nex_db.find_operator('alice')['role'], 'operator')

    def test_cannot_demote_self_or_the_last_admin(self):
        self.assertEqual(
            self.client.patch('/api/v1/settings/operators/admin',
                              headers=self.admin,
                              json={'role': 'viewer'}).status_code, 409)

        self._create('root2', role='admin')
        demote = self.client.patch('/api/v1/settings/operators/root2',
                                   headers=self.admin, json={'role': 'operator'})
        self.assertEqual(demote.status_code, 200, demote.text)  # two admins exist

    def test_disabled_operator_can_be_re_enabled(self):
        self._create('alice')
        self.client.delete('/api/v1/settings/operators/alice', headers=self.admin)
        self.assertEqual(
            self.client.post('/api/v1/auth/login', json={
                'username': 'alice', 'password': 'long-enough-password',
            }).status_code, 401)

        response = self.client.patch('/api/v1/settings/operators/alice',
                                     headers=self.admin, json={'active': True})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn('active', response.json()['updated'])
        self.assertEqual(
            self.client.post('/api/v1/auth/login', json={
                'username': 'alice', 'password': 'long-enough-password',
            }).status_code, 200)

    def test_no_change_is_reported_without_writing(self):
        self._create('alice')
        response = self.client.patch('/api/v1/settings/operators/alice',
                                     headers=self.admin, json={})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['updated'], [])

    def test_operator_edit_is_audited(self):
        self._create('alice')
        self.client.patch('/api/v1/settings/operators/alice', headers=self.admin,
                          json={'role': 'admin'})
        entries = self.app.state.audit.recent(event_type='operator.updated')
        self.assertTrue(entries)
        self.assertIn('alice', entries[0]['message'])

    def test_operator_edit_requires_admin(self):
        self._create('watch', role='viewer')
        viewer = self._login('watch', 'long-enough-password')
        response = self.client.patch('/api/v1/settings/operators/watch',
                                     headers=viewer, json={'role': 'admin'})
        self.assertEqual(response.status_code, 403)


class SettingsPersistenceUnitTests(unittest.TestCase):
    """The persisted policy overrides must be re-applied at import time."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_overrides_are_applied_unless_the_environment_pins_them(self):
        config_file = self.root / 'c2_config.json'
        config_file.write_text(json.dumps({
            'policy_overrides': {'plugin_integrity': 'enforce',
                                 'atrest_policy': 'all'},
        }), encoding='utf-8')

        saved_overrides = dict(config_module.POLICY_OVERRIDES)
        saved_env = {key: os.environ.pop(key, None)
                     for key in ('NEXSHELL_PLUGIN_INTEGRITY', 'NEXSHELL_ATREST')}
        self.addCleanup(self._restore, saved_overrides, saved_env)

        with mock.patch.object(config_module, 'CONFIG_FILE', config_file):
            config_module._apply_policy_overrides()

        self.assertEqual(os.environ['NEXSHELL_PLUGIN_INTEGRITY'], 'enforce')
        self.assertEqual(os.environ['NEXSHELL_ATREST'], 'all')

    def _restore(self, overrides, env):
        config_module.POLICY_OVERRIDES = overrides
        for key in ('NEXSHELL_PLUGIN_INTEGRITY', 'NEXSHELL_ATREST'):
            os.environ.pop(key, None)
        for key, value in env.items():
            if value is not None:
                os.environ[key] = value

    def test_environment_wins_over_persisted_override(self):
        config_file = self.root / 'c2_config.json'
        config_file.write_text(json.dumps({
            'policy_overrides': {'atrest_policy': 'all'},
        }), encoding='utf-8')

        saved_overrides = dict(config_module.POLICY_OVERRIDES)
        saved_env = {key: os.environ.pop(key, None)
                     for key in ('NEXSHELL_PLUGIN_INTEGRITY', 'NEXSHELL_ATREST')}
        self.addCleanup(self._restore, saved_overrides, saved_env)

        os.environ['NEXSHELL_ATREST'] = 'sensitive'
        with mock.patch.object(config_module, 'CONFIG_FILE', config_file):
            config_module._apply_policy_overrides()
        self.assertEqual(os.environ['NEXSHELL_ATREST'], 'sensitive')


if __name__ == '__main__':
    unittest.main()
