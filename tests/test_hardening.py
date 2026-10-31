"""Fleet authentication, audit chain, scope enforcement and hardening controls.

Covers the Red Team hardening layer that sits on top of the C2 API:

* per-agent derived beacon keys with replay protection and revocation,
* tamper-evident audit chain,
* emergency kill switch,
* engagement-scope enforcement on tasking,
* attack-path resolution,
* signed evidence bundles,
* WebSocket tickets (JWT never in a URL) and the CSP header.
"""

import os
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

try:
    from fastapi.testclient import TestClient
    from c2.server import create_app
    FASTAPI_AVAILABLE = True
except ImportError:                                   # pragma: no cover
    FASTAPI_AVAILABLE = False

from c2 import agent_keys
from c2.audit import GENESIS, AuditTrail
from c2.attackpath import resolve, is_goal, build_graph

ENV_KEYS = (
    "NEXSHELL_C2_HOST", "NEXSHELL_C2_PORT", "NEXSHELL_C2_DEBUG",
    "NEXSHELL_SECRET_KEY", "NEXSHELL_AGENT_KEY", "NEXSHELL_DB_PATH",
    "NEXSHELL_API_KEYS", "NEXSHELL_ALLOWED_ORIGINS", "NEXSHELL_LOG_LEVEL",
    "NEXSHELL_AGENT_KEY_STRICT", "NEXSHELL_SCOPE_ENFORCE", "NEXSHELL_ATREST",
)

ADMIN_PASSWORD = "correct-horse-battery-staple"
ROOT_KEY = "root-agent-key-" + "x" * 32


# ══════════════════════════════════════════════════════════════════════════════
#  Pure units
# ══════════════════════════════════════════════════════════════════════════════

class AgentKeyTests(unittest.TestCase):
    def test_derivation_is_deterministic_and_distinct(self):
        first = agent_keys.derive_agent_key(ROOT_KEY, 'alpha')
        self.assertEqual(first, agent_keys.derive_agent_key(ROOT_KEY, 'alpha'))
        self.assertNotEqual(first, agent_keys.derive_agent_key(ROOT_KEY, 'beta'))
        self.assertTrue(first.startswith(agent_keys.KEY_PREFIX))

    def test_verification_rejects_wrong_agent_and_root(self):
        key = agent_keys.derive_agent_key(ROOT_KEY, 'alpha')
        self.assertTrue(agent_keys.verify_agent_key(ROOT_KEY, 'alpha', key))
        self.assertFalse(agent_keys.verify_agent_key(ROOT_KEY, 'beta', key))
        self.assertFalse(agent_keys.verify_agent_key(ROOT_KEY, 'alpha', ROOT_KEY))
        self.assertFalse(agent_keys.verify_agent_key(ROOT_KEY, 'alpha', ''))

    def test_rotating_the_root_key_invalidates_the_fleet(self):
        key = agent_keys.derive_agent_key(ROOT_KEY, 'alpha')
        rotated = ROOT_KEY + '-rotated'
        self.assertFalse(agent_keys.verify_agent_key(rotated, 'alpha', key))

    def test_short_root_key_is_refused(self):
        with self.assertRaises(agent_keys.AgentKeyError):
            agent_keys.derive_agent_key('short', 'alpha')

    def test_empty_agent_id_is_refused(self):
        with self.assertRaises(agent_keys.AgentKeyError):
            agent_keys.derive_agent_key(ROOT_KEY, '   ')

    def test_replay_window(self):
        self.assertTrue(agent_keys.sequence_acceptable(5, 4))
        self.assertTrue(agent_keys.sequence_acceptable(4, 4))   # idempotent retry
        self.assertFalse(agent_keys.sequence_acceptable(3, 4))  # replay
        self.assertTrue(agent_keys.sequence_acceptable(1, None))
        self.assertTrue(agent_keys.sequence_acceptable(None, 9))

    def test_sequence_parsing(self):
        self.assertEqual(agent_keys.parse_sequence('42'), 42)
        self.assertIsNone(agent_keys.parse_sequence(''))
        self.assertIsNone(agent_keys.parse_sequence('abc'))
        self.assertIsNone(agent_keys.parse_sequence('-3'))

    def test_fingerprint_is_stable_and_not_the_key(self):
        key = agent_keys.derive_agent_key(ROOT_KEY, 'alpha')
        fingerprint = agent_keys.key_fingerprint(key)
        self.assertEqual(len(fingerprint), 16)
        self.assertNotIn(key[:16], fingerprint)


class AttackPathTests(unittest.TestCase):
    def _target(self, tid, **extra):
        base = {'id': tid, 'hostname': tid, 'ip': f'10.0.0.{abs(hash(tid)) % 250}',
                'os_type': 'windows', 'integrity': 'medium',
                'credential_count': 0, 'services': [], 'metadata': {},
                'target_type': 'workstation', 'tags': []}
        base.update(extra)
        return base

    def test_goal_detection(self):
        dc = self._target('dc01', target_type='domain controller', tags=['dc'])
        self.assertTrue(is_goal(dc, 'domain_admin'))
        self.assertTrue(is_goal(dc, 'any'))
        self.assertFalse(is_goal(self._target('ws'), 'domain_admin'))

        admin = self._target('rooted', integrity='system')
        self.assertTrue(is_goal(admin, 'admin'))

        with_creds = self._target('creds', credential_count=3)
        self.assertTrue(is_goal(with_creds, 'credentials'))

    def test_start_satisfying_goal_is_zero_hops(self):
        dc = self._target('dc01', target_type='domain controller')
        result = resolve([dc], start='dc01', goal='domain_admin')
        self.assertTrue(result['found'])
        self.assertEqual(result['hops'], 0)

    def test_pivot_path_is_found_with_reasons(self):
        jump = self._target('jump')
        dc = self._target('dc01', target_type='domain controller')
        jump['metadata'] = {'connections': [{'target': 'dc01',
                                             'label': 'trusted link'}]}
        result = resolve([jump, dc], start='jump', goal='domain_admin')
        self.assertTrue(result['found'], result)
        self.assertEqual(result['hops'], 1)
        self.assertEqual(result['target'], 'dc01')
        self.assertIn('reported a link', result['path'][0]['reason'])

    def test_lateral_edge_requires_a_credential(self):
        holder = self._target('holder', credential_count=2)
        peer = self._target('fileserver', services=[
            {'port': 445, 'service': 'smb', 'state': 'open'},
        ])
        graph = build_graph([holder, peer])
        kinds = {edge.kind for edge in graph['holder']}
        self.assertIn('lateral', kinds)

        without_creds = self._target('nocreds')
        graph = build_graph([without_creds, peer])
        self.assertNotIn('lateral', {edge.kind for edge in graph['nocreds']})

    def test_no_shared_subnet_inference(self):
        first = self._target('a', ip='10.0.0.1')
        second = self._target('b', ip='10.0.0.2')
        graph = build_graph([first, second])
        self.assertEqual(graph['a'], [])

    def test_unreachable_goal_is_reported(self):
        result = resolve([self._target('a')], start='a', goal='domain_admin')
        self.assertFalse(result['found'])
        self.assertIn('no path', result['reason'])

    def test_unknown_goal_is_rejected(self):
        with self.assertRaises(ValueError):
            resolve([self._target('a')], goal='take-over-the-world')


class AuditChainUnitTests(unittest.TestCase):
    def setUp(self):
        from db.database import NexDB
        from db.schema_v3 import SCHEMA_V3

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        path = os.path.join(self._tmp.name, 'nexshell.db')

        import sqlite3
        conn = sqlite3.connect(path)
        conn.execute('PRAGMA foreign_keys=ON')
        conn.executescript(SCHEMA_V3)
        conn.commit()
        conn.close()

        self.db = NexDB(path)
        self.addCleanup(self.db.close)
        self.trail = AuditTrail(self.db)

    def test_chain_is_intact_for_appends(self):
        for index in range(4):
            self.assertIsNotNone(
                self.trail.append('task.queued', agent_id='a1',
                                  message=f'entry {index}'))
        result = self.trail.verify()
        self.assertTrue(result['ok'], result)
        self.assertEqual(result['entries'], 4)

    def test_genesis_is_the_first_prev_hash(self):
        first = self.trail.append('agent.registered', agent_id='a1')
        self.assertEqual(first['prev_hash'], GENESIS)
        second = self.trail.append('task.done', agent_id='a1')
        self.assertEqual(second['prev_hash'], first['entry_hash'])

    def test_edited_row_breaks_the_chain(self):
        self.trail.append('task.queued', message='original')
        self.trail.append('task.done', message='second')
        self.db._execute("UPDATE c2_audit SET message='forged' WHERE id=1")

        result = self.trail.verify()
        self.assertFalse(result['ok'])
        self.assertEqual(result['first_bad_id'], 1)
        self.assertIn('entry_hash', result['reason'])

    def test_deleted_row_breaks_the_chain(self):
        for index in range(3):
            self.trail.append('task.queued', message=f'entry {index}')
        self.db._execute("DELETE FROM c2_audit WHERE id=2")

        result = self.trail.verify()
        self.assertFalse(result['ok'])
        self.assertEqual(result['first_bad_id'], 3)
        self.assertIn('prev_hash', result['reason'])

    def test_tamper_evident_but_not_unforgeable_alone(self):
        """A full rewrite produces a consistent chain — hence the head pin."""
        self.trail.append('task.queued', message='original')
        head_before = self.trail.head_hash()
        self.db._execute("DELETE FROM c2_audit")
        self.trail.append('task.queued', message='rewritten')
        self.assertTrue(self.trail.verify()['ok'])
        self.assertNotEqual(self.trail.head_hash(), head_before)

    def test_recent_filters(self):
        self.trail.append('task.queued', agent_id='a1')
        self.trail.append('agent.registered', agent_id='a2')
        self.assertEqual(len(self.trail.recent()), 2)
        self.assertEqual(len(self.trail.recent(agent_id='a2')), 1)
        self.assertEqual(len(self.trail.recent(event_type='task.queued')), 1)

    def test_unavailable_table_is_a_noop(self):
        bare = AuditTrail(None)
        self.assertFalse(bare.available())
        self.assertIsNone(bare.append('task.queued'))
        self.assertFalse(bare.verify()['ok'])


# ══════════════════════════════════════════════════════════════════════════════
#  API integration
# ══════════════════════════════════════════════════════════════════════════════

@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI and httpx are required")
class HardeningApiTests(unittest.TestCase):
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
            agent_key=ROOT_KEY,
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
        self.db = self.app.state.nex_db
        self.manager = self.app.state.agent_manager

    def _stop_client(self):
        self.client.__exit__(None, None, None)

    def _restore_env(self):
        os.environ.pop("NEXSHELL_ADMIN_PASSWORD", None)
        for key, value in self._saved_env.items():
            if value is not None:
                os.environ[key] = value

    def _beacon(self, external_id='ext-1', key=None, headers=None, **extra):
        body = {"agent_id": external_id, "hostname": "tgt",
                "ip": "10.0.0.5", "os": "linux"}
        body.update(extra)
        merged = dict(headers or {})
        merged["X-Agent-Key"] = key if key is not None else ROOT_KEY
        return self.client.post("/api/v1/agents/beacon", json=body,
                                headers=merged)

    # ── beacon keys ──────────────────────────────────────────────────────────

    def test_derived_key_is_accepted_and_recorded(self):
        key = agent_keys.derive_agent_key(ROOT_KEY, 'ext-1')
        response = self._beacon(key=key)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers.get('x-agent-key'), None)

        agent = self.manager.list_all()[0]
        self.assertEqual(agent['auth_mode'], 'derived')

    def test_derived_key_of_another_agent_is_rejected(self):
        key = agent_keys.derive_agent_key(ROOT_KEY, 'someone-else')
        response = self._beacon(key=key)
        self.assertEqual(response.status_code, 401)

    def test_shared_root_key_is_accepted_but_counted(self):
        self.assertEqual(self._beacon().status_code, 200)
        self.assertEqual(self.manager.root_key_uses, 1)
        self.assertEqual(self.manager.list_all()[0]['auth_mode'], 'root')

    def test_strict_mode_refuses_the_shared_key(self):
        with mock.patch.dict(os.environ, {'NEXSHELL_AGENT_KEY_STRICT': '1'}):
            self.assertEqual(self._beacon().status_code, 401)
            key = agent_keys.derive_agent_key(ROOT_KEY, 'ext-1')
            self.assertEqual(self._beacon(key=key).status_code, 200)

    def test_replayed_beacon_is_refused(self):
        key = agent_keys.derive_agent_key(ROOT_KEY, 'ext-1')
        self.assertEqual(self._beacon(key=key,
                                      headers={'X-Agent-Seq': '7'}).status_code, 200)
        self.assertEqual(self._beacon(key=key,
                                      headers={'X-Agent-Seq': '7'}).status_code, 200)
        self.assertEqual(self._beacon(key=key,
                                      headers={'X-Agent-Seq': '3'}).status_code, 409)

    def test_enroll_issues_a_working_per_agent_key(self):
        response = self.client.post("/api/v1/agents/enroll", headers=self.headers,
                                    json={"agent_id": "planned-1"})
        self.assertEqual(response.status_code, 200, response.text)
        issued = response.json()["agent_key"]
        self.assertTrue(issued.startswith(agent_keys.KEY_PREFIX))
        self.assertEqual(issued,
                         agent_keys.derive_agent_key(ROOT_KEY, 'planned-1'))
        self.assertEqual(self._beacon('planned-1', key=issued).status_code, 200)

    def test_revoked_agent_cannot_re_enrol(self):
        key = agent_keys.derive_agent_key(ROOT_KEY, 'ext-1')
        self.assertEqual(self._beacon(key=key).status_code, 200)

        revoked = self.client.post('/api/v1/agents/ext-1/revoke',
                                   headers=self.headers)
        self.assertEqual(revoked.status_code, 200, revoked.text)

        self.assertEqual(self._beacon(key=key).status_code, 403)

    def test_revocation_survives_a_restart(self):
        self.client.post('/api/v1/agents/ext-1/revoke', headers=self.headers)
        from c2.agents.manager import AgentManager
        reloaded = AgentManager(db=self.db)
        self.assertTrue(reloaded.is_revoked('ext-1'))

    # ── audit ────────────────────────────────────────────────────────────────

    def test_audit_records_security_events_and_verifies(self):
        self._beacon()
        self.assertEqual(self._beacon().status_code, 200)

        response = self.client.get('/api/v1/audit/verify', headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertTrue(body['ok'], body)
        self.assertGreaterEqual(body['entries'], 1)
        self.assertIn('head', body)

        recent = self.client.get('/api/v1/audit/recent', headers=self.headers).json()
        types = [entry['event_type'] for entry in recent['entries']]
        self.assertIn('agent.registered', types)

    def test_task_queued_is_audited_even_though_it_skips_c2_events(self):
        """Noise filtering for c2_events must not silence the audit chain."""
        agent_id = self._beacon().json()['agent_id']
        self.client.post(f'/api/v1/agents/{agent_id}/task', headers=self.headers,
                         json={'command': 'id'})

        types = [entry['event_type'] for entry in self.audit_recent()]
        self.assertIn('task.queued', types)
        self.assertEqual(
            len(self.db._fetchall(
                "SELECT id FROM c2_events WHERE event_type='task.queued'")),
            0,
        )

    def test_audit_detects_forgery(self):
        self._beacon()
        self.db._execute("UPDATE c2_audit SET message='forged' WHERE id=1")
        body = self.client.get('/api/v1/audit/verify',
                               headers=self.headers).json()
        self.assertFalse(body['ok'])
        self.assertEqual(body['first_bad_id'], 1)

    def test_audit_head_is_pinnable(self):
        self._beacon()
        body = self.client.get('/api/v1/audit/head', headers=self.headers).json()
        self.assertEqual(len(body['head_hash']), 64)
        self.assertIn('…', body['fingerprint'])

    # ── scope enforcement ────────────────────────────────────────────────────

    def _define_scope(self, *ips):
        self.db.upsert_operation({'name': 'ops1', 'status': 'active',
                                  'scope_ips': list(ips)})

    def test_out_of_scope_target_is_blocked_in_enforce_mode(self):
        self._define_scope('192.168.10.0/24')
        agent_id = self._beacon().json()['agent_id']

        with mock.patch.dict(os.environ, {'NEXSHELL_SCOPE_ENFORCE': 'enforce'}):
            response = self.client.post(
                f'/api/v1/agents/{agent_id}/task', headers=self.headers,
                json={'command': 'id'})
        self.assertEqual(response.status_code, 403, response.text)
        self.assertIn('outside the engagement scope', response.text)

    def test_in_scope_target_is_allowed(self):
        self._define_scope('10.0.0.0/24')
        agent_id = self._beacon().json()['agent_id']
        with mock.patch.dict(os.environ, {'NEXSHELL_SCOPE_ENFORCE': 'enforce'}):
            response = self.client.post(
                f'/api/v1/agents/{agent_id}/task', headers=self.headers,
                json={'command': 'id'})
        self.assertEqual(response.status_code, 200, response.text)

    def test_warn_mode_records_a_violation_but_allows(self):
        self._define_scope('192.168.10.0/24')
        agent_id = self._beacon().json()['agent_id']
        with mock.patch.dict(os.environ, {'NEXSHELL_SCOPE_ENFORCE': 'warn'}):
            response = self.client.post(
                f'/api/v1/agents/{agent_id}/task', headers=self.headers,
                json={'command': 'id'})
        self.assertEqual(response.status_code, 200, response.text)
        entries = self.client.get('/api/v1/audit/recent?event_type=scope.violation',
                                  headers=self.headers).json()['entries']
        self.assertTrue(entries)
        self.assertIn('10.0.0.5', entries[0]['message'])

    def test_plugin_execution_is_scope_gated(self):
        self._define_scope('192.168.10.0/24')
        agent_id = self._beacon().json()['agent_id']
        with mock.patch.dict(os.environ, {'NEXSHELL_SCOPE_ENFORCE': 'enforce'}):
            response = self.client.post(
                '/api/v1/plugins/execute', headers=self.headers,
                json={'agent_id': agent_id, 'plugin_name': 'auto-enum-linux'})
        self.assertEqual(response.status_code, 403, response.text)

    # ── posture & kill switch ────────────────────────────────────────────────

    def test_posture_reports_every_control(self):
        self._beacon()
        body = self.client.get('/api/v1/system/posture',
                               headers=self.headers).json()
        ids = {check['id'] for check in body['checks']}
        for expected in ('agent_keys', 'atrest', 'plugin_signing',
                         'payload_signing', 'scope', 'audit_chain', 'loopback',
                         'not_sealed'):
            self.assertIn(expected, ids)
        self.assertEqual(body['score']['total'], 8)
        self.assertIn('scope', body)
        self.assertIn('defined', body['scope'])
        # Check ids are unique and the score can never exceed the total.
        self.assertEqual(len(ids), len(body['checks']))
        self.assertLessEqual(body['score']['passed'], body['score']['total'])

    def test_posture_scope_check_reflects_policy(self):
        """A deployment with no scope cannot claim scope enforcement."""
        body = self.client.get('/api/v1/system/posture',
                               headers=self.headers).json()
        scope_check = next(c for c in body['checks'] if c['id'] == 'scope')
        self.assertFalse(scope_check['ok'])
        self.assertIn('no scope defined', scope_check['detail'])

        self.db.upsert_operation({'name': 'ops-scope', 'status': 'active',
                                  'scope_ips': ['10.0.0.0/24']})
        with mock.patch.dict(os.environ, {'NEXSHELL_SCOPE_ENFORCE': 'enforce'}):
            body = self.client.get('/api/v1/system/posture',
                                   headers=self.headers).json()
        scope_check = next(c for c in body['checks'] if c['id'] == 'scope')
        self.assertTrue(scope_check['ok'], scope_check)

    def test_posture_is_operator_only(self):
        self.client.post('/api/v1/auth/operators', headers=self.headers, json={
            'username': 'viewer1', 'password': 'viewer-password-1',
            'role': 'viewer'})
        token = self.client.post('/api/v1/auth/login', json={
            'username': 'viewer1', 'password': 'viewer-password-1',
        }).json()['access_token']
        viewer = {'Authorization': f'Bearer {token}'}
        self.assertEqual(
            self.client.get('/api/v1/system/posture', headers=viewer).status_code,
            403)

    def test_status_is_public_and_reports_audit_health(self):
        self._beacon()
        response = self.client.get('/api/v1/system/status')
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertFalse(body['sealed'])
        self.assertTrue(body['audit']['intact'])

    def test_killswitch_requires_confirmation(self):
        response = self.client.post('/api/v1/system/killswitch',
                                    headers=self.headers,
                                    json={'confirm': 'yes'})
        self.assertEqual(response.status_code, 400)

    def test_killswitch_seals_the_deployment(self):
        self._beacon()
        before = self.app.state.jwt_auth.secret

        response = self.client.post('/api/v1/system/killswitch',
                                    headers=self.headers,
                                    json={'confirm': 'SEAL',
                                          'reason': 'test'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(response.json()['sealed'])
        self.assertNotEqual(self.app.state.jwt_auth.secret, before)

        # Every operator endpoint is refused, including with the old token.
        self.assertEqual(
            self.client.get('/api/v1/agents/', headers=self.headers).status_code,
            503)
        self.assertEqual(
            self.client.get('/api/v1/dashboard/summary',
                            headers=self.headers).status_code, 503)
        # ... but the status endpoint still answers.
        status = self.client.get('/api/v1/system/status')
        self.assertEqual(status.status_code, 200)
        self.assertTrue(status.json()['sealed'])

    def test_killswitch_is_audited(self):
        self.client.post('/api/v1/system/killswitch', headers=self.headers,
                         json={'confirm': 'SEAL'})
        entries = self.audit_recent()
        self.assertIn('killswitch.engaged',
                      [entry['event_type'] for entry in entries])

    def audit_recent(self):
        """Read the chain directly: the API is sealed after a kill switch."""
        return self.app.state.audit.recent()

    # ── websocket tickets ────────────────────────────────────────────────────

    def test_ws_ticket_is_single_use(self):
        response = self.client.post('/api/v1/auth/ws-ticket', headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        ticket = response.json()['ticket']
        self.assertLessEqual(response.json()['expires_in'], 30)

        store = self.app.state.ws_tickets
        self.assertIsNotNone(store.consume(ticket))
        self.assertIsNone(store.consume(ticket))     # burned

    def test_ws_ticket_carries_the_role(self):
        response = self.client.post('/api/v1/auth/ws-ticket', headers=self.headers)
        identity = self.app.state.ws_tickets.consume(response.json()['ticket'])
        self.assertEqual(identity['sub'], 'admin')
        self.assertEqual(identity['role'], 'admin')

    def test_expired_ticket_is_refused(self):
        from c2.auth import WSTicketStore
        store = WSTicketStore(ttl_sec=0)
        ticket = store.issue('admin', 'admin')['ticket']
        time.sleep(0.01)
        self.assertIsNone(store.consume(ticket))

    # ── headers ──────────────────────────────────────────────────────────────

    def test_content_security_policy_is_sent(self):
        response = self.client.get('/api/v1/system/status')
        csp = response.headers.get('content-security-policy', '')
        self.assertIn("default-src 'self'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertEqual(response.headers.get('x-frame-options'), 'DENY')
        self.assertIn('permissions-policy', {k.lower() for k in response.headers})

    def test_dashboard_assets_ship_the_new_views(self):
        index = self.client.get('/dashboard/')
        self.assertEqual(index.status_code, 200)
        for view in ('plugins', 'evidence', 'posture'):
            self.assertIn(f'data-view="{view}"', index.text)

        script = self.client.get('/dashboard/assets/app.js')
        self.assertEqual(script.status_code, 200)
        for function in ('renderPlugins', 'renderEvidence', 'renderPosture',
                         'canOperate', 'exportEvidence'):
            self.assertIn(function, script.text)
        # The JWT must not be placed in a WebSocket URL any more.
        self.assertNotIn('/ws/gui?token=', script.text)
        self.assertIn('/auth/ws-ticket', script.text)


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI and httpx are required")
class EvidenceBundleTests(unittest.TestCase):
    def setUp(self):
        self._saved_env = {key: os.environ.pop(key, None) for key in ENV_KEYS}
        self.addCleanup(self._restore_env)
        os.environ["NEXSHELL_ADMIN_PASSWORD"] = ADMIN_PASSWORD

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

        from c2.config import C2Config
        self.cfg = C2Config(
            host="127.0.0.1", port=8000, debug=False,
            db_path=str(self.root / "nexshell.db"),
            vault_key_path=str(self.root / "vault.key"),
            agent_key=ROOT_KEY,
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

    def _stop_client(self):
        self.client.__exit__(None, None, None)

    def _restore_env(self):
        os.environ.pop("NEXSHELL_ADMIN_PASSWORD", None)
        for key, value in self._saved_env.items():
            if value is not None:
                os.environ[key] = value

    def test_export_produces_a_bundle_with_signature_metadata(self):
        self.app.state.nex_db.add_evidence({
            'id': 'ev-1', 'type': 'command', 'sha256': 'a' * 64,
            'data_preview': 'Command: id\nuid=0(root)', 'host': '10.0.0.5',
            'operator': 'admin', 'filename': 'cmd.txt', 'note': 'proof',
        })

        response = self.client.post('/api/v1/evidence/export',
                                    headers=self.headers,
                                    json={'note': 'unit test'})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(len(body['sha256']), 64)
        self.assertGreaterEqual(body['entries'], 1)
        self.assertIn('download', body)
        # Signing depends on an operator key being present; both outcomes are
        # valid, but the report must be explicit.
        self.assertTrue(body['signed'] or body.get('sign_error'))

        download = self.client.get(body['download'], headers=self.headers)
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.headers['content-type'], 'application/zip')

        # One-shot: the token is consumed.
        self.assertEqual(
            self.client.get(body['download'], headers=self.headers).status_code,
            404)

    def test_exported_zip_contains_the_manifest(self):
        self.app.state.nex_db.add_evidence({
            'id': 'ev-2', 'type': 'file', 'sha256': 'b' * 64,
            'data_preview': 'secret material', 'host': 'h',
            'filename': 'k.pem', 'note': 'key',
        })
        body = self.client.post('/api/v1/evidence/export',
                                headers=self.headers,
                                json={}).json()
        download = self.client.get(body['download'], headers=self.headers)
        archive = self.root / 'bundle.zip'
        archive.write_bytes(download.content)
        with zipfile.ZipFile(archive) as zf:
            names = zf.namelist()
        self.assertIn('MANIFEST.json', names)
        self.assertIn('BUNDLE.json', names)

    def test_loot_and_findings_are_reachable(self):
        self.app.state.nex_db.add_loot(category='credentials',
                                       data='root:toor', host='10.0.0.5')
        self.app.state.nex_db.add_finding({'title': 'Weak ssh',
                                           'severity': 'high',
                                           'host': '10.0.0.5'})

        loot = self.client.get('/api/v1/loot/', headers=self.headers).json()
        self.assertEqual(loot['total'], 1)
        self.assertIn('encrypted_at_rest', loot)

        findings = self.client.get('/api/v1/findings/',
                                   headers=self.headers).json()
        self.assertEqual(findings['total'], 1)

        summary = self.client.get('/api/v1/loot/summary',
                                  headers=self.headers).json()
        self.assertIn('by_category', summary)


class TestSandboxTests(unittest.TestCase):
    """The suite must never touch the operator's real profile."""

    def test_config_and_default_db_are_outside_the_home_profile(self):
        import os
        from pathlib import Path

        from c2.config import CONFIG_DIR, CONFIG_FILE
        from db.database import _DEFAULT_DB_PATH

        temp = Path(os.environ.get('TEMP') or os.environ.get('TMP') or '/tmp')
        home_config = Path.home() / '.nexshell'

        self.assertNotEqual(CONFIG_DIR.resolve(), home_config.resolve())
        self.assertTrue(str(CONFIG_FILE.resolve()).startswith(str(temp.resolve())))
        self.assertTrue(str(_DEFAULT_DB_PATH.resolve()).startswith(str(temp.resolve())))

    def test_saving_config_does_not_reach_the_real_profile(self):
        import json

        from c2.config import C2Config, CONFIG_FILE

        cfg = C2Config(agent_key='x' * 32)
        cfg.save()
        self.assertTrue(CONFIG_FILE.exists())
        self.assertEqual(
            json.loads(CONFIG_FILE.read_text(encoding='utf-8'))['port'],
            cfg.port,
        )
        # ... and the operator's real file was not touched by that call.
        real = Path.home() / '.nexshell' / 'c2_config.json'
        if real.exists():
            self.assertNotEqual(real.resolve(), CONFIG_FILE.resolve())

    def test_default_db_path_honours_the_env_override(self):
        import importlib

        import db.database as db_module

        with mock.patch.dict('os.environ', {'NEXSHELL_DB_PATH': 'D:/x/y.db'}):
            reloaded = importlib.reload(db_module)
            try:
                self.assertEqual(str(reloaded._DEFAULT_DB_PATH), 'D:\\x\\y.db'
                                 if os.name == 'nt' else 'D:/x/y.db')
            finally:
                importlib.reload(db_module)


if __name__ == '__main__':
    unittest.main()
