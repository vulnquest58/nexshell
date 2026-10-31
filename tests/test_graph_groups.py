"""Directory grouping for the neural map (folder families).

The graph is organised the way the reference renderer organises a vault: every
target belongs to a directory group, the group carries a path-like index label,
and groups receive a curated palette colour on the client. Grouping must come
from reported telemetry only — never from an inferred shared subnet.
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

from c2.api.dashboard import GROUP_LABELS, target_group

ENV_KEYS = (
    "NEXSHELL_C2_HOST", "NEXSHELL_C2_PORT", "NEXSHELL_C2_DEBUG",
    "NEXSHELL_SECRET_KEY", "NEXSHELL_AGENT_KEY", "NEXSHELL_DB_PATH",
    "NEXSHELL_API_KEYS", "NEXSHELL_ALLOWED_ORIGINS", "NEXSHELL_LOG_LEVEL",
)

ADMIN_PASSWORD = "correct-horse-battery-staple"
AGENT_KEY = "agent-key-" + "x" * 32


class TargetGroupUnitTests(unittest.TestCase):
    def test_domain_controller_is_tier0(self):
        key, path, label = target_group({
            'target_type': 'domain controller', 'os_type': 'windows'})
        self.assertEqual(key, 'tier0')
        self.assertEqual(path, 'windows/tier0')
        self.assertEqual(label, GROUP_LABELS['tier0'])

    def test_tier0_tag_promotes_any_target(self):
        key, path, _ = target_group({
            'target_type': 'workstation', 'os_type': 'windows',
            'tags': ['tier0']})
        self.assertEqual(key, 'tier0')

    def test_role_mapping(self):
        cases = [
            ('web server', 'web'), ('database', 'data'), ('kubernetes', 'cloud'),
            ('file server', 'data'), ('firewall', 'network'),
            ('workstation', 'endpoints'), ('jump host', 'uncategorised'),
        ]
        for target_type, expected in cases:
            key, _, _ = target_group({'target_type': target_type,
                                      'os_type': 'linux'})
            self.assertEqual(key, expected, target_type)

    def test_lab_and_test_tags_stay_separate(self):
        for tag in ('lab', 'test', 'sandbox', 'dev'):
            key, _, _ = target_group({'target_type': 'host', 'os_type': 'linux',
                                      'tags': [tag]})
            self.assertEqual(key, 'lab', tag)

    def test_path_includes_platform_and_darwin_is_macos(self):
        _, path, _ = target_group({'target_type': 'workstation',
                                   'os_type': 'darwin'})
        self.assertEqual(path, 'macos/endpoints')

    def test_unknown_platform_is_normalised(self):
        _, path, _ = target_group({'target_type': 'x', 'os_type': 'plan9'})
        self.assertEqual(path, 'unknown/uncategorised')

    def test_every_group_has_a_label(self):
        for key in GROUP_LABELS:
            self.assertTrue(GROUP_LABELS[key])


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI and httpx are required")
class GraphGroupingApiTests(unittest.TestCase):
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

    def _beacon(self, external_id, **extra):
        body = {"agent_id": external_id, "hostname": external_id,
                "ip": "10.0.0.9", "os": "linux"}
        body.update(extra)
        response = self.client.post("/api/v1/agents/beacon", json=body,
                                    headers=self.agent_headers)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["agent_id"]

    def test_graph_payload_carries_groups(self):
        self._beacon('dc01', target_type='domain controller', os='windows',
                     tags=['tier0'])
        self._beacon('web01', target_type='web server')
        self._beacon('db01', target_type='database')

        graph = self.client.get('/api/v1/dashboard/graph',
                                headers=self.headers).json()
        self.assertIn('groups', graph)
        groups = graph['groups']
        self.assertGreaterEqual(len(groups), 3)

        by_id = {group['id']: group for group in groups}
        self.assertIn('tier0', by_id)
        self.assertIn('web', by_id)
        self.assertIn('data', by_id)

        tier0 = by_id['tier0']
        self.assertEqual(tier0['path'], 'windows/tier0')
        self.assertEqual(tier0['label'], GROUP_LABELS['tier0'])
        self.assertEqual(tier0['count'], 1)
        self.assertEqual(len(tier0['members']), 1)

        # Deterministic ordering for palette assignment.
        orders = [group['order'] for group in groups]
        self.assertEqual(orders, sorted(orders))

    def test_graph_targets_list_carries_groups(self):
        self._beacon('dc01', target_type='domain controller', os='windows')
        graph = self.client.get('/api/v1/dashboard/graph',
                                headers=self.headers).json()
        entry = graph['targets'][0]
        self.assertEqual(entry['group'], 'tier0')
        self.assertEqual(entry['group_path'], 'windows/tier0')
        self.assertTrue(entry['group_label'])

    def test_targets_expose_their_group(self):
        self._beacon('dc01', target_type='domain controller', os='windows')
        graph = self.client.get('/api/v1/dashboard/graph',
                                headers=self.headers).json()
        target = next(item for item in graph['targets'])
        self.assertEqual(target['id'], graph['targets'][0]['id'])
        dossier = self.client.get(
            f"/api/v1/dashboard/targets/{target['id']}",
            headers=self.headers).json()
        self.assertEqual(dossier['group'], 'tier0')
        self.assertEqual(dossier['group_path'], 'windows/tier0')

    def test_shared_subnet_does_not_create_a_group(self):
        self._beacon('a', target_type='workstation', ip='10.1.1.1')
        self._beacon('b', target_type='workstation', ip='10.1.1.2')
        graph = self.client.get('/api/v1/dashboard/graph',
                                headers=self.headers).json()
        groups = {group['id']: group for group in graph['groups']}
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups['endpoints']['count'], 2)

    def test_dashboard_ships_the_display_panel_and_palettes(self):
        script = self.client.get('/dashboard/assets/app.js')
        self.assertEqual(script.status_code, 200)
        text = script.text
        for marker in ('GROUP_PALETTES', 'Beautiful Default',
                       'Catppuccin Mocha', 'Tokyo Night Moon', 'Nord Aurora',
                       'High Discrimination', 'Gruvbox Dark',
                       'class DustField', 'paletteGroupColor',
                       'buildGroupIndexes', 'drawGroupContours',
                       'graph-display-panel'):
            self.assertIn(marker, text, marker)

        css = self.client.get('/dashboard/assets/app.css').text
        self.assertIn('.graph-display-panel', css)
        self.assertIn('.legend-group', css)

    def test_reference_ambience_constants_are_used(self):
        """Depth/parallax/split constants come straight from the reference."""
        text = self.client.get('/dashboard/assets/app.js').text
        for marker in ('background: 0.18', 'foreground: 1.9',
                       'vignette: 0.43', 'count: 120', 'irregularity: 0.6',
                       'dustFade: 0.35', 'dustBoost: 0.65', 'particleSize: 1'):
            self.assertIn(marker, text, marker)


if __name__ == '__main__':
    unittest.main()
