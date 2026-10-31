"""Dashboard asset gates.

The browser control plane has no build step, which is a deliberate operational
property (it runs from an air-gapped checkout) — but it also means nothing
compiles the JavaScript. These tests are the compiler: they catch broken syntax,
route/renderer drift, dead selectors, leaked debug statements and unbalanced
CSS before a human opens the page.

They run in the normal Python suite, so CI covers the frontend without adding a
Node build stage. The syntax check shells out to ``node --check`` when Node is
available and skips cleanly when it is not.
"""

import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

try:
    import fastapi  # noqa: F401
    import httpx    # noqa: F401
    _FASTAPI = True
except ImportError:                                   # pragma: no cover
    _FASTAPI = False

REPO = Path(__file__).resolve().parent.parent
ASSETS = REPO / 'web' / 'templates' / 'assets'
INDEX = REPO / 'web' / 'templates' / 'index.html'
JS = ASSETS / 'app.js'
CSS = ASSETS / 'app.css'


def read(path: Path) -> str:
    return path.read_text(encoding='utf-8')


def strip_js_comments_and_strings(source: str) -> str:
    """Best-effort scrub so brace/selector scans ignore literals."""
    source = re.sub(r'/\*.*?\*/', '', source, flags=re.S)
    source = re.sub(r'//[^\n]*', '', source)
    source = re.sub(r'`(?:\\.|[^`\\])*`', '``', source, flags=re.S)
    source = re.sub(r"'(?:\\.|[^'\\])*'", "''", source)
    source = re.sub(r'"(?:\\.|[^"\\])*"', '""', source)
    return source


class AssetPresenceTests(unittest.TestCase):
    def test_all_assets_exist_and_are_non_trivial(self):
        for path in (INDEX, JS, CSS):
            self.assertTrue(path.exists(), path)
            self.assertGreater(path.stat().st_size, 2000, path)


class JavaScriptSyntaxTests(unittest.TestCase):
    def test_node_parses_app_js(self):
        node = shutil.which('node')
        if node is None:
            self.skipTest('node is not installed')
        result = subprocess.run([node, '--check', str(JS)],
                                capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0,
                         f"app.js failed to parse:\n{result.stderr}")

    def test_braces_are_balanced(self):
        scrubbed = strip_js_comments_and_strings(read(JS))
        depth = 0
        for char in scrubbed:
            if char == '{':
                depth += 1
            elif char == '}':
                depth -= 1
                self.assertGreaterEqual(depth, 0, 'closing brace without opener')
        self.assertEqual(depth, 0, 'unbalanced braces in app.js')


class ViewRoutingTests(unittest.TestCase):
    """Every nav route must have a renderer, and vice versa."""

    def setUp(self):
        self.index = read(INDEX)
        self.js = read(JS)
        self.routes = set(re.findall(r'data-view="([a-z-]+)"', self.index))

    def test_nav_routes_exist(self):
        self.assertGreaterEqual(len(self.routes), 10, self.routes)
        for expected in ('overview', 'targets', 'neural', 'tasks', 'credentials',
                         'events', 'plugins', 'evidence', 'posture', 'settings',
                         'reports'):
            self.assertIn(expected, self.routes)

    def _renderer_map(self) -> dict:
        """Parse `const renderers = { … }` by lines: the closing brace is
        indented, so a `\\n};`-based regex over-captures the rest of the file."""
        mapping = {}
        inside = False
        for line in read(JS).splitlines():
            stripped = line.strip()
            if stripped.startswith('const renderers = {'):
                inside = True
                continue
            if not inside:
                continue
            if stripped == '};':
                break
            match = re.match(r'([a-z-]+):\s*([A-Za-z][A-Za-z0-9]*),?$', stripped)
            if match:
                mapping[match.group(1)] = match.group(2)
        return mapping

    def test_every_route_has_a_renderer(self):
        declared = set(self._renderer_map())
        missing = sorted(self.routes - declared)
        self.assertEqual(missing, [], f'routes without a renderer: {missing}')

    def test_no_orphan_renderer_routes(self):
        declared = set(self._renderer_map())
        orphans = sorted(declared - self.routes)
        self.assertEqual(orphans, [], f'renderers for unknown routes: {orphans}')

    def test_every_renderer_is_defined(self):
        mapping = self._renderer_map()
        self.assertGreaterEqual(len(mapping), 9, mapping)
        js = read(JS)
        for route, name in mapping.items():
            self.assertTrue(
                re.search(rf'(?:async\s+)?function\s+{name}\b', js),
                f'{route} is routed to {name}, which is not defined',
            )

    def test_view_meta_covers_every_route(self):
        block = re.search(r'const VIEW_META = \{(.*?)\n\};', self.js, re.S)
        self.assertIsNotNone(block)
        declared = set(re.findall(r'([a-z-]+):\s*\{', block.group(1)))
        missing = sorted(self.routes - declared)
        self.assertEqual(missing, [], f'routes missing VIEW_META: {missing}')


class SelectorResolverTests(unittest.TestCase):
    def test_every_id_selector_resolves(self):
        js = read(JS)
        index = read(INDEX)
        selectors = set(re.findall(r"\$\('#([a-zA-Z0-9_-]+)'\)", js))
        # Elements are either rendered as markup (`id="..."`), declared in the
        # page, or created imperatively (`node.id = '...'`) — all three count.
        rendered = set(re.findall(r'id="([a-zA-Z0-9_-]+)"', js))
        assigned = set(re.findall(r"\.id\s*=\s*'([a-zA-Z0-9_-]+)'", js))
        page = set(re.findall(r'id="([a-zA-Z0-9_-]+)"', index))
        unresolved = sorted(selectors - rendered - assigned - page)
        self.assertEqual(unresolved, [],
                         f'selectors with no element: {unresolved}')


class CssIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.css = read(CSS)

    def test_braces_are_balanced(self):
        depth = 0
        for char in self.css:
            if char == '{':
                depth += 1
            elif char == '}':
                depth -= 1
                self.assertGreaterEqual(depth, 0)
        self.assertEqual(depth, 0)

    def test_custom_properties_are_defined(self):
        defined = set(re.findall(r'(--[a-z0-9-]+)\s*:', self.css))
        referenced = set(re.findall(r'var\((--[a-z0-9-]+)', self.css))
        missing = sorted(referenced - defined)
        self.assertEqual(missing, [], f'undefined custom properties: {missing}')

    def test_graph_feature_styles_exist(self):
        for selector in ('.graph-display-panel', '.legend-group', '.display-grid',
                         '.neural-toolbar', '.graph-legend'):
            self.assertIn(selector, self.css, selector)

    def test_3d_renderer_is_wired(self):
        """The neural map is a perspective 3D scene, not a scaled 2D canvas."""
        js = read(JS)
        for marker in ('this.camera', 'project(x, y, z', 'unproject(',
                       'assignDepth', 'orbit(deltaYaw', 'resetView(',
                       'autoOrbit', 'depth: 1', 'tilt: 0.42',
                       'drawOrbitHint', '_p.depth', 'ellipse('):
            self.assertIn(marker, js, marker)
        # The old flat transform must be gone: drawing happens in screen space.
        self.assertNotIn('ctx.translate(width / 2 + this.pan.x', js)
        self.assertNotIn('ctx.scale(this.scale, this.scale)', js)

    def test_3d_controls_have_styles(self):
        js = read(JS)
        for control in ('graph-orbit', 'graph-reset-view', 'disp-tilt',
                        'disp-depth', 'disp-orbit'):
            self.assertIn(f'id="{control}"', js, control)

    def test_settings_surface_styles_exist(self):
        for selector in ('.settings-section', '.setting-row', '.setting-help',
                         '.settings-savebar', '.switch-track', '.runtime-chip',
                         '.settings-tabs', '.settings-tab', '.setting-port',
                         '.operator-editor', '.editor-grid', '.port-result'):
            self.assertIn(selector, self.css, selector)

    def test_settings_view_is_wired(self):
        js = read(JS)
        for marker in ('renderSettings', 'settingsSourceBadge',
                       'settingsRestartBadge', 'settingsControl', 'saveSettings',
                       'rotateSecret', '/settings/', 'SETTINGS_TABS',
                       'probePort', 'probeProxy', 'openOperatorEditor',
                       'saveOperatorEditor'):
            self.assertIn(marker, js, marker)


class ShippedHygieneTests(unittest.TestCase):
    def test_no_debug_artefacts_ship(self):
        for path in (JS, CSS, INDEX):
            text = read(path)
            for marker in ('console.log(', 'debugger;', 'TODO', 'FIXME'):
                self.assertNotIn(marker, text, f'{marker} in {path.name}')

    def test_no_inline_event_handlers(self):
        """The CSP forbids inline script, so onclick= would be dead code."""
        index = read(INDEX)
        self.assertIsNone(re.search(r'\son[a-z]+\s*=', index),
                          'inline event handler found (blocked by CSP)')

    def test_dashboard_has_no_external_origins(self):
        for path in (JS, CSS, INDEX):
            text = read(path)
            for marker in ('http://cdn', 'https://cdn', 'unpkg.com',
                           'jsdelivr', 'googleapis.com'):
                self.assertNotIn(marker, text, f'external dependency in {path.name}')


class GraphFeatureTests(unittest.TestCase):
    """The presentation layer documented in the README must actually ship."""

    REQUIRED = (
        'GROUP_PALETTES', 'AMBIENCE_DEFAULTS', 'DISPLAY_DEFAULTS',
        'paletteGroupColor', 'groupIndexLabel', 'class DustField',
        'dustPosition', 'parallaxDustPosition', 'transformedDustColor',
        'dustLayerCounts', 'orderedGroups', 'buildGroupIndexes',
        'applyPalette', 'computeFamily', 'drawGroupContours', 'drawVignette',
        'drawLensBadge', 'renderGraphLegend', 'bindGraphPresentation',
        'setPresentation',
    )

    PALETTES = ('Beautiful Default', 'Catppuccin Mocha', 'Tokyo Night Moon',
                'Nord Aurora', 'High Discrimination', 'Gruvbox Dark')

    def test_presentation_api_is_present(self):
        text = read(JS)
        missing = [name for name in self.REQUIRED if name not in text]
        self.assertEqual(missing, [], f'missing graph API: {missing}')

    def test_curated_palettes_ship(self):
        text = read(JS)
        for palette in self.PALETTES:
            self.assertIn(palette, text, palette)

    def test_reference_ambience_constants(self):
        text = read(JS)
        for marker in ('background: 0.18', 'foreground: 1.9', 'vignette: 0.43',
                       'count: 120', 'irregularity: 0.6', 'dustFade: 0.35',
                       'dustBoost: 0.65', 'particleSize: 1'):
            self.assertIn(marker, text, marker)


class PayloadManifestFleetTests(unittest.TestCase):
    """Signed manifests must stay in sync with the files on disk."""

    def test_plugin_manifest_is_signed_and_current(self):
        from core import integrity
        report = integrity.verify_directory(
            REPO / 'plugins', ('*.py',),
            public_key=integrity.load_public_key(),
            manifest=integrity.load_manifest(REPO / 'plugins'),
        )
        bad = [r.as_dict() for r in report if not r.trusted]
        self.assertEqual(bad, [], f'signed plugin manifest drifted: {bad}')
        self.assertTrue(all(r.digest for r in report))

    def test_payload_manifest_is_signed_and_current(self):
        import payloads
        report = payloads.PayloadLibrary.verify()
        bad = [row for row in report if row['status'] != 'ok']
        self.assertEqual(bad, [], f'signed payload manifest drifted: {bad}')

    def test_release_trust_key_is_present(self):
        key = REPO / 'trust' / 'integrity.pub'
        self.assertTrue(key.exists(), 'trust/integrity.pub is required for CI')
        self.assertGreater(len(key.read_bytes().strip()), 20)

    def test_manifests_are_signature_bearing(self):
        import json
        for name in ('plugins/.manifest.json', 'payloads/MANIFEST.json'):
            manifest = json.loads((REPO / name).read_text(encoding='utf-8'))
            self.assertEqual(manifest['signature'], 'ed25519', name)
            entry = next(iter(manifest['files'].values()))
            self.assertIn('signature', entry, name)


class DashboardCacheContractTests(unittest.TestCase):
    """Asset versioning + no-cache HTML.

    A freshly upgraded dashboard once rendered unstyled because
    ``StaticFiles`` sent no ``Cache-Control``, so the browser served a stale
    ``app.css`` by heuristic freshness. These tests pin the fix: the HTML shell
    is always revalidated, and every asset URL carries a content hash so a change
    is a different URL.
    """

    def test_asset_version_is_a_content_hash(self):
        from c2.server import _asset_version

        version = _asset_version(REPO / 'web' / 'templates')
        self.assertRegex(version, r'^[0-9a-f]{12}$')

    def test_version_changes_when_an_asset_changes(self):
        import tempfile
        import shutil

        from c2.server import _asset_version

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'assets').mkdir()
            (root / 'assets' / 'app.css').write_text('body{}', encoding='utf-8')
            (root / 'assets' / 'app.js').write_text('void 0;', encoding='utf-8')
            first = _asset_version(root)

            (root / 'assets' / 'app.css').write_text('body{color:red}',
                                                     encoding='utf-8')
            second = _asset_version(root)
            self.assertNotEqual(first, second)

    def test_html_versions_every_asset_and_exposes_the_build_id(self):
        from c2.server import _asset_version, _build_dashboard_html

        web = REPO / 'web' / 'templates'
        html = _build_dashboard_html(web)
        version = _asset_version(web)

        for asset in ('assets/app.css', 'assets/app.js', 'assets/favicon.svg'):
            self.assertIn(f'{asset}?v={version}', html, asset)
        self.assertIn(f'<meta name="nx-build" content="{version}">', html)
        # Guard against double-versioning on a re-run.
        self.assertNotIn('?v=%s?v=' % version, html)

    def test_full_suite_runs_with_deprecations_as_errors(self):
        """The CI command treats DeprecationWarning as an error; that is only
        useful if the codebase is actually free of them."""
        import pathlib
        import re

        pattern = re.compile(r'datetime(?:\.datetime)?\.utcnow\(\)')
        offenders = []
        for path in sorted(pathlib.Path('.').rglob('*.py')):
            name = str(path).replace('\\', '/')
            if any(part in name for part in ('__pycache__', 'payloads', 'build')):
                continue
            if name.endswith('core/timeutil.py') or name.endswith('test_timeutil.py'):
                continue
            for number, line in enumerate(
                    path.read_text(encoding='utf-8').splitlines(), 1):
                if not line.strip().startswith('#') and pattern.search(line):
                    offenders.append(f'{name}:{number}')
        self.assertEqual(offenders, [], offenders)


@unittest.skipUnless(_FASTAPI, "FastAPI and httpx are required")
class DashboardServingTests(unittest.TestCase):
    """The served shell must be no-cache and referenced assets must resolve."""

    def setUp(self):
        import tempfile

        from c2.config import C2Config
        from c2.server import create_app
        from fastapi.testclient import TestClient

        self._saved_env = os.environ.pop('NEXSHELL_ADMIN_PASSWORD', None)
        os.environ['NEXSHELL_ADMIN_PASSWORD'] = 'test-admin-password-1'
        self.addCleanup(self._restore_env)

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        cfg = C2Config(
            host='127.0.0.1', port=8000, debug=False,
            db_path=str(root / 'nexshell.db'),
            vault_key_path=str(root / 'vault.key'),
            agent_key='agent-key-' + 'x' * 32,
            allowed_origins=['http://127.0.0.1:8000'],
        )
        self.app = create_app(cfg)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.cfg = cfg

    def _restore_env(self):
        os.environ.pop('NEXSHELL_ADMIN_PASSWORD', None)
        if self._saved_env is not None:
            os.environ['NEXSHELL_ADMIN_PASSWORD'] = self._saved_env

    def test_shell_is_no_cache_and_versioned(self):
        response = self.client.get('/dashboard/')
        self.assertEqual(response.status_code, 200)
        self.assertIn('no-cache', response.headers.get('cache-control', ''))
        self.assertRegex(response.text, r'assets/app\.css\?v=[0-9a-f]{12}')
        self.assertIn('<meta name="nx-build"', response.text)

    def test_versioned_assets_are_served(self):
        shell = self.client.get('/dashboard/').text
        import re
        match = re.search(r'assets/app\.css\?v=([0-9a-f]{12})', shell)
        self.assertIsNotNone(match)
        served = self.client.get(f'/dashboard/assets/app.css?v={match.group(1)}')
        self.assertEqual(served.status_code, 200)
        self.assertIn('.settings-section', served.text)

    def test_root_path_without_slash_also_serves_the_shell(self):
        response = self.client.get('/dashboard')
        self.assertEqual(response.status_code, 200)
        self.assertIn('<meta name="nx-build"', response.text)


if __name__ == '__main__':
    unittest.main()
