"""Neural map 3D renderer — executed for real through Node.

The dashboard has no build step and its renderer is JavaScript, so the Python
suite cannot import it. This module runs ``tests/js/graph3d_harness.js`` under
Node, which loads ``app.js`` into a stub DOM and drives the actual renderer:
projection, depth strata, orbit, auto-orbit timing, zoom anchoring, picking and
depth sorting.

Skipped (not failed) when Node is unavailable, so a Python-only checkout still
runs the rest of the suite.
"""

import json
import shutil
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HARNESS = REPO / 'tests' / 'js' / 'graph3d_harness.js'


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class Graph3dRendererTests(unittest.TestCase):
    """One subprocess drives the whole scene; parse its JSON report."""

    result = None
    report = None

    @classmethod
    def setUpClass(cls):
        completed = subprocess.run(
            ['node', str(HARNESS)],
            capture_output=True, text=True, timeout=180, cwd=str(REPO),
        )
        cls.result = completed
        try:
            cls.report = json.loads(completed.stdout or '{}')
        except ValueError:
            cls.report = None

    def _checks(self):
        self.assertIsNotNone(
            self.report,
            f'harness produced no JSON.\nstdout:{self.result.stdout[-800:]}'
            f'\nstderr:{self.result.stderr[-800:]}',
        )
        return {item['name']: item for item in self.report['checks']}

    def test_harness_passes(self):
        checks = self._checks()
        failed = [item for item in checks.values() if not item['ok']]
        self.assertEqual(failed, [], failed)
        self.assertEqual(self.result.returncode, 0, self.result.stderr[-800:])

    def test_harness_covers_the_camera(self):
        """Guard against the harness silently shrinking its own coverage."""
        names = set(self._checks())
        for expected in (
            'project origin at viewport centre',
            'project at z=0 uses base scale',
            'nearer node renders larger',
            'unproject round-trip',
            'each directory group gets its own depth plane',
            'depth sort is monotonic',
            'orbit changes yaw',
            'pitch is clamped',
            'auto-orbit advances',
            'long frame gap does not lurch the camera',
            'pick returns the node under the cursor',
            'draw frames without throwing',
        ):
            self.assertIn(expected, names)

    def test_depth_sort_is_far_to_near(self):
        checks = self._checks()
        self.assertTrue(checks['depth sort is monotonic']['ok'])

    def test_no_runtime_error_while_rendering(self):
        checks = self._checks()
        self.assertTrue(checks['draw frames without throwing']['ok'],
                        checks['draw frames without throwing']['detail'])
        self.assertTrue(checks['presentation toggles render']['ok'],
                        checks['presentation toggles render']['detail'])


class Graph3dSourceContractTests(unittest.TestCase):
    """Static guarantees that do not need Node."""

    def setUp(self):
        self.js = (REPO / 'web' / 'templates' / 'assets' / 'app.js').read_text(
            encoding='utf-8')

    def test_renderer_draws_in_screen_space(self):
        """The flat 2D canvas transform must not come back: nodes are projected
        individually, which is what makes occlusion and perspective possible."""
        self.assertNotIn('ctx.translate(width / 2 + this.pan.x', self.js)
        self.assertNotIn('ctx.scale(this.scale, this.scale)', self.js)
        self.assertIn('node._p = this.project(', self.js)

    def test_camera_state_is_explicit(self):
        for marker in ('this.camera = {', 'yaw:', 'pitch:', 'dist:'):
            self.assertIn(marker, self.js, marker)

    def test_depth_is_semantic_not_random(self):
        """Depth comes from the group ordering, so strata are reproducible."""
        self.assertIn('assignDepth()', self.js)
        self.assertIn('const centred = index - (groups.length - 1) / 2;', self.js)

    def test_no_math_random_in_layout(self):
        """A random layout would break refresh stability and the folder strata."""
        self.assertNotIn('Math.random()', self.js)


if __name__ == '__main__':
    unittest.main()
