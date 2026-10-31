"""Time helpers: naive-UTC semantics must not drift.

``datetime.utcnow()`` is deprecated, and the obvious replacement returns an
*aware* datetime whose ``isoformat()`` appends ``+00:00``. Records already in the
database are naive UTC strings, and code subtracts them from "now" — mixing the
two raises ``TypeError``. These tests pin the contract so a future refactor
cannot silently break every timestamp comparison.

Note on ``.timestamp()``: on a *naive* datetime it is interpreted as **local**
time, so it is not a valid way to check a naive UTC value. Nothing in the
codebase relies on it (verified), and these tests use ``calendar.timegm``
instead, which reads the struct as UTC.
"""

import calendar
import pathlib
import re
import unittest
from datetime import datetime, timedelta, timezone

from core.timeutil import stamp, utc_now_aware, utcnow, utcnow_iso

DEPRECATED_CALL = re.compile(r'datetime(?:\.datetime)?\.utcnow\(\)')


def _epoch_utc(value: datetime) -> float:
    """Epoch seconds for a naive UTC datetime (``.timestamp()`` would be wrong)."""
    return calendar.timegm(value.timetuple())


class UtcNowContractTests(unittest.TestCase):
    def test_utcnow_is_naive(self):
        self.assertIsNone(utcnow().tzinfo)

    def test_utcnow_tracks_wall_clock_utc(self):
        before = _epoch_utc(datetime.now(timezone.utc).replace(tzinfo=None))
        value = _epoch_utc(utcnow())
        after = _epoch_utc(datetime.now(timezone.utc).replace(tzinfo=None))
        self.assertGreaterEqual(value, before - 1)
        self.assertLessEqual(value, after + 1)

    def test_naive_timestamp_is_local_not_utc(self):
        """Documents the trap: naive ``.timestamp()`` shifts by the UTC offset.

        ``dt.timestamp()`` on a naive datetime interprets it as *local* time, so
        for a local zone of UTC+1 the epoch comes out one hour **short** of the
        true UTC instant. That is why nothing here uses it.
        """
        value = utcnow()
        drift = value.timestamp() - _epoch_utc(value)
        offset = datetime.now().astimezone().utcoffset().total_seconds()
        self.assertAlmostEqual(drift, -offset, delta=2)

    def test_isoformat_has_no_offset(self):
        text = utcnow_iso()
        self.assertNotIn('+', text)
        self.assertNotIn('Z', text)
        self.assertIn('T', text)

    def test_stored_format_round_trips(self):
        """``fromisoformat`` must accept what we store, and subtraction must
        work — the exact operation the agent health sweep performs."""
        stored = utcnow_iso()
        parsed = datetime.fromisoformat(stored)
        self.assertIsNone(parsed.tzinfo)
        self.assertLess(abs((utcnow() - parsed).total_seconds()), 5)

    def test_stamp_format_matches_the_audit_chain(self):
        text = stamp()
        self.assertRegex(text, r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$')
        parsed = datetime.strptime(text, '%Y-%m-%d %H:%M:%S')
        self.assertLess(abs((utcnow() - parsed).total_seconds()), 5)

    def test_aware_variant_is_available_when_needed(self):
        aware = utc_now_aware()
        self.assertIsNotNone(aware.tzinfo)
        self.assertEqual(aware.utcoffset(), timedelta(0))

    def test_naive_and_aware_values_are_the_same_instant(self):
        self.assertLess(
            abs((utcnow() - utc_now_aware().replace(tzinfo=None)).total_seconds()),
            5,
        )

    def test_comparison_with_a_stored_row_does_not_raise(self):
        """The regression this module exists to prevent."""
        stored = (utcnow() - timedelta(minutes=5)).isoformat()
        self.assertLess(datetime.fromisoformat(stored), utcnow())


class NoDeprecatedUtcnowInCodebaseTests(unittest.TestCase):
    """Regression guard for the 98 call sites that were migrated."""

    #: Files allowed to name the deprecated call (this guard, and the helper's
    #: own documentation explaining why it exists).
    ALLOWED = ('tests/test_timeutil.py', 'core/timeutil.py')

    def test_no_source_file_calls_datetime_utcnow(self):
        offenders = []
        for path in sorted(pathlib.Path('.').rglob('*.py')):
            name = str(path).replace('\\', '/')
            if any(part in name for part in
                   ('__pycache__', 'payloads', 'build')):
                continue
            if any(name.endswith(allowed) for allowed in self.ALLOWED):
                continue
            for number, line in enumerate(
                    path.read_text(encoding='utf-8').splitlines(), 1):
                # Ignore comments and docstring prose; only real calls matter.
                stripped = line.strip()
                if stripped.startswith('#'):
                    continue
                if DEPRECATED_CALL.search(line):
                    offenders.append(f'{name}:{number}')
        self.assertEqual(offenders, [],
                         f'use core.timeutil.utcnow instead: {offenders}')

    def test_helper_is_the_only_definition(self):
        definitions = []
        for path in sorted(pathlib.Path('.').rglob('*.py')):
            name = str(path).replace('\\', '/')
            if '__pycache__' in name or 'payloads' in name or 'build' in name:
                continue
            text = path.read_text(encoding='utf-8')
            if re.search(r'^def utcnow\(\)', text, re.M):
                definitions.append(name)
        self.assertEqual(definitions, ['core/timeutil.py'], definitions)


class ThirdPartyWarningFilterTests(unittest.TestCase):
    """The startup filter must hide only upstream noise, never our own warnings."""

    def setUp(self):
        import warnings
        from c2.server import _filter_third_party_deprecations

        self.warnings = warnings
        self.apply_filter = _filter_third_party_deprecations

    def _trap(self, module_name: str, message: str) -> bool:
        """True when the warning is turned into an error (i.e. not suppressed)."""
        with self.warnings.catch_warnings():
            self.warnings.resetwarnings()
            self.warnings.simplefilter('error')          # everything is fatal
            self.apply_filter()                          # then exempt upstream
            try:
                self.warnings.warn_explicit(
                    message, DeprecationWarning,
                    filename='synthetic.py', lineno=1,
                    module=module_name,
                )
                return False
            except DeprecationWarning:
                return True

    def test_upstream_websockets_warnings_are_suppressed(self):
        self.assertFalse(self._trap(
            'websockets.legacy', 'websockets.legacy is deprecated; upgrade'))
        self.assertFalse(self._trap(
            'websockets.legacy.handshake', 'websockets.legacy is deprecated'))
        self.assertFalse(self._trap(
            'uvicorn.protocols.websockets.websockets_impl',
            'websockets.server.WebSocketServerProtocol is deprecated'))

    def test_our_own_warnings_still_fail_the_run(self):
        self.assertTrue(self._trap(
            'c2.agents.manager', 'something in our code is deprecated'))
        self.assertTrue(self._trap(
            'core.timeutil', 'a NexShell helper is deprecated'))
        self.assertTrue(self._trap(
            'plugins.pass_the_hash', 'a plugin helper is deprecated'))

    def test_a_third_party_warning_outside_the_two_packages_survives(self):
        self.assertTrue(self._trap(
            'requests.sessions', 'requests.something is deprecated'))


if __name__ == '__main__':
    unittest.main()
