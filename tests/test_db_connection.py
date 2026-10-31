"""Database layer regressions: reconnection and indexed lookups."""

import os
import tempfile
import unittest

from db.database import NexDB


class NexDBConnectionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db = NexDB(os.path.join(self._tmp.name, "nexshell.db"))
        self.addCleanup(self.db.close)

    def test_close_invalidates_every_thread_handle(self):
        """A handle cached in another thread must not be used after close()."""
        import threading

        errors = []

        def worker():
            try:
                self.db._conn()            # cache a thread-local handle
                self.db.list_sessions()
            except Exception as exc:        # pragma: no cover
                errors.append(exc)

        thread = threading.Thread(target=worker)
        thread.start()
        thread.join()
        self.assertEqual(errors, [])

        self.db.close()

        # The worker thread's cached connection is now closed; the next query
        # must transparently reopen instead of raising ProgrammingError.
        self.assertEqual(self.db.list_sessions(), [])

    def test_writes_survive_a_close_reopen_cycle(self):
        self.db.add_session(host="10.0.0.5", port=4444, os="Linux", user="root")
        self.db.close()
        sessions = self.db.list_sessions()
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["host"], "10.0.0.5")

    def test_get_host_uses_the_index(self):
        self.db.upsert_host({"ip": "10.0.0.5", "hostname": "dc01",
                             "os": "Windows", "tags": ["dc"]})
        self.db.upsert_host({"ip": "10.0.0.6", "hostname": "web01"})

        host = self.db.get_host("10.0.0.5")
        self.assertIsNotNone(host)
        self.assertEqual(host["hostname"], "dc01")
        self.assertEqual(host["tags"], ["dc"])

        self.assertIsNone(self.db.get_host("10.0.0.99"))
        self.assertIsNone(self.db.get_host(""))

        query = self.db._conn().execute(
            "EXPLAIN QUERY PLAN SELECT * FROM hosts WHERE ip = ?", ("10.0.0.5",)
        ).fetchall()
        self.assertIn("INDEX", " ".join(str(row[3]) for row in query).upper())

    def test_log_event_is_a_noop_without_the_v3_schema(self):
        """log_event must not explode when c2_events has not been created."""
        import sqlite3
        with self._tmp_of_schema_free_db() as path:
            bare = NexDB(path)
            try:
                bare._conn().execute("DROP TABLE IF EXISTS c2_events")
                bare._conn().commit()
                self.assertFalse(bare.log_event("x"))
                self.assertEqual(bare.list_events(), [])
            finally:
                bare.close()

    def _tmp_of_schema_free_db(self):
        import contextlib

        @contextlib.contextmanager
        def _ctx():
            with tempfile.TemporaryDirectory() as tmp:
                yield os.path.join(tmp, "bare.db")

        return _ctx()

    def test_loot_rejects_unknown_session_reference(self):
        import sqlite3
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.add_loot(category="credentials", data="root:x", session_id=999)


if __name__ == "__main__":
    unittest.main()
