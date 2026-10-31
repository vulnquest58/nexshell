import tempfile
import unittest
from pathlib import Path

from db.database import NexDB
from db.schema_v3 import SCHEMA_V3


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db = NexDB(str(Path(self._tmp.name) / "test.db"))
        self.addCleanup(self.db.close)
        self.db._conn().executescript(SCHEMA_V3)
        self.db._conn().commit()

    def test_low_level_helpers(self):
        row = self.db._fetchone("SELECT 1 AS value")
        self.assertEqual(row["value"], 1)
        rows = self.db._fetchall("SELECT 1 AS value UNION SELECT 2")
        self.assertEqual(len(rows), 2)
        session_id = self.db.add_session("10.10.10.7")
        last_id = self.db._execute(
            "INSERT INTO notes (session_id, text) VALUES (?, ?)",
            (session_id, "helper"),
        )
        self.assertIsNotNone(last_id)
        self.assertEqual(
            self.db._fetchone(
                "SELECT text FROM notes WHERE id = ?", (last_id,)
            )["text"],
            "helper",
        )

    def test_session_lifecycle(self):
        session_id = self.db.add_session(
            "10.10.10.5", 4444, os="Linux", user="root", is_root=True,
            shell_type="pty",
        )
        session = self.db.get_session(session_id)
        self.assertEqual(session["host"], "10.10.10.5")
        self.assertEqual(session["user"], "root")

        self.db.update_session(session_id, tag="dc-01")
        sessions = self.db.list_sessions()
        self.assertEqual(sessions[0]["tag"], "dc-01")

    def test_history_and_notes(self):
        session_id = self.db.add_session("10.10.10.6")
        self.db.add_history(session_id, "id", "uid=0(root)")
        history = self.db.get_history(session_id)
        self.assertEqual(history[0]["command"], "id")

        self.db.add_note(session_id, "first note")
        notes = self.db.get_notes(session_id)
        self.assertEqual(notes[0]["text"], "first note")

    def test_loot_deduplication(self):
        first = self.db.add_loot(
            "credentials", "root:toor", source="test", host="10.10.10.7"
        )
        second = self.db.add_loot(
            "credentials", "root:toor", source="test", host="10.10.10.7"
        )
        self.assertEqual(first, second)
        self.assertEqual(len(self.db.search_loot(category="credentials")), 1)

    def test_operator_lifecycle(self):
        self.assertEqual(self.db.count_operators(), 0)
        op_id = self.db.add_operator("analyst", "pbkdf2:test", role="admin")
        self.assertTrue(op_id)
        self.assertEqual(self.db.count_operators(), 1)

        operator = self.db.get_operator("analyst")
        self.assertEqual(operator["role"], "admin")

        self.db.update_operator_login("analyst")
        self.assertTrue(self.db.get_operator("analyst")["last_login"])
        self.assertEqual(len(self.db.list_operators()), 1)
        self.assertNotIn("password_hash", self.db.list_operators()[0])

    def test_duplicate_operator_rejected(self):
        self.db.add_operator("analyst", "hash")
        with self.assertRaises(Exception):
            self.db.add_operator("analyst", "hash")


if __name__ == "__main__":
    unittest.main()
