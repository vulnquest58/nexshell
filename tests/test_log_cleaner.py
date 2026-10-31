import unittest

from plugins.log_cleaner import SelectiveCleaner


class LogCleanerTests(unittest.TestCase):
    def test_windows_selective_deletion_reports_unsupported(self):
        def exec_fn(session, command):
            return "UNSUPPORTED:3"

        result = SelectiveCleaner.clean_windows_by_event_id(
            exec_fn, object(), [4624, 4625], "Security"
        )

        self.assertFalse(result.success)
        self.assertEqual(result.entries_affected, 3)
        self.assertIn("does not support deleting individual", result.error)

    def test_windows_query_error_is_reported(self):
        def exec_fn(session, command):
            return "ERROR:access denied"

        result = SelectiveCleaner.clean_windows_by_event_id(
            exec_fn, object(), [4624]
        )

        self.assertFalse(result.success)
        self.assertEqual(result.entries_affected, 0)
        self.assertIn("access denied", result.error)


if __name__ == "__main__":
    unittest.main()
