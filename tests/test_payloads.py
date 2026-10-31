import unittest
from pathlib import Path

from payloads import PayloadLibrary


class PayloadLibraryTests(unittest.TestCase):
    def test_every_template_exists(self):
        missing = [
            name for name, path in PayloadLibrary.TEMPLATES.items()
            if not Path(path).is_file()
        ]
        self.assertEqual(missing, [])

    def test_render_substitutes_placeholders(self):
        rendered = PayloadLibrary.render("bash", "10.0.0.5", 4444)
        self.assertIsNotNone(rendered)
        self.assertIn("10.0.0.5", rendered)
        self.assertIn("4444", rendered)
        self.assertNotIn("{LHOST}", rendered)
        self.assertNotIn("{LPORT}", rendered)

    def test_unknown_payload_returns_none(self):
        self.assertIsNone(PayloadLibrary.render("does-not-exist", "127.0.0.1", 1))

    def test_checksum_is_sha256(self):
        checksum = PayloadLibrary.checksum("bash")
        self.assertIsNotNone(checksum)
        self.assertEqual(len(checksum), 64)
        int(checksum, 16)

    def test_list_all_categories(self):
        groups = PayloadLibrary.list_all()
        self.assertEqual(set(groups), {"linux", "windows", "web", "staged"})
        self.assertIn("bash", groups["linux"])
        self.assertIn("powershell", groups["windows"])


if __name__ == "__main__":
    unittest.main()
