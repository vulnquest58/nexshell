import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.plugin import NexPlugin, PluginRegistry


PLUGIN_SOURCE = '''
from core.plugin import NexPlugin

class DummyPlugin(NexPlugin):
    name = "dummy"
    description = "Test plugin"
    category = "recon"

    def run(self, session, args):
        return "executed"
'''


class PluginRegistryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.plugin_dir = Path(self._tmp.name)
        (self.plugin_dir / "dummy_plugin.py").write_text(
            PLUGIN_SOURCE, encoding="utf-8"
        )

    def test_default_dir_is_source_relative(self):
        registry = PluginRegistry()
        expected = Path(__file__).resolve().parent.parent / "plugins"
        self.assertEqual(registry._dir, expected.resolve())

    def test_discover_and_run(self):
        registry = PluginRegistry(str(self.plugin_dir))
        self.assertEqual(registry.discover(), ["dummy"])
        self.assertIn("dummy", registry)
        self.assertEqual(len(registry), 1)

        with patch("db.get_db", return_value=None):
            output = registry.run("dummy", session=object(), args=[])
        self.assertEqual(output, "executed")

    def test_duplicate_name_keeps_first_definition(self):
        (self.plugin_dir / "z_dummy_duplicate.py").write_text(
            PLUGIN_SOURCE.replace('"executed"', '"duplicate"'),
            encoding="utf-8",
        )
        registry = PluginRegistry(str(self.plugin_dir))
        loaded = registry.discover()
        self.assertEqual(loaded, ["dummy"])
        with patch("db.get_db", return_value=None):
            self.assertEqual(registry.run("dummy", None, []), "executed")

    def test_metadata(self):
        registry = PluginRegistry(str(self.plugin_dir))
        registry.discover()
        metadata = registry.list_all()[0]
        self.assertEqual(metadata["name"], "dummy")
        self.assertEqual(metadata["platform"], "all")


class PluginLootTests(unittest.TestCase):
    """Structured loot must be stored, not dropped on a type error."""

    def setUp(self):
        from db.database import NexDB
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.db = NexDB(db_path=str(root / "t.db"))
        self.addCleanup(self.db.close)

    def _plugin(self):
        from core.plugin import NexPlugin

        class Looter(NexPlugin):
            name = "looter"
            category = "recon"

            def run(self, session, args):
                return ""

        plugin = Looter()
        plugin._db = self.db
        # The session only needs the attributes the helper reads.
        plugin._session = type("S", (), {"host": "10.0.0.9", "id": "abc"})()
        return plugin

    def test_dict_payload_is_serialised_and_stored(self):
        plugin = self._plugin()
        plugin.loot({"port": 445, "service": "smb"}, category="network")

        rows = self.db.search_loot()
        self.assertEqual(len(rows), 1, "structured loot must reach the database")
        self.assertIn("445", rows[0]["data"])

    def test_plain_string_still_works(self):
        plugin = self._plugin()
        plugin.loot("uid=0(root)", category="credentials")

        rows = self.db.search_loot()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["data"], "uid=0(root)")

    def test_empty_payload_is_ignored(self):
        plugin = self._plugin()
        plugin.loot({}, category="network")
        plugin.loot("", category="network")
        self.assertEqual(self.db.search_loot(), [])


if __name__ == "__main__":
    unittest.main()
