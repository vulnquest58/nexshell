"""A host discovered by a scan must become a real, visible target.

Before this, plugins reported hosts only inside their own output: the
``services`` table was never written, so the dashboard showed an empty graph
after a successful scan and findings were filed against the operator's own
host instead of the scanned one.
"""
import tempfile
import unittest
from pathlib import Path

from db.database import NexDB
from core.plugin import NexPlugin


class ScanTargetVisibilityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.db = NexDB(db_path=str(root / "t.db"))
        self.addCleanup(self.db.close)

        class Scanner(NexPlugin):
            name = "scanner"
            category = "recon"

            def run(self, session, args):
                return ""

        plugin = Scanner()
        plugin._db = self.db
        plugin._session = type("S", (), {"host": "10.0.0.5", "id": "sess"})()
        self.plugin = plugin

    # ── storage ─────────────────────────────────────────────────────────────

    def test_add_service_is_idempotent(self):
        first = self.db.add_service("10.9.9.9", 445, service="smb")
        second = self.db.add_service("10.9.9.9", 445, service="smb",
                                     version="3.1.1")
        self.assertEqual(first, second, "rescan must update, not duplicate")

        rows = self.db.list_services("10.9.9.9")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["version"], "3.1.1")

    def test_add_service_rejects_incomplete_input(self):
        self.assertEqual(self.db.add_service("", 445), "")
        self.assertEqual(self.db.add_service("10.0.0.1", 0), "")

    # ── plugin API ──────────────────────────────────────────────────────────

    def test_record_host_persists_host_and_services(self):
        ok = self.plugin.record_host(
            "10.9.9.9", hostname="victim", os_name="linux", risk="high",
            services=[{"port": 22, "protocol": "tcp", "service": "ssh"},
                      {"port": 80, "protocol": "tcp", "service": "http"}],
        )
        self.assertTrue(ok)

        host = self.db.get_host("10.9.9.9")
        self.assertIsNotNone(host)
        self.assertEqual(host["hostname"], "victim")

        services = self.db.list_services("10.9.9.9")
        self.assertEqual({s["port"] for s in services}, {22, 80})

    def test_record_host_accepts_object_services(self):
        service = type("Svc", (), {"port": 3306, "protocol": "tcp",
                                   "name": "mysql", "state": "open"})()
        self.assertTrue(self.plugin.record_host("10.9.9.8", services=[service]))
        rows = self.db.list_services("10.9.9.8")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["service"], "mysql")

    def test_record_host_without_ip_is_a_noop(self):
        self.assertFalse(self.plugin.record_host(""))

    # ── dashboard ───────────────────────────────────────────────────────────

    def test_discovered_host_appears_as_a_target(self):
        from c2.api.dashboard import DashboardSnapshot

        self.plugin.record_host(
            "10.9.9.9", hostname="victim", os_name="linux",
            services=[{"port": 445, "protocol": "tcp", "service": "smb"}],
        )

        snapshot = DashboardSnapshot(type("App", (), {"state": type(
            "State", (), {"nex_db": self.db})()})())
        found = [t for t in snapshot.targets() if t["ip"] == "10.9.9.9"]
        self.assertEqual(len(found), 1, "scanned host must be a target")
        target = found[0]
        self.assertEqual(target["hostname"], "victim")
        self.assertEqual(target["status"], "discovered")
        self.assertEqual(len(target["services"]), 1)
        self.assertFalse(target["live"])

    def test_host_without_services_or_findings_is_not_a_target(self):
        from c2.api.dashboard import DashboardSnapshot

        self.db.upsert_host({"ip": "10.9.9.7", "hostname": "blank"})
        snapshot = DashboardSnapshot(type("App", (), {"state": type(
            "State", (), {"nex_db": self.db})()})())
        self.assertFalse([t for t in snapshot.targets()
                          if t["ip"] == "10.9.9.7"])

    # ── attribution ─────────────────────────────────────────────────────────

    def test_loot_is_attributed_to_the_scanned_host(self):
        """Loot from a remote scan belongs to that host, not to the implant."""
        self.plugin.loot({"port": 445}, category="network", host="10.9.9.9")
        self.plugin.loot("implant-local", category="creds")

        rows = {r["host"]: r for r in self.db.search_loot()}
        self.assertIn("10.9.9.9", rows, "scanned host must own its loot")
        self.assertIn("10.0.0.5", rows, "no override falls back to the implant")

    def test_scanned_host_loot_shows_in_its_dossier(self):
        from c2.api.dashboard import DashboardSnapshot

        self.plugin.record_host("10.9.9.9", os_name="linux",
                                services=[{"port": 22, "service": "ssh"}])
        self.plugin.loot({"banner": "SSH-2.0"}, category="network",
                         host="10.9.9.9")

        snapshot = DashboardSnapshot(type("App", (), {"state": type(
            "State", (), {"nex_db": self.db})()})())
        target = next(t for t in snapshot.targets() if t["ip"] == "10.9.9.9")
        self.assertEqual(target["loot_count"], 1)

    def test_samba_is_not_mistaken_for_windows(self):
        """SMB/NetBIOS/RPCBind are served by Samba on Linux, not just Windows."""
        from plugins.network_scout import NetworkScout

        def svc(name):
            return type("S", (), {"name": name})()

        # The real Metasploitable surface: Samba + rpcbind + SSH on Linux.
        metasploitable = [svc(n) for n in
                          ("FTP", "SSH", "Telnet", "SMTP", "HTTP", "RPCBind",
                           "NetBIOS", "SMB", "Rexec")]
        self.assertEqual(NetworkScout._guess_os(None, metasploitable), "linux")

        self.assertNotEqual(NetworkScout._guess_os(None, [svc("SMB")]), "windows")
        self.assertNotEqual(NetworkScout._guess_os(None, [svc("NetBIOS")]),
                            "windows")

        # Windows-exclusive services still decide it.
        for name in ("MSRPC", "RDP", "WinRM", "MSSQL"):
            self.assertEqual(NetworkScout._guess_os(None, [svc(name)]),
                             "windows", name)
    def test_loot_survives_a_digit_only_agent_id(self):
        """An all-digit agent id must not be mistaken for a sessions row id.

        Agent ids are 8 hex chars, so roughly one in sixteen is all digits. The
        FK on loot.session_id then failed and the whole row was dropped.
        """
        self.plugin._session = type("S", (), {"host": "10.0.0.5",
                                              "id": "38702537"})()
        self.plugin.loot({"port": 22}, category="network", host="10.9.9.9")

        rows = self.db.search_loot()
        self.assertEqual(len(rows), 1, "loot must not be dropped by the FK")
        self.assertIsNone(rows[0]["session_id"])

    def test_integer_session_id_is_still_linked(self):
        session_id = self.db.add_session(host="10.0.0.5", port=4444,
                                         os="Linux")
        self.plugin._session = type("S", (), {"host": "10.0.0.5",
                                              "id": session_id})()
        self.plugin.loot("uid=0", category="credentials")

        rows = self.db.search_loot()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["session_id"], session_id)


class QueueErrorMessagingTests(unittest.TestCase):
    """Queueing to a scanned, implant-less host must explain itself."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.db = NexDB(db_path=str(root / "t.db"))
        self.addCleanup(self.db.close)

        class App:
            pass

        state = type("State", (), {})()
        state.nex_db = self.db
        state.agent_manager = None          # no live agents at all
        app = App()
        app.state = state
        self.request = type("Req", (), {"app": app})()

    def test_discovered_target_is_reported_not_not_found(self):
        from c2.api.agents import _is_discovered_target

        self.db.upsert_host({"ip": "10.9.9.9", "hostname": "victim"})
        self.db.add_service("10.9.9.9", 22, service="ssh")

        from c2.api.dashboard import DashboardSnapshot
        target = next(t for t in DashboardSnapshot(self.request.app).targets()
                      if t["ip"] == "10.9.9.9")

        self.assertTrue(_is_discovered_target(self.request, target["id"]))

    def test_unknown_id_is_not_reported_as_discovered(self):
        from c2.api.agents import _is_discovered_target

        self.assertFalse(_is_discovered_target(self.request, "deadbeef"))
        self.assertFalse(_is_discovered_target(self.request, ""))

    def test_plugin_on_discovered_target_explains_instead_of_404(self):
        """Running a plugin on a scanned host must not say "Agent not found"."""
        from fastapi import HTTPException
        from c2.api import plugins as plugins_api

        self.db.upsert_host({"ip": "10.9.9.9", "hostname": "victim"})
        self.db.add_service("10.9.9.9", 22, service="ssh")

        from c2.api.dashboard import DashboardSnapshot
        target = next(t for t in DashboardSnapshot(self.request.app).targets()
                      if t["ip"] == "10.9.9.9")

        # The endpoint reads these from app.state; only the lookup matters here.
        self.request.app.state.plugin_registry = _StubRegistry()
        self.request.app.state.agent_manager = _StubManager()
        # FastAPI's Depends default is irrelevant when calling directly.
        import asyncio
        with self.assertRaises(HTTPException) as ctx:
            asyncio.run(plugins_api.execute_plugin(
                plugins_api.PluginExecuteRequest(
                    plugin_name="network-scout", agent_id=target["id"]),
                self.request, {"sub": "admin", "role": "admin"},
            ))
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertIn("no implant", str(ctx.exception.detail))


class _StubRegistry:
    """Returns a truthy plugin so the agent lookup is what fails."""

    def get(self, name):
        return type("P", (), {"name": name})()


class _StubManager:
    def get(self, agent_id):
        return None


if __name__ == "__main__":
    unittest.main()
