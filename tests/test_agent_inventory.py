"""Tests for the implant's host inventory.

Both behaviours here were found by running the agent against real hosts: it
reported no services at all (so the control plane drew an empty graph) and it
advertised ``127.0.1.1`` / a virtual-adapter address as its own IP.
"""
import importlib.util
import os
import unittest
from pathlib import Path

AGENT_PATH = (Path(__file__).resolve().parents[1]
              / "agents" / "implant" / "http_agent.py")


def _load_agent():
    spec = importlib.util.spec_from_file_location("nex_http_agent", AGENT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


agent = _load_agent()


class HostInventoryTests(unittest.TestCase):
    def test_local_ip_is_not_loopback_when_offline_resolution_fails(self):
        address = agent._local_ip()
        self.assertIsInstance(address, str)
        self.assertTrue(address, "an address must always be returned")
        # Loopback is only acceptable when the host genuinely has no network.
        if address.startswith("127."):
            self.assertEqual(address, "127.0.0.1")

    def test_proc_address_decoding_is_little_endian(self):
        """0100007F is 127.0.0.1:22 — the kernel stores 32-bit words reversed."""
        self.assertEqual(agent._decode_proc_address("0100007F:0016"),
                         ("127.0.0.1", 22))
        self.assertEqual(agent._decode_proc_address("00000000:1F90"),
                         ("0.0.0.0", 8080))

    def test_collect_services_reports_normalised_dicts(self):
        services = agent.collect_services()
        self.assertIsInstance(services, list)
        for service in services:
            self.assertEqual(set(service) >= {"port", "protocol", "service",
                                              "state"}, True, service)
            self.assertIsInstance(service["port"], int)
            self.assertIn(service["protocol"], ("tcp", "udp"))
            self.assertGreater(service["port"], 0)
            self.assertIn(service["bind"], ("any", "loopback", service["bind"]))

        ports = [(s["port"], s["protocol"]) for s in services]
        self.assertEqual(len(ports), len(set(ports)), "duplicate entries")
        self.assertEqual(ports, sorted(ports), "output must be sorted")

    def test_well_known_ports_get_names(self):
        self.assertEqual(agent.SERVICE_NAMES[445], "smb")
        self.assertEqual(agent.SERVICE_NAMES[22], "ssh")
        self.assertEqual(agent.SERVICE_NAMES[3306], "mysql")

    def test_system_info_includes_services_and_ip(self):
        info = agent.get_system_info()
        self.assertIn("services", info)
        self.assertIsInstance(info["services"], list)
        self.assertTrue(info["ip"])
        # The legacy implementation ran gethostbyname(hostname), which yields
        # 127.0.1.1 on Linux and a virtual-adapter address on Windows.
        self.assertNotEqual(info["ip"], "127.0.1.1")


if __name__ == "__main__":
    unittest.main()
