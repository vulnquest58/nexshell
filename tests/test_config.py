import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import c2.config as c2config


ENV_KEYS = (
    "NEXSHELL_C2_HOST",
    "NEXSHELL_C2_PORT",
    "NEXSHELL_C2_DEBUG",
    "NEXSHELL_SECRET_KEY",
    "NEXSHELL_AGENT_KEY",
    "NEXSHELL_DB_PATH",
    "NEXSHELL_API_KEYS",
    "NEXSHELL_ALLOWED_ORIGINS",
    "NEXSHELL_LOG_LEVEL",
)


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self._saved_env = {key: os.environ.pop(key, None) for key in ENV_KEYS}
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        for key, value in self._saved_env.items():
            if value is not None:
                os.environ[key] = value

    def test_secure_defaults(self):
        cfg = c2config.C2Config()
        self.assertEqual(cfg.host, "127.0.0.1")
        self.assertTrue(cfg.is_loopback)
        self.assertNotIn("*", cfg.allowed_origins)
        self.assertGreaterEqual(len(cfg.agent_key), 16)
        self.assertFalse(any("AGENT_KEY" in w for w in cfg.security_warnings()))

    def test_environment_overrides(self):
        with patch.dict(os.environ, {
            "NEXSHELL_C2_HOST": "0.0.0.0",
            "NEXSHELL_C2_PORT": "9443",
            "NEXSHELL_AGENT_KEY": "k" * 32,
            "NEXSHELL_ALLOWED_ORIGINS": "https://ops.example",
            "NEXSHELL_C2_DEBUG": "true",
        }):
            cfg = c2config.C2Config()
        self.assertEqual(cfg.host, "0.0.0.0")
        self.assertEqual(cfg.port, 9443)
        self.assertEqual(cfg.agent_key, "k" * 32)
        self.assertEqual(cfg.allowed_origins, ["https://ops.example"])
        self.assertTrue(cfg.debug)
        self.assertTrue(any("TLS" in w for w in cfg.security_warnings()))

    def test_invalid_port_rejected(self):
        with self.assertRaises(ValueError):
            c2config.C2Config(port=70000)

    def test_short_agent_key_rejected(self):
        with self.assertRaises(ValueError):
            c2config.C2Config(agent_key="too-short")

    def test_save_and_load_roundtrip(self):
        temp_dir = Path(self._tmp.name) / ".nexshell"
        with patch.object(c2config, "CONFIG_DIR", temp_dir), \
             patch.object(c2config, "CONFIG_FILE", temp_dir / "c2_config.json"), \
             patch.object(c2config, "VAULT_KEY", temp_dir / "vault.key"):
            cfg = c2config.C2Config(port=8443, agent_key="agent-secret-key-1234")
            cfg.save()
            loaded = c2config.C2Config.load()

        self.assertEqual(loaded.port, 8443)
        self.assertEqual(loaded.secret_key, cfg.secret_key)
        self.assertEqual(loaded.agent_key, "agent-secret-key-1234")

        if os.name == "posix":
            self.assertEqual((temp_dir / "c2_config.json").stat().st_mode & 0o777,
                             0o600)

    def test_to_dict_redacts_secrets(self):
        cfg = c2config.C2Config(agent_key="super-secret-agent-key")
        cfg.api_keys = ["nxsh_1234567890abcdef"]
        data = cfg.to_dict()
        self.assertEqual(data["secret_key"], "***")
        self.assertEqual(data["agent_key"], "***")
        self.assertEqual(data["api_keys"], ["***cdef"])
        self.assertNotIn("nxsh_1234567890abcdef", str(data))

    def test_in_memory_config_never_writes_the_operator_file(self):
        """An API key generated on an in-memory app must not touch disk."""
        import json

        from c2.config import CONFIG_FILE

        before = CONFIG_FILE.read_bytes() if CONFIG_FILE.exists() else None
        cfg = c2config.C2Config(host='127.0.0.1', port=1234,
                                agent_key='m' * 32)
        key = cfg.add_api_key()
        self.assertTrue(key.startswith('nxsh_'))
        self.assertIn(key, cfg.api_keys)

        after = CONFIG_FILE.read_bytes() if CONFIG_FILE.exists() else None
        self.assertEqual(before, after)

    def test_loaded_config_does_persist_new_api_keys(self):
        temp_dir = Path(self._tmp.name) / 'persist'
        with patch.object(c2config, 'CONFIG_DIR', temp_dir), \
             patch.object(c2config, 'CONFIG_FILE', temp_dir / 'c2_config.json'), \
             patch.object(c2config, 'VAULT_KEY', temp_dir / 'vault.key'):
            c2config.C2Config(agent_key='p' * 32).save()
            loaded = c2config.C2Config.load()
            key = loaded.add_api_key()
            self.assertIn(key, c2config.C2Config.load().api_keys)

    def test_display_host_for_wildcard_bind(self):
        cfg = c2config.C2Config(host="0.0.0.0", port=8443)
        self.assertEqual(cfg.server_url, "http://127.0.0.1:8443")


if __name__ == "__main__":
    unittest.main()
