import unittest

from core.decision import DecisionEngine


class DecisionEngineTests(unittest.TestCase):
    def test_empty_context_has_no_actions(self):
        report = DecisionEngine().evaluate({})
        self.assertEqual(report.decisions, ())

    def test_shell_upgrade_is_first_without_inventory(self):
        report = DecisionEngine().evaluate({
            "sessions": [{
                "id": 1,
                "host": "10.0.0.5",
                "os": "Linux",
                "user": "www-data",
                "is_root": False,
                "shell_type": "basic",
            }],
        })
        self.assertGreater(len(report.decisions), 0)
        self.assertEqual(report.decisions[0].action.command, "upgrade")

    def test_privileged_session_prioritizes_credential_harvest(self):
        report = DecisionEngine().evaluate({
            "sessions": [{
                "id": 2,
                "host": "10.0.0.6",
                "os": "Linux",
                "user": "root",
                "is_root": True,
                "shell_type": "pty",
            }],
        })
        self.assertEqual(report.decisions[0].action.plugin, "cred-hunter")

    def test_goal_boosts_directory_action(self):
        report = DecisionEngine().evaluate({
            "sessions": [{
                "id": 3,
                "host": "10.0.0.7",
                "os": "Windows",
                "user": "alice",
                "is_root": False,
                "shell_type": "basic",
            }],
            "hosts": [{
                "ip": "10.0.0.7",
                "domain": "corp.example",
                "tags": ["dc"],
            }],
            "services": [{
                "host": "10.0.0.7",
                "port": 389,
                "service": "ldap",
            }],
        }, goal="domain_admin")
        self.assertEqual(report.decisions[0].action.plugin, "ad-attack")
        self.assertTrue(report.decisions[0].goal_match)
        self.assertIn("requested goal", report.decisions[0].reasons[0])

    def test_max_risk_filters_high_risk_actions(self):
        report = DecisionEngine().evaluate({
            "sessions": [{
                "id": 4,
                "host": "10.0.0.8",
                "os": "Windows",
                "is_root": True,
                "shell_type": "pty",
            }],
            "hosts": [{
                "ip": "10.0.0.8",
                "domain": "corp.example",
                "tags": ["dc"],
            }],
        }, max_risk="low")
        self.assertTrue(report.decisions)
        self.assertTrue(all(decision.action.risk == "low"
                            for decision in report.decisions))

    def test_completed_plugin_is_suppressed(self):
        context = {
            "sessions": [{
                "id": 5,
                "host": "10.0.0.9",
                "os": "Linux",
                "user": "root",
                "is_root": True,
                "shell_type": "pty",
            }],
            "completed_plugins": ["cred-hunter"],
        }
        report = DecisionEngine().evaluate(context)
        self.assertNotEqual(report.decisions[0].action.plugin, "cred-hunter")

    def test_available_plugins_filter_is_respected(self):
        report = DecisionEngine().evaluate({
            "sessions": [{
                "id": 6,
                "host": "10.0.0.10",
                "os": "Linux",
                "user": "alice",
                "is_root": False,
                "shell_type": "basic",
            }],
            "available_plugins": ["smart-tty-upgrade"],
        })
        self.assertTrue(report.decisions)
        self.assertTrue(all(decision.action.plugin in ("", "smart-tty-upgrade")
                            for decision in report.decisions))

    def test_cache_is_deterministic(self):
        engine = DecisionEngine()
        context = {
            "sessions": [{
                "id": 7,
                "host": "10.0.0.11",
                "os": "Linux",
                "user": "www-data",
                "shell_type": "basic",
            }],
        }
        first = engine.evaluate(context)
        second = engine.evaluate(context)
        self.assertTrue(second.cache_hit)
        self.assertEqual([decision.action.key for decision in first.decisions],
                         [decision.action.key for decision in second.decisions])
        self.assertEqual(engine.cache_info()["entries"], 1)

    def test_duplicate_services_do_not_duplicate_actions(self):
        report = DecisionEngine().evaluate({
            "services": [
                {"host": "10.0.0.12", "port": 445, "service": "smb"},
                {"host": "10.0.0.12", "port": 445, "service": "smb"},
            ],
        })
        keys = [decision.action.key for decision in report.decisions]
        self.assertEqual(len(keys), len(set(keys)))

    def test_invalid_filters_are_rejected(self):
        with self.assertRaises(ValueError):
            DecisionEngine().evaluate({}, goal="not-a-goal")
        with self.assertRaises(ValueError):
            DecisionEngine().evaluate({}, max_risk="extreme")

    def test_api_shape_is_serializable(self):
        report = DecisionEngine().evaluate({
            "sessions": [{
                "id": 8,
                "host": "10.0.0.13",
                "os": "Linux",
                "user": "www-data",
                "shell_type": "basic",
            }],
        })
        payload = report.to_dict()
        self.assertEqual(payload["engine"], "nexshell-decision/1.0")
        self.assertIn("decisions", payload)
        self.assertIn("command", payload["decisions"][0])


if __name__ == "__main__":
    unittest.main()
