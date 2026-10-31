import unittest

from core.rules import Rule, RuleEngine


class RuleEngineTests(unittest.TestCase):
    def test_builtin_rules_load(self):
        engine = RuleEngine()
        self.assertGreater(len(engine.list_rules()), 0)

    def test_linux_root_rule_fires(self):
        engine = RuleEngine()
        triggered = engine.evaluate({
            "host": "10.0.0.9",
            "os": "Linux",
            "is_root": True,
        })
        self.assertTrue(any("Root access" in item for item in triggered))

    def test_no_false_positive_for_unprivileged_user(self):
        engine = RuleEngine()
        triggered = engine.evaluate({
            "host": "10.0.0.9",
            "os": "Linux",
            "is_root": False,
        })
        self.assertFalse(any("Root access" in item for item in triggered))

    def test_custom_rule_and_disable(self):
        engine = RuleEngine()
        engine.register(Rule(
            name="custom",
            condition=lambda ctx: ctx.get("flag") is True,
            action=lambda ctx: "custom fired",
        ))
        self.assertEqual(engine.evaluate({"flag": True}), ["custom fired"])
        engine.disable("custom")
        self.assertEqual(engine.evaluate({"flag": True}), [])


if __name__ == "__main__":
    unittest.main()
