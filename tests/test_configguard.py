import unittest
from configguard import assess, parse_config

class TestConfigGuard(unittest.TestCase):
    def test_scope_requirement(self):
        cfg = "interface Ethernet1\n shutdown\n!\ninterface Ethernet2\n no shutdown\n"
        policy = {"rules": [{"id":"required", "scope":"interface Ethernet*", "command":"shutdown", "mode":"require"}]}
        result = assess("", cfg, policy)
        self.assertFalse(result["passed"])
        self.assertEqual(result["findings"][0]["scopes_checked"], 2)

    def test_forbidden_command(self):
        cfg = "interface Ethernet1\n no shutdown\n"
        p = {"rules": [{"id":"forbidden", "scope":"interface *", "command":"no shutdown", "mode":"forbid"}]}
        self.assertFalse(assess(cfg, cfg, p)["passed"])

    def test_missing_scope_fails_required(self):
        p = {"rules": [{"id":"required", "scope":"interface *", "command":"shutdown", "mode":"require"}]}
        self.assertFalse(assess("", "hostname LAB", p)["passed"])

    def test_normalized_drift(self):
        result = assess("hostname LAB\n", "hostname   LAB\n", {"rules":[]})
        self.assertEqual(result["drift"], {"added":0, "removed":0})

    def test_preserves_duplicate_commands(self):
        self.assertEqual(parse_config("logging buffered\nlogging buffered\n")[("logging buffered","logging buffered")],2)

    def test_no_raw_config_in_report(self):
        result = assess("", "username example secret synthetic-value\n", {"rules":[]})
        self.assertNotIn("synthetic-value", str(result))

    def test_invalid_policy(self):
        with self.assertRaises(ValueError):
            assess("", "", {"rules":[{"id":"invalid","scope":"*","command":"x","mode":"unknown"}]})
