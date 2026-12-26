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

    def test_policy_transitions(self):
        before = "interface Ethernet1\n shutdown\n!\ninterface Ethernet2\n no shutdown\n"
        after = "interface Ethernet1\n no shutdown\n!\ninterface Ethernet2\n shutdown\n"
        policy = {"rules": [
            {"id":"introduced","scope":"interface Ethernet1","command":"shutdown","mode":"require"},
            {"id":"resolved","scope":"interface Ethernet2","command":"shutdown","mode":"require"},
            {"id":"persistent","scope":"interface Ethernet*","command":"shutdown","mode":"require"},
            {"id":"unchanged","scope":"interface Ethernet*","command":"enable secret","mode":"forbid"},
        ]}
        result = assess(before, after, policy)
        self.assertEqual(result["policy_summary"], {
            "introduced":1, "resolved":1, "persistent":1, "unchanged_pass":1,
        })
        persistent = result["findings"][2]
        self.assertEqual(persistent["scope_delta"]["new_violating"], 1)
        self.assertEqual(persistent["scope_delta"]["cleared_violating"], 1)
        self.assertFalse(result["passed"])

    def test_missing_scope_is_explicit(self):
        before = "interface Ethernet1\n shutdown\n"
        policy = {"rules": [{"id":"required","scope":"interface *","command":"shutdown","mode":"require"}]}
        result = assess(before, "hostname LAB\n", policy)
        finding = result["findings"][0]
        self.assertEqual(finding["transition"], "introduced")
        self.assertEqual(finding["scope_delta"]["removed"], 1)
        self.assertTrue(finding["scope_delta"]["candidate_missing_required_scope"])

    def test_new_scope_with_violation_is_counted(self):
        before = "interface Ethernet1\n shutdown\n"
        after = before + "!\ninterface Ethernet2\n no shutdown\n"
        policy = {"rules": [{"id":"required","scope":"interface *","command":"shutdown","mode":"require"}]}
        delta = assess(before, after, policy)["findings"][0]["scope_delta"]
        self.assertEqual(delta["added"], 1)
        self.assertEqual(delta["new_violating"], 1)

    def test_removed_violation_is_not_claimed_as_remediation(self):
        before = "interface Ethernet1\n no shutdown\n!\ninterface Ethernet2\n shutdown\n"
        after = "interface Ethernet2\n shutdown\n"
        policy = {"rules": [{"id":"required","scope":"interface *","command":"shutdown","mode":"require"}]}
        finding = assess(before, after, policy)["findings"][0]
        self.assertEqual(finding["transition"], "resolved")
        self.assertEqual(finding["scope_delta"]["removed"], 1)
        self.assertEqual(finding["scope_delta"]["cleared_violating"], 1)

    def test_scope_names_are_not_in_report(self):
        result = assess("", "interface PRIVATE_IDENTIFIER\n no shutdown\n", {
            "rules": [{"id":"required","scope":"interface *","command":"shutdown","mode":"require"}]
        })
        self.assertNotIn("PRIVATE_IDENTIFIER", str(result))

    def test_empty_policy_summary_and_exit_contract(self):
        result = assess("", "", {"rules":[]})
        self.assertTrue(result["passed"])
        self.assertTrue(all(value == 0 for value in result["policy_summary"].values()))
