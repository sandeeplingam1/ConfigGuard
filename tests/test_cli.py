import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class TestCli(unittest.TestCase):
    def invoke(self, *files):
        return subprocess.run(
            [sys.executable, str(ROOT / "configguard.py"), *map(str, files)],
            capture_output=True, text=True, check=False,
        )

    def test_violations_return_one_with_json(self):
        result = self.invoke(ROOT / "examples/baseline.cfg",
                             ROOT / "examples/candidate.cfg",
                             ROOT / "examples/policy.json")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["policy_summary"]["introduced"], 2)

    def test_clean_candidate_returns_zero(self):
        baseline = ROOT / "examples/baseline.cfg"
        result = self.invoke(baseline, baseline, ROOT / "examples/policy.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["passed"])

    def test_malformed_policy_returns_two(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "policy.json"
            policy.write_text("not JSON", encoding="utf-8")
            baseline = ROOT / "examples/baseline.cfg"
            result = self.invoke(baseline, baseline, policy)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
