#!/usr/bin/env python3
"""W15: deterministic admission decisions and output semantics."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests" / "campaign"))
from portable_policy import evaluate_policy, format_decision  # noqa: E402
from test_portable_policy import PortablePolicy  # noqa: E402


class PortableEvaluator(unittest.TestCase):
    def setUp(self):
        self.fixture = PortablePolicy()
        self.fixture.setUp()
        self.work = self.fixture.work
        self.package = self.fixture.package
        self.anchors = self.fixture.anchors
        self.policy = self.fixture.policy
        self.anchor_path = self.fixture.anchor_path

    def tearDown(self):
        self.fixture.tearDown()

    def test_decision_is_deterministic(self):
        first = evaluate_policy(self.policy, self.anchors, self.package)
        second = evaluate_policy(self.policy, self.anchors, self.package)
        self.assertEqual(first, second)
        self.assertEqual(first["decision_digest"], second["decision_digest"])
        self.assertEqual(len(first["decision_digest"]), 64)

    def test_policy_change_changes_decision_digest(self):
        first = evaluate_policy(self.policy, self.anchors, self.package)
        changed = json.loads(json.dumps(self.policy))
        changed["name"] = "another-policy"
        second = evaluate_policy(changed, self.anchors, self.package)
        self.assertNotEqual(first["decision_digest"], second["decision_digest"])
        self.assertNotEqual(first["policy"]["digest"], second["policy"]["digest"])

    def test_human_format(self):
        result = evaluate_policy(self.policy, self.anchors, self.package)
        text = format_decision(result)
        self.assertIn("decision: admit", text)
        self.assertIn("PASS signature:producer", text)
        self.assertIn("decision_digest:", text)

    def test_missing_tool_anchor_is_controlled_failure(self):
        changed = json.loads(json.dumps(self.policy))
        changed["requirements"]["tools"] = ["missing"]
        result = evaluate_policy(changed, self.anchors, self.package)
        self.assertEqual(result["decision"], "reject")
        self.assertTrue(any(item["requirement"] == "tool:missing"
                            for item in result["checks"]))

    def test_missing_tool_member_is_controlled_failure(self):
        import shutil
        broken = self.work / "broken-package"
        shutil.copytree(self.package, broken)
        manifest = json.loads((broken / "manifest.json").read_text())
        tool = next(item for item in manifest["members"] if item["id"] == "tool")
        (broken / tool["path"]).unlink()
        result = evaluate_policy(self.policy, self.anchors, broken)
        self.assertEqual(result["decision"], "reject")
        self.assertTrue(result["reasons"])

    def test_cli_text_and_exit_codes(self):
        policy_path = self.fixture.write_policy()
        result = subprocess.run([
            sys.executable, str(ROOT / "tools/portable_policy.py"), "evaluate",
            "--package", str(self.package), "--policy", str(policy_path),
            "--anchors", str(self.anchor_path), "--format", "text",
        ], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("decision: admit", result.stdout)

        changed = json.loads(json.dumps(self.policy))
        changed["requirements"]["signatures"] = [{"role": "auditor"}]
        bad_path = self.work / "auditor-policy.json"
        bad_path.write_bytes(__import__("portable_closure").canonical_json_bytes(changed))
        result = subprocess.run([
            sys.executable, str(ROOT / "tools/portable_policy.py"), "evaluate",
            "--package", str(self.package), "--policy", str(bad_path),
            "--anchors", str(self.anchor_path),
        ], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["decision"], "reject")

        invalid = self.work / "invalid-policy.json"
        invalid.write_text("{}")
        result = subprocess.run([
            sys.executable, str(ROOT / "tools/portable_policy.py"), "evaluate",
            "--package", str(self.package), "--policy", str(invalid),
            "--anchors", str(self.anchor_path),
        ], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("Traceback", result.stderr)


def main():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PortableEvaluator)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
