#!/usr/bin/env python3
"""W33: resource budgets and observed costs."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from resource_profile import run_profile  # noqa: E402


class ResourceProfile(unittest.TestCase):
    def test_workloads_are_verified_and_budgets_fail_closed(self):
        basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        with tempfile.TemporaryDirectory(prefix="basm-w33-profile-") as temporary:
            report = run_profile(Path(temporary), basm, repetitions=2)
        self.assertEqual(report["status"], "PASS", report)
        self.assertEqual(len(report["workloads"]), 7)
        for workload in report["workloads"]:
            self.assertTrue(workload["artifact_verified"])
            self.assertEqual(len(workload["samples"]), 2)
            self.assertGreater(workload["wall_ms"]["median"], 0)
            self.assertIn("sha256", workload["artifact"])
        self.assertTrue(all(case["outcome"] == "reject"
                            for case in report["excess_cases"]))
        self.assertFalse(any(case.get("output_created")
                             for case in report["excess_cases"]))
        self.assertTrue(all(case["status"] == "PASS"
                            for case in report["legacy_suites"]))
        self.assertFalse(report["payload_execution"])
        self.assertGreater(report["budgets"]["source_bytes"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)