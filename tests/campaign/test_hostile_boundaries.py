#!/usr/bin/env python3
"""W32: integrated hostile-input and read-boundary campaign."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from hostile_boundaries import run_campaign  # noqa: E402


class HostileBoundaries(unittest.TestCase):
    def test_hostile_corpus_refuses_without_crashes(self):
        basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        with tempfile.TemporaryDirectory(prefix="basm-w32-hostile-") as temporary:
            report = run_campaign(Path(temporary), basm)
        self.assertEqual(report["status"], "PASS", report)
        self.assertTrue(report["cases"])
        self.assertTrue(all(case["outcome"] == "reject"
                            and not case.get("traceback")
                            and not case.get("timed_out")
                            and case.get("signal") is None
                            and case.get("output_preserved", True)
                            for case in report["cases"]))
        self.assertTrue(all(case["status"] == "PASS"
                            for case in report["legacy_suites"]))
        self.assertFalse(report["payload_execution"])
        self.assertFalse(report["generated_code_executed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)