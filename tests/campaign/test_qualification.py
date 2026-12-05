#!/usr/bin/env python3
"""W38: integrated candidate qualification."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from qualify_candidate import run_qualification  # noqa: E402


class CandidateQualification(unittest.TestCase):
    @unittest.skipIf(os.environ.get("BASM_PACKAGE_REPRO") == "1",
                     "nested extracted-package qualification")
    def test_required_gates_and_sanitizers(self):
        basm = Path(os.environ.get("PUBLIC", ROOT / "build/host/basm"))
        compat = Path(os.environ.get("BASM", ROOT / "build/host/basm-compat"))
        elftool = Path(os.environ.get("ELFTOOL", ROOT / "build/host/elftool"))
        with tempfile.TemporaryDirectory(prefix="basm-w38-qual-") as temporary:
            report = run_qualification(Path(temporary), basm, compat,
                                       elftool, include_gate=False)
        self.assertEqual(report["status"], "PASS", report)
        self.assertTrue(all(case["status"] == "PASS" for case in report["cases"]))
        self.assertEqual(report["sanitizer"]["status"], "PASS")
        self.assertEqual(report["sanitizer"]["leak_detection"],
                         "NOT_RUN (detect_leaks=0)")
        self.assertTrue(all(not case.get("required", False)
                            for case in report["legacy_optional"]))
        self.assertTrue(all(case["status"] in
                            {"PASS", "FAIL", "UNAVAILABLE", "UNRUN"}
                            for case in report["legacy_optional"]))
        self.assertEqual(report["lanes"]["host"], "PASS")
        self.assertEqual(report["lanes"]["sovereign"], "UNAVAILABLE")
        self.assertEqual(report["lanes"]["beyond_guest"], "UNAVAILABLE")
        self.assertEqual(report["payload_execution"],
                         "reviewed-host-fixtures-only")


if __name__ == "__main__":
    unittest.main(verbosity=2)