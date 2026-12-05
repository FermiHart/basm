#!/usr/bin/env python3
"""W36: UX, inspection and automation smoke checks."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from ux_check import run_checks  # noqa: E402


class UXCheck(unittest.TestCase):
    def test_help_json_text_spaces_and_failures(self):
        basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        elftool = Path(os.environ.get("ELFTOOL", ROOT / "build/host/elftool"))
        with tempfile.TemporaryDirectory(prefix="basm-w36-ux-") as temporary:
            report = run_checks(Path(temporary), basm, elftool)
        self.assertEqual(report["status"], "PASS", report)
        self.assertTrue(all(case["status"] == "PASS"
                            for case in report["cases"]))
        self.assertFalse(report["payload_execution"])
        names = {case["case"] for case in report["cases"]}
        self.assertIn("decision-separates-integrity-signer-policy", names)
        self.assertIn("receipt-scope-is-explicit", names)
        self.assertIn("post-link-execution-boundary", names)
        self.assertIn("hyphen-policy-paths", names)
        self.assertIn("bad-elf-error", names)


if __name__ == "__main__":
    unittest.main(verbosity=2)