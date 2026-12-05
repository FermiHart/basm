#!/usr/bin/env python3
"""W39: independent candidate review."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from review_candidate import run_review  # noqa: E402


class IndependentReview(unittest.TestCase):
    @unittest.skipIf(os.environ.get("BASM_PACKAGE_REPRO") == "1",
                     "nested extracted-package review")
    def test_review_reproduces_required_cases(self):
        basm = Path(os.environ.get("PUBLIC", ROOT / "build/host/basm"))
        compat = Path(os.environ.get("BASM", ROOT / "build/host/basm-compat"))
        elftool = Path(os.environ.get("ELFTOOL", ROOT / "build/host/elftool"))
        with tempfile.TemporaryDirectory(prefix="basm-w39-review-") as temporary:
            report = run_review(Path(temporary), basm, compat, elftool,
                                include_gate=False)
            self.assertTrue((Path(temporary) / "REVIEW.md").is_file())
        self.assertEqual(report["status"], "PASS", report)
        self.assertEqual(report["verdict"], "READY_WITH_LIMITATIONS")
        self.assertEqual(report["blocking_defects"], [])
        self.assertTrue(all(case["status"] == "PASS"
                            for case in report["cases"]))
        self.assertTrue(report["nonblocking_limitations"])
        self.assertEqual(report["payload_execution"],
                         "reviewed-host-fixtures-only")
        self.assertFalse(report["remote_publication"])


if __name__ == "__main__":
    unittest.main(verbosity=2)