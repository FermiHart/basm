#!/usr/bin/env python3
"""W35: secret and privacy audit for provenance exports."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from privacy_audit import run_audit  # noqa: E402


class PrivacyAudit(unittest.TestCase):
    def test_sentinels_do_not_enter_new_metadata(self):
        basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        elftool = Path(os.environ.get("ELFTOOL", ROOT / "build/host/elftool"))
        with tempfile.TemporaryDirectory(prefix="basm-w35-privacy-") as temporary:
            report = run_audit(Path(temporary), basm, elftool)
        self.assertEqual(report["status"], "PASS", report)
        self.assertEqual(report["leaks"], [])
        self.assertEqual(report["archive_leaks"], [])
        self.assertTrue(all(case["status"] == "PASS"
                            for case in report["cases"]))
        self.assertIn("proof", report["opaque_members"])
        self.assertIn("configuration", report["opaque_members"])
        self.assertIn("object", report["opaque_members"])
        self.assertEqual(report["key_material"], "synthetic-test-only")
        self.assertFalse(report["release_identity"])
        self.assertFalse(report["payload_execution"])
        self.assertTrue(all(case["status"] == "PASS"
                            for case in report["legacy_suites"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)