#!/usr/bin/env python3
"""W34: I/O failures and transactional recovery."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from io_recovery import run_campaign  # noqa: E402


class IORecovery(unittest.TestCase):
    def test_failure_cases_preserve_bytes_and_recover(self):
        basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        with tempfile.TemporaryDirectory(prefix="basm-w34-io-") as temporary:
            report = run_campaign(Path(temporary), basm)
        self.assertEqual(report["status"], "PASS", report)
        self.assertTrue(report["cases"])
        self.assertTrue(all(case["status"] == "PASS"
                            for case in report["cases"]))
        self.assertFalse(report["payload_execution"])
        self.assertFalse(report["universal_atomicity_claim"])


if __name__ == "__main__":
    unittest.main(verbosity=2)