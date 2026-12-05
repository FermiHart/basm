#!/usr/bin/env python3
"""W40: final integrated local candidate checkpoint."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from final_checkpoint import run_final_checkpoint  # noqa: E402


class FinalCheckpoint(unittest.TestCase):
    def test_waves_and_integrated_flow(self):
        basm = Path(os.environ.get("PUBLIC", ROOT / "build/host/basm"))
        compat = Path(os.environ.get("BASM", ROOT / "build/host/basm-compat"))
        elftool = Path(os.environ.get("ELFTOOL", ROOT / "build/host/elftool"))
        with tempfile.TemporaryDirectory(prefix="basm-w40-final-") as temporary:
            report = run_final_checkpoint(
                Path(temporary), basm, compat, elftool, full=False)
        self.assertEqual(report["status"], "PASS", report)
        self.assertEqual(report["waves"]["accepted"], 39)
        self.assertEqual(report["waves"]["gaps"], [])
        self.assertEqual(report["ordinary_assembly"]["status"], "PASS")
        self.assertFalse(report["ordinary_assembly"]["auxiliary_dependency"])
        self.assertEqual(report["product"]["status"], "PASS")
        self.assertEqual(report["chain"]["status"], "PASS")
        self.assertTrue(report["chain"]["replicas_equal"])
        self.assertEqual(report["chain"]["negatives"], 7)
        self.assertEqual(report["lanes"]["sovereign"], "UNAVAILABLE")
        self.assertEqual(report["lanes"]["beyond_guest"], "UNAVAILABLE")
        self.assertFalse(report["remote_publication"])
        self.assertEqual(report["payload_execution"],
                         "reviewed-host-fixtures-only")


if __name__ == "__main__":
    unittest.main(verbosity=2)