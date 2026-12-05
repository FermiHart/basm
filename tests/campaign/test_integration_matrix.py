#!/usr/bin/env python3
"""W31: integrated host interface/toolchain matrix."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from integration_matrix import run_matrix  # noqa: E402


class IntegrationMatrix(unittest.TestCase):
    def test_host_matrix_and_unavailable_lanes(self):
        basm = Path(os.environ.get("PUBLIC", ROOT / "build/host/basm"))
        compat = Path(os.environ.get("BASM", ROOT / "build/host/basm-compat"))
        elftool = Path(os.environ.get("ELFTOOL", ROOT / "build/host/elftool"))
        with tempfile.TemporaryDirectory(prefix="basm-w31-matrix-") as temporary:
            report = run_matrix(Path(temporary), basm, compat, elftool)
        self.assertEqual(report["status"], "PASS", report)
        self.assertEqual(report["lanes"]["host"], "PASS")
        self.assertEqual(report["lanes"]["sovereign"], "UNAVAILABLE")
        self.assertEqual(report["lanes"]["bear_linker"], "UNAVAILABLE")
        self.assertEqual(report["lanes"]["beyond_guest"], "UNAVAILABLE")
        self.assertTrue(all(case["status"] == "PASS"
                            for case in report["cases"] if case["required"]))
        no_tools = next(case for case in report["cases"]
                        if case["case"] == "no-auxiliary-tools")
        self.assertTrue(no_tools["bytes_preserved"])


if __name__ == "__main__":
    unittest.main(verbosity=2)