#!/usr/bin/env python3
"""W37: isolated source and binary package reproduction."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from reproduce_package import run_reproduction  # noqa: E402


class PackageReproduction(unittest.TestCase):
    @unittest.skipIf(os.environ.get("BASM_PACKAGE_REPRO") == "1",
                     "recursive extracted-gate invocation")
    def test_isolated_source_and_binary_reproduction(self):
        with tempfile.TemporaryDirectory(prefix="basm-w37-repro-") as temporary:
            report = run_reproduction(Path(temporary))
        self.assertEqual(report["status"], "PASS", report)
        self.assertEqual(report["isolated_gate"]["status"], "PASS")
        self.assertEqual(report["isolated_gate"]["failed"], 0)
        self.assertTrue(report["binary"]["bytes_verified"])
        self.assertEqual(report["install_tests"], "PASS")
        self.assertEqual(report["sovereign_install"], "UNAVAILABLE")
        self.assertFalse(report["remote_publication"])
        self.assertGreater(report["source"]["files"], 100)
        self.assertGreater(report["binary"]["files"], 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)