#!/usr/bin/env python3
"""W10: end-to-end portable-evidence checkpoint."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class PortableCheckpoint(unittest.TestCase):
    def test_checkpoint_reproduces_and_verifies(self):
        with tempfile.TemporaryDirectory(prefix="basm-checkpoint-test-") as temporary:
            output = Path(temporary) / "checkpoint.json"
            env = dict(os.environ)
            env.setdefault("BASM", str(ROOT / "build/host/basm"))
            env.setdefault("BASM_COMPAT", str(ROOT / "build/host/basm-compat"))
            env.setdefault("ELFTOOL", str(ROOT / "build/host/elftool"))
            result = subprocess.run([
                sys.executable, str(ROOT / "tools/portable_checkpoint.py"),
                "--output", str(output),
            ], cwd=ROOT, env=env, capture_output=True, text=True, timeout=180)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(output.read_text())
            self.assertEqual(report["status"], "PASS")
            self.assertTrue(all(report["checks"].values()))
            self.assertTrue(report["reproducible"])
            self.assertEqual(report["negative"]["status"], "PASS")
            self.assertEqual(report["verification"]["decision"], "admit")
            self.assertTrue(report["verification"]["signatures"][0]["authorized"])
            self.assertTrue(report["legacy"]["v2"]["unchanged"])
            self.assertTrue(report["legacy"]["v3"]["unchanged"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
