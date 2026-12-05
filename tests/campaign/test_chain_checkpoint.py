#!/usr/bin/env python3
"""W30: local object -> executable -> capsule checkpoint."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from chain_checkpoint import run_checkpoint  # noqa: E402


class ChainCheckpoint(unittest.TestCase):
    def test_checkpoint_is_reproducible_and_rejects_tampering(self):
        basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        with tempfile.TemporaryDirectory(prefix="basm-chain-checkpoint-") as temporary:
            work = Path(temporary) / "checkpoint"
            first = run_checkpoint(work, basm)
            self.assertEqual(first["status"], "PASS", first)
            self.assertEqual(first["product"]["status"], "PASS")
            self.assertEqual(first["chain"]["objects"], 2)
            self.assertTrue(first["chain"]["analysis_code_sha256"])
            self.assertEqual(first["execution"]["exit_code"], 0)
            self.assertEqual(first["execution"]["beyond_guest"],
                             "NOT_RUN")
            self.assertEqual(first["execution"]["sandbox"], "none")
            self.assertEqual(first["replicas"][0], first["replicas"][1])
            self.assertTrue(first["negatives"])
            self.assertTrue(all(case["outcome"] == "reject"
                                for case in first["negatives"]))
            self.assertEqual(first["lanes"]["bear_linker"], "UNAVAILABLE")
            self.assertEqual(first["lanes"]["sovereign"], "UNAVAILABLE")
            self.assertEqual(first["payload_execution"],
                             "reviewed-host-fixture-only")

            shutil.rmtree(work)
            second = run_checkpoint(work, basm)
            self.assertEqual(first, second)
            self.assertEqual(json.loads(
                (work / "chain-build" / "admission.json").read_text()
            )["decision"], "admit")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ChainCheckpoint)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)