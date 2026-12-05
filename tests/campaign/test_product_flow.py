#!/usr/bin/env python3
"""W20: first useful local product flow."""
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
from product_flow import run_flow  # noqa: E402


class FirstProductFlow(unittest.TestCase):
    def test_reproducible_consumer_flow_and_refusals(self):
        basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        with tempfile.TemporaryDirectory(prefix="basm-product-flow-") as temporary:
            work = Path(temporary) / "flow"
            first = run_flow(work, basm)
            self.assertEqual(first["status"], "PASS", first)
            self.assertEqual(first["decision"], "admit")
            self.assertTrue(first["receipt_valid"])
            self.assertFalse(first["admission_revalidated"])
            self.assertTrue(all(first["checks"].values()))
            self.assertEqual(first["negative_cases"], {
                "wrong-role": "reject",
                "tampered-package": "reject",
                "tampered-transport": "reject",
            })
            self.assertFalse(first["payload_execution"])
            self.assertTrue((work / "consumer" / "receipt.json").is_file())
            self.assertTrue((work / "consumer" / "decision.json").is_file())

            shutil.rmtree(work)
            second = run_flow(work, basm)
            self.assertEqual(first, second)
            self.assertEqual(json.loads(
                (work / "consumer" / "decision.json").read_text()
            )["decision_digest"], first["decision_digest"])


if __name__ == "__main__":
    unittest.main(verbosity=2)