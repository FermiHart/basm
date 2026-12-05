#!/usr/bin/env python3
"""W21: machine-readable stage and derivation contract."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = ROOT / "docs/waves/w21/chain-contract-v1.json"


class ChainContract(unittest.TestCase):
    def test_stages_and_derivation_are_explicit(self):
        contract = json.loads(CONTRACT.read_text())
        self.assertEqual(contract["schema"], "basm-chain-contract-v1")
        self.assertEqual(contract["version"], 1)
        stages = {stage["id"]: stage for stage in contract["stages"]}
        self.assertEqual(set(stages), {"assembly", "link", "capsule"})
        self.assertEqual(stages["link"]["lane"], "host-ld")
        self.assertEqual(stages["link"]["outputs"],
                         ["executable", "link-closure"])
        self.assertTrue(all(not stage["executes_payload"]
                            for stage in stages.values()))

        relations = {item["id"]: item for item in contract["relations"]}
        self.assertIn("toolchain-custody", relations)
        self.assertIn("artifact-derivation", relations)
        self.assertNotEqual(relations["toolchain-custody"]["rule"],
                            relations["artifact-derivation"]["rule"])
        self.assertIn("proof[i].output_sha256 == proof[i+1].tool_sha256",
                      relations["toolchain-custody"]["rule"])
        self.assertIn("final image digest",
                      relations["artifact-derivation"]["rule"])

    def test_capsule_and_trust_limits(self):
        contract = json.loads(CONTRACT.read_text())
        self.assertFalse(contract["trust"]["execution_implied"])
        self.assertFalse(contract["trust"]["confinement_implied"])
        self.assertFalse(contract["trust"]["analysis_implied"])
        self.assertEqual(contract["trust"]["unknown_fields"], "reject")
        self.assertEqual(contract["capsule"]["loader_guarantees"], [])
        self.assertEqual(contract["capsule"]["runtime_isolation_guarantees"], [])
        self.assertIn("BearLinker", contract["unavailable"])
        self.assertIn("Beyond-guest", contract["unavailable"])


if __name__ == "__main__":
    unittest.main(verbosity=2)