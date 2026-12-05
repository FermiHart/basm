#!/usr/bin/env python3
"""W25: contract analysis re-executed on final linked bytes."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests" / "campaign"))
from contract_check import check as check_object  # noqa: E402
from final_contract import check_final_image  # noqa: E402
from post_link import verify_post_link  # noqa: E402
from test_post_link import PostLinkVerification  # noqa: E402


class FinalImageContract(unittest.TestCase):
    def setUp(self):
        self.fixture = PostLinkVerification()
        self.fixture.setUp()
        self.w23 = self.fixture.fixture
        self.chain = self.w23.fixture
        self.work = self.fixture.work
        self.image = self.fixture.image
        self.contract = {
            "schema": "bearbasm-contract-v1",
            "function": "helper",
            "abi": "sysv-amd64",
            "domain": "hosted-user",
            "requires": {"features": ["base"], "os_state": {}},
            "clobbers": ["rflags"],
            "max_stack_bytes": 0,
        }
        self.contract_path = self.work / "helper-contract.json"
        self.contract_path.write_text(json.dumps(self.contract))
        self.target_path = ROOT / "contracts/target-base.json"
        self.post_link = verify_post_link(
            self.image, self.fixture.evidence_path, self.work,
            self.fixture.anchors_path, closure=self.chain.closure)
        self.post_link_path = self.work / "post-link-result.json"
        self.post_link_path.write_text(json.dumps(self.post_link))
        self.object_result = check_object(
            self.chain.helper_obj, self.contract_path, self.target_path)
        self.assertEqual(self.object_result["status"],
                         "VERIFIED_WITHIN_MODEL", self.object_result)
        self.object_receipt = self.work / "object-receipt.json"
        self.object_receipt.write_text(json.dumps(self.object_result))

    def tearDown(self):
        self.fixture.tearDown()

    def check(self, image=None, post_link=None, object_receipt=None):
        return check_final_image(
            image or self.image,
            post_link or self.post_link_path,
            self.contract_path,
            self.target_path,
            None,
            object_receipt if object_receipt is not None else self.object_receipt)

    def test_final_bytes_are_reanalyzed_and_preserved(self):
        result = self.check()
        self.assertEqual(result["schema"],
                         "bearbasm-final-image-contract-result-v1")
        self.assertEqual(result["status"], "VERIFIED_WITHIN_MODEL", result)
        self.assertEqual(result["function"]["name"], "helper")
        self.assertEqual(result["function"]["code_sha256"],
                         self.object_result["function"]["code_sha256"])
        self.assertEqual(result["function"]["code_sha256"],
                         hashlib.sha256(b"\xc3").hexdigest())
        self.assertTrue(result["preservation"]["verified"])
        self.assertTrue(result["post_link"]["derivation_verified"])
        self.assertEqual(result["properties"]["final_image_bytes"],
                         "REANALYZED")
        self.assertEqual(result["properties"]["functional_result"],
                         "NOT_CHECKED")
        self.assertEqual(result["execution"], "NOT_PERFORMED")

    def test_final_image_identity_change_is_rejected(self):
        baseline = self.check()
        offset = baseline["function"]["file_offset"]
        changed = bytearray(self.image.read_bytes())
        changed[offset] ^= 1
        self.image.write_bytes(changed)
        result = self.check()
        self.assertNotEqual(result["status"], "VERIFIED_WITHIN_MODEL")
        self.assertTrue(any(item["code"] == "POST_LINK_IMAGE"
                            for item in result["diagnostics"]))

    def test_changed_final_function_does_not_inherit_object_approval(self):
        result = self.check()
        offset = result["function"]["file_offset"]
        changed = bytearray(self.image.read_bytes())
        changed[offset] = 0x90  # RET -> NOP: no complete return path
        mutated = self.work / "mutated-image"
        mutated.write_bytes(changed)
        post = copy.deepcopy(self.post_link)
        post["image"]["sha256"] = hashlib.sha256(changed).hexdigest()
        post_path = self.work / "mutated-post-link.json"
        post_path.write_text(json.dumps(post))
        rejected = self.check(image=mutated, post_link=post_path)
        self.assertNotEqual(rejected["status"], "VERIFIED_WITHIN_MODEL")
        self.assertTrue(rejected["diagnostics"])

    def test_object_receipt_must_preserve_function_bytes(self):
        receipt = copy.deepcopy(self.object_result)
        receipt["function"]["code_sha256"] = "0" * 64
        path = self.work / "wrong-object-receipt.json"
        path.write_text(json.dumps(receipt))
        result = self.check(object_receipt=path)
        self.assertNotEqual(result["status"], "VERIFIED_WITHIN_MODEL")
        self.assertTrue(any(item["code"] == "OBJECT_BYTES_NOT_PRESERVED"
                            for item in result["diagnostics"]))

    def test_removed_symbol_table_is_rejected(self):
        strip = shutil.which("strip")
        if not strip:
            self.skipTest("strip is unavailable")
        stripped = self.work / "stripped-image"
        shutil.copy2(self.image, stripped)
        subprocess.run([strip, "--strip-all", str(stripped)],
                       check=True, capture_output=True, timeout=30)
        post = copy.deepcopy(self.post_link)
        post["image"]["sha256"] = hashlib.sha256(stripped.read_bytes()).hexdigest()
        post_path = self.work / "stripped-post-link.json"
        post_path.write_text(json.dumps(post))
        result = self.check(image=stripped, post_link=post_path)
        self.assertNotEqual(result["status"], "VERIFIED_WITHIN_MODEL")
        self.assertTrue(result["diagnostics"])

    def test_contract_check_cli_image_mode(self):
        result = subprocess.run([
            sys.executable, str(ROOT / "tools/contract_check.py"),
            "--image", str(self.image),
            "--post-link-result", str(self.post_link_path),
            "--contract", str(self.contract_path),
            "--target", str(self.target_path),
            "--expect-object-receipt", str(self.object_receipt),
        ], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["schema"],
                         "bearbasm-final-image-contract-result-v1")
        self.assertEqual(payload["status"], "VERIFIED_WITHIN_MODEL")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(FinalImageContract)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)