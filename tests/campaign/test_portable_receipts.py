#!/usr/bin/env python3
"""W17: signed, auditable admission decision receipts."""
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
from portable_closure import canonical_json_bytes  # noqa: E402
from portable_policy import (  # noqa: E402
    create_receipt,
    evaluate_policy,
    load_receipt,
    verify_receipt,
)
from portable_verify import (  # noqa: E402
    VerifyError,
    ed25519_public_key,
    sign_package,
)
from test_portable_policy import PortablePolicy  # noqa: E402


class PortableReceipts(unittest.TestCase):
    def setUp(self):
        self.fixture = PortablePolicy()
        self.fixture.setUp()
        self.work = self.fixture.work
        self.package = self.fixture.package
        self.policy = self.fixture.policy
        self.admission_seed = bytes(range(64, 96))
        self.admission_public = ed25519_public_key(self.admission_seed)
        self.anchors = copy.deepcopy(self.fixture.anchors)
        self.anchors["keys"].append({
            "role": "admission",
            "key_id": hashlib.sha256(self.admission_public).hexdigest(),
            "public_key": self.admission_public.hex(),
            "status": "active",
        })
        self.anchor_path = self.work / "receipt-anchors.json"
        self.anchor_path.write_bytes(canonical_json_bytes(self.anchors))
        self.decision = evaluate_policy(self.policy, self.anchors, self.package)
        self.assertEqual(self.decision["decision"], "admit", self.decision)
        self.receipt = create_receipt(
            self.decision, self.package, self.anchors, self.policy,
            self.admission_seed)

    def tearDown(self):
        self.fixture.tearDown()

    def add_analysis_package(self):
        package = self.work / "analysis-package"
        shutil.copytree(self.package, package)
        shutil.rmtree(package / "signatures")
        manifest = json.loads((package / "manifest.json").read_text())
        analysis = {}
        for member_id, role, data in (
            ("contract-x", "contract", b'{"contract":"x"}\n'),
            ("target-x", "target", b'{"target":"x"}\n'),
            ("checker-x", "checker", b'{"checker":"x"}\n'),
        ):
            digest = hashlib.sha256(data).hexdigest()
            path = package / "blobs" / "sha256" / digest
            path.write_bytes(data)
            manifest["members"].append({
                "id": member_id,
                "role": role,
                "path": f"blobs/sha256/{digest}",
                "sha256": digest,
                "size": len(data),
                "required": True,
                "format": f"{role}-v1",
            })
            analysis[role] = member_id
        manifest["members"].sort(key=lambda item: item["id"])
        manifest["analysis"] = analysis
        (package / "manifest.json").write_bytes(canonical_json_bytes(manifest))
        sign_package(package, "producer", self.fixture.seed_path)
        return package

    def test_receipt_binds_decision_and_identities(self):
        self.assertEqual(self.receipt["schema"], "basm-admission-receipt-v1")
        self.assertEqual(
            self.receipt["decision"]["decision_digest"],
            self.decision["decision_digest"])
        result = verify_receipt(
            self.receipt, self.anchors,
            expected_policy_digest=self.receipt["policy"]["digest"],
            expected_anchor_digest=self.receipt["anchors_digest"],
            expected_package_digest=self.receipt["package"]["digest"],
            expected_role="admission")
        self.assertTrue(result["receipt_valid"])
        self.assertTrue(result["signature_valid"])
        self.assertTrue(result["authorized"])
        self.assertFalse(result["admission_revalidated"])
        self.assertEqual(result["decision_digest"],
                         self.decision["decision_digest"])
        self.assertIn("execution", result["unverified"])
        self.assertIn("expanded_source_rederivation", result["unverified"])

    def test_receipt_binds_contract_target_and_checker(self):
        package = self.add_analysis_package()
        decision = evaluate_policy(self.policy, self.anchors, package)
        self.assertEqual(decision["decision"], "admit", decision)
        receipt = create_receipt(decision, package, self.anchors, self.policy,
                                 self.admission_seed)
        self.assertEqual(set(receipt["analysis"]),
                         {"contract", "target", "checker"})
        self.assertEqual(receipt["analysis"]["contract"]["id"], "contract-x")
        self.assertEqual(receipt["analysis"]["target"]["id"], "target-x")
        self.assertEqual(receipt["analysis"]["checker"]["id"], "checker-x")
        self.assertEqual(verify_receipt(receipt, self.anchors)["decision_digest"],
                         decision["decision_digest"])

        tampered = copy.deepcopy(receipt)
        tampered["analysis"]["checker"]["sha256"] = "0" * 64
        with self.assertRaises(VerifyError):
            verify_receipt(tampered, self.anchors)

    def test_receipt_tamper_is_rejected(self):
        mutations = []
        changed = copy.deepcopy(self.receipt)
        changed["package"]["object_sha256"] = "0" * 64
        mutations.append(changed)
        changed = copy.deepcopy(self.receipt)
        changed["decision"]["reasons"].append("forged")
        mutations.append(changed)
        changed = copy.deepcopy(self.receipt)
        changed["policy"]["digest"] = "0" * 64
        mutations.append(changed)
        changed = copy.deepcopy(self.receipt)
        changed["scope"].append("execution")
        mutations.append(changed)
        changed = copy.deepcopy(self.receipt)
        changed["signature"]["signature"] = "0" * 128
        mutations.append(changed)
        for receipt in mutations:
            with self.assertRaises(VerifyError):
                verify_receipt(receipt, self.anchors)

    def test_receipt_cannot_mix_decision_policy_or_package(self):
        changed_policy = copy.deepcopy(self.policy)
        changed_policy["name"] = "changed-policy"
        with self.assertRaises(VerifyError):
            create_receipt(self.decision, self.package, self.anchors,
                           changed_policy, self.admission_seed)
        changed_anchors = copy.deepcopy(self.anchors)
        changed_anchors["tools"][0]["version"] = "changed"
        with self.assertRaises(VerifyError):
            create_receipt(self.decision, self.package, changed_anchors,
                           self.policy, self.admission_seed)
        analysis_package = self.add_analysis_package()
        with self.assertRaises(VerifyError):
            create_receipt(self.decision, analysis_package, self.anchors,
                           self.policy, self.admission_seed)
        with self.assertRaises(VerifyError):
            create_receipt(self.decision, self.package, self.anchors,
                           self.policy, bytes(range(96, 128)))

    def test_receipt_requires_admitted_decision(self):
        policy = copy.deepcopy(self.policy)
        policy["requirements"]["signatures"] = [{"role": "auditor"}]
        rejected = evaluate_policy(policy, self.anchors, self.package)
        self.assertEqual(rejected["decision"], "reject")
        with self.assertRaises(VerifyError):
            create_receipt(rejected, self.package, self.anchors, policy,
                           self.admission_seed)

    def test_receipt_signer_validity_time(self):
        anchors = copy.deepcopy(self.anchors)
        for key in anchors["keys"]:
            if key["role"] == "admission":
                key["not_before"] = 100
                key["not_after"] = 200
        policy = copy.deepcopy(self.policy)
        policy["validity"] = {"not_before": 100, "not_after": 200}
        decision = evaluate_policy(policy, anchors, self.package, now=150)
        self.assertEqual(decision["decision"], "admit", decision)
        receipt = create_receipt(decision, self.package, anchors, policy,
                                 self.admission_seed)
        self.assertEqual(verify_receipt(receipt, anchors, now=150)["authorized"],
                         True)
        for now in (None, 50, 250):
            with self.assertRaises(VerifyError):
                verify_receipt(receipt, anchors, now=now)

    def test_receipt_cli_roundtrip_and_tamper(self):
        receipt_path = self.work / "receipt.json"
        policy_path = self.fixture.write_policy("receipt-policy.json")
        result = subprocess.run([
            sys.executable, str(ROOT / "tools/portable_policy.py"),
            "receipt-create", "--package", str(self.package),
            "--policy", str(policy_path), "--anchors", str(self.anchor_path),
            "--seed", str(self._seed_path()), "--out", str(receipt_path),
        ], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(load_receipt(receipt_path), json.loads(result.stdout))

        result = subprocess.run([
            sys.executable, str(ROOT / "tools/portable_policy.py"),
            "receipt-verify", "--receipt", str(receipt_path),
            "--anchors", str(self.anchor_path),
            "--expected-policy-digest", self.receipt["policy"]["digest"],
            "--expected-package-digest", self.receipt["package"]["digest"],
            "--role", "admission",
        ], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["receipt_valid"])

        tampered = json.loads(receipt_path.read_text())
        tampered["package"]["proof_sha256"] = "0" * 64
        tampered_path = self.work / "receipt-tampered.json"
        tampered_path.write_bytes(canonical_json_bytes(tampered))
        result = subprocess.run([
            sys.executable, str(ROOT / "tools/portable_policy.py"),
            "receipt-verify", "--receipt", str(tampered_path),
            "--anchors", str(self.anchor_path),
        ], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["decision"], "reject")
        self.assertNotIn("Traceback", result.stderr)

    def _seed_path(self):
        path = self.work / "admission.seed"
        path.write_bytes(self.admission_seed)
        return path

    def test_receipt_does_not_replace_revalidation(self):
        result = verify_receipt(self.receipt, self.anchors)
        self.assertFalse(result["admission_revalidated"])
        package = self.work / "altered-package"
        shutil.copytree(self.package, package)
        manifest = json.loads((package / "manifest.json").read_text())
        member = next(item for item in manifest["members"]
                      if item["id"] == "object")
        with (package / member["path"]).open("ab") as stream:
            stream.write(b"X")
        decision = evaluate_policy(self.policy, self.anchors, package)
        self.assertEqual(decision["decision"], "reject")
        # The receipt still authenticates its own statement, but it does not
        # re-admit the altered artifact.
        self.assertTrue(verify_receipt(self.receipt, self.anchors)["receipt_valid"])


def main():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PortableReceipts)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())