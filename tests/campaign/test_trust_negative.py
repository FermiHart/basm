#!/usr/bin/env python3
"""W19: adversarial campaign for trust, policy, receipts and generation selection."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests" / "campaign"))
from portable_closure import (  # noqa: E402
    ClosureError,
    build_package,
    canonical_json_bytes,
)
from portable_freshness import load_state, state_digest  # noqa: E402
from portable_policy import (  # noqa: E402
    AnchorError,
    authorize_package,
    evaluate_policy,
    load_policy,
    verify_receipt,
)
from portable_verify import (  # noqa: E402
    VerifyError,
    ed25519_public_key,
    sign_package,
    verify_package,
)
from test_portable_freshness import PortableFreshness  # noqa: E402
from test_portable_policy import PortablePolicy  # noqa: E402
from test_portable_receipts import PortableReceipts  # noqa: E402
from test_publisher_policy import PublisherPolicy  # noqa: E402


class TrustPolicyNegatives(unittest.TestCase):
    records = []

    def setUp(self):
        self.fixture = PortableReceipts()
        self.fixture.setUp()
        self.work = self.fixture.work
        self.package = self.fixture.package
        self.policy = self.fixture.policy
        self.anchors = self.fixture.anchors
        self.receipt = self.fixture.receipt

    def tearDown(self):
        self.fixture.tearDown()

    def record(self, name, outcome, detail="", expected="reject"):
        self.records.append({
            "case": name,
            "expected": expected,
            "outcome": outcome,
            "detail": detail[:500],
        })
        self.assertEqual(outcome, expected, (name, detail))

    def clone(self, name, strip_signatures=True):
        target = self.work / name
        shutil.copytree(self.package, target)
        if strip_signatures:
            shutil.rmtree(target / "signatures")
        return target

    def test_unauthorized_and_revoked_keys(self):
        other_seed = bytes(range(32, 64))
        other_path = self.work / "other.seed"
        other_path.write_bytes(other_seed)
        package = self.clone("unanchored")
        sign_package(package, "producer", other_path)
        self.assertEqual(verify_package(package)["decision"], "admit")
        result = authorize_package(package, self.anchors)
        self.assertEqual(result["decision"], "reject")
        self.record("unanchored-signer", "reject",
                    "integrity valid; authority absent")
        result = evaluate_policy(self.policy, self.anchors, package)
        self.assertEqual(result["decision"], "reject")
        self.record("unanchored-signer-policy", "reject",
                    "; ".join(result["reasons"]))

        anchors = copy.deepcopy(self.anchors)
        for key in anchors["keys"]:
            if key["role"] == "producer":
                key["status"] = "revoked"
                key["revoked"] = True
        result = evaluate_policy(self.policy, anchors, self.package)
        self.assertEqual(result["decision"], "reject")
        self.record("revoked-signer", "reject", "; ".join(result["reasons"]))

    def test_missing_signature_and_downgrade(self):
        package = self.clone("unsigned")
        self.assertEqual(verify_package(package)["decision"], "admit")
        result = evaluate_policy(self.policy, self.anchors, package)
        self.assertEqual(result["decision"], "reject")
        self.record("missing-signature", "reject", "; ".join(result["reasons"]))

        v3_proof = self.work / "v3.basmproof"
        subprocess.run([
            str(self.fixture.fixture.basm), "--target-profile", "public",
            "-D", "VALUE=7", "-I", str(self.fixture.fixture.inc),
            "-f", "elf64", "-o", str(self.work / "v3.o"),
            "--emit-attestation", str(v3_proof),
            str(self.fixture.fixture.src / "main.basm"),
        ], check=True, capture_output=True, timeout=30)
        try:
            build_package(v3_proof, self.work / "v3.o",
                          self.fixture.fixture.config_path,
                          self.fixture.fixture.basm,
                          self.work / "v3-package", self.work)
            error = ""
        except (ClosureError, VerifyError, ValueError) as exc:
            error = str(exc)
        self.assertTrue(error)
        self.record("downgrade-v3-closure", "reject", error)

        policy = copy.deepcopy(self.policy)
        policy["requirements"]["attestation_version"] = 3
        path = self.work / "downgrade-policy.json"
        path.write_bytes(canonical_json_bytes(policy))
        with self.assertRaises(AnchorError):
            load_policy(path)
        self.record("downgrade-policy-version", "reject",
                    "attestation_version 3 is not accepted")

    def test_removed_receipt_does_not_bypass_analysis_requirement(self):
        receipt_path = self.work / "admission-receipt.json"
        receipt_path.write_bytes(canonical_json_bytes(self.receipt))
        self.assertTrue(verify_receipt(self.fixture.receipt, self.anchors)["receipt_valid"])
        receipt_path.unlink()
        self.assertFalse(receipt_path.exists())
        missing = subprocess.run([
            sys.executable, str(ROOT / "tools/portable_policy.py"),
            "receipt-verify", "--receipt", str(receipt_path),
            "--anchors", str(self.fixture.anchor_path),
        ], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(missing.returncode, 0)
        self.record("removed-admission-receipt", "reject",
                    "receipt is external; absence leaves no proof")

        publisher = PublisherPolicy()
        publisher.setUp()
        try:
            bad_policy = copy.deepcopy(publisher.policy)
            bad_policy["requirements"]["contracts"] = ["contract-x"]
            bad_path = publisher.work / "missing-contract-policy.json"
            bad_path.write_bytes(canonical_json_bytes(bad_policy))
            result = publisher.publish(bad_path, publisher.anchor_path,
                                       publisher.package)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("contract", result.stderr)
            self.assertFalse((publisher.root / "current.json").exists())
            self.record("removed-contract-result", "reject",
                        "policy requirement survives missing generation receipt")
        finally:
            publisher.tearDown()

    def test_policy_swap_invalidates_decision_and_receipt(self):
        changed = copy.deepcopy(self.policy)
        changed["name"] = "changed-policy"
        digest = hashlib.sha256(canonical_json_bytes(self.policy)).hexdigest()
        result = evaluate_policy(changed, self.anchors, self.package,
                                 expected_policy_digest=digest)
        self.assertEqual(result["decision"], "reject")
        self.record("policy-swap-decision", "reject",
                    "; ".join(result["reasons"]))
        changed_digest = hashlib.sha256(canonical_json_bytes(changed)).hexdigest()
        with self.assertRaises(VerifyError):
            verify_receipt(self.receipt, self.anchors,
                           expected_policy_digest=changed_digest)
        self.record("policy-swap-receipt", "reject",
                    "receipt policy identity differs from pinned digest")

    def test_coherent_manifest_without_authority(self):
        # Re-sign a fully coherent package with an unannounced key.  The
        # manifest and proof can remain valid while external authority fails.
        other_seed = bytes(range(64, 96))
        other_path = self.work / "coherent-other.seed"
        other_path.write_bytes(other_seed)
        package = self.clone("coherent-unanchored")
        sign_package(package, "producer", other_path)
        base = verify_package(package)
        self.assertEqual(base["decision"], "admit")
        self.assertTrue(base["signatures"])
        self.assertFalse(base["signatures"][0]["authorized"])
        result = authorize_package(package, self.anchors)
        self.assertEqual(result["decision"], "reject")
        self.record("coherent-manifest-no-authority", "reject",
                    "coherent bytes and signature are not an anchor")

    def test_receipt_signer_revocation_and_role(self):
        anchors = copy.deepcopy(self.anchors)
        for key in anchors["keys"]:
            if key["role"] == "admission":
                key["status"] = "revoked"
                key["revoked"] = True
        with self.assertRaises(VerifyError):
            verify_receipt(self.receipt, anchors)
        self.record("revoked-receipt-signer", "reject",
                    "receipt signer is not currently authorized")
        with self.assertRaises(VerifyError):
            verify_receipt(self.receipt, self.anchors,
                           expected_role="producer")
        self.record("wrong-receipt-role", "reject",
                    "receipt role differs from expected role")

    def test_freshness_rollback_and_state_substitution(self):
        fixture = PortableFreshness()
        fixture.setUp()
        try:
            fixture.publish()
            current1 = (fixture.root / "current.json").read_bytes()
            state1 = fixture.state.read_bytes()
            fixture.publish()
            current2 = (fixture.root / "current.json").read_bytes()
            state2_digest = state_digest(load_state(fixture.state))

            (fixture.root / "current.json").write_bytes(current1)
            self.assertNotEqual(fixture.verify(expected=1).returncode, 0)
            self.record("rollback-generation-only", "reject",
                        "external state names newer generation")

            fixture.state.write_bytes(state1)
            self.assertNotEqual(fixture.verify(
                ["--freshness-min-sequence", "2"],
                expected=1).returncode, 0)
            self.record("rollback-state-and-generation", "reject",
                        "consumer sequence floor refuses old state")
            fixture.state.write_bytes(state1)
            self.assertNotEqual(fixture.verify(
                ["--freshness-state-digest", state2_digest],
                expected=1).returncode, 0)
            self.record("state-substitution-cas", "reject",
                        "state digest differs from pinned digest")
            (fixture.root / "current.json").write_bytes(current2)
        finally:
            fixture.tearDown()

    def test_normal_flow_without_new_policy(self):
        publisher = PublisherPolicy()
        publisher.setUp()
        try:
            published = publisher.publish()
            self.assertEqual(published.returncode, 0, published.stderr)
            verified = publisher.verify()
            self.assertEqual(verified.returncode, 0, verified.stderr)
            payload = json.loads(verified.stdout)
            self.assertEqual(payload["status"], "verified")
            self.assertNotIn("policy_decision", payload)
            self.record("normal-publisher-flow", "pass",
                        "ordinary generation still verifies", expected="pass")
        finally:
            publisher.tearDown()

        output = self.work / "plain.bin"
        result = subprocess.run([
            str(self.fixture.fixture.basm), "-f", "bin", "-o", str(output),
            str(ROOT / "examples/bytes.basm"),
        ], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.read_bytes(), b"BASM\x01\0\0\0")
        self.record("normal-assembly", "pass",
                    "ordinary assembly needs no auxiliary policy", expected="pass")


def main():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TrustPolicyNegatives)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = {
        "schema": "basm-trust-policy-negative-campaign-v1",
        "status": "PASS" if result.wasSuccessful() else "FAIL",
        "tests": result.testsRun,
        "cases": TrustPolicyNegatives.records,
        "payload_execution": False,
    }
    output = os.environ.get("BASM_W19_REPORT")
    if output:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"status": report["status"],
                      "tests": report["tests"],
                      "cases": len(report["cases"])}))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())