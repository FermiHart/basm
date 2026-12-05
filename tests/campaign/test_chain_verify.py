#!/usr/bin/env python3
"""W28: complete artifact-chain verification and negative links."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests" / "campaign"))
from capsule import build_verified_capsule, sign_capsule  # noqa: E402
from chain_verify import (  # noqa: E402
    ChainError,
    evaluate_chain,
    load_policy,
    validate_graph,
    verify_chain,
)
from executable_evidence import create_evidence, write_evidence  # noqa: E402
from final_contract import check_final_image  # noqa: E402
from portable_closure import canonical_json_bytes  # noqa: E402
from portable_policy import load_anchors  # noqa: E402
from portable_verify import ed25519_public_key  # noqa: E402
from post_link import verify_post_link  # noqa: E402
from test_capsule_package import CapsulePackage  # noqa: E402


class ArtifactChain(unittest.TestCase):
    def setUp(self):
        self.fixture = CapsulePackage()
        self.fixture.setUp()
        self.work = self.fixture.work
        self.chain = self.fixture.chain
        self.image = self.fixture.image
        self.closure = self.fixture.closure
        self.base = self.fixture.base
        self.packages = [self.fixture.w23.main_package,
                         self.fixture.w23.helper_package]
        self.linker_seed = bytes(range(96, 128))
        linker_public = ed25519_public_key(self.linker_seed)
        self.anchors = load_anchors(self.fixture.anchors_path)
        self.anchors["keys"].append({
            "role": "linker",
            "key_id": hashlib.sha256(linker_public).hexdigest(),
            "public_key": linker_public.hex(),
            "status": "active",
        })
        self.anchors_path = self.work / "chain-anchors.json"
        self.anchors_path.write_bytes(canonical_json_bytes(self.anchors))
        self.evidence = create_evidence(
            self.closure, self.base, self.packages, self.anchors,
            self.linker_seed, role="linker", object_role="producer")
        self.evidence_path = self.work / "linker-evidence.json"
        write_evidence(self.evidence_path, self.evidence)
        self.post = verify_post_link(
            self.image, self.evidence_path, self.base, self.anchors,
            role="linker", closure=self.closure)
        self.post_path = self.work / "linker-post.json"
        self.post_path.write_text(json.dumps(self.post))
        self.final = check_final_image(
            self.image, self.post_path, self.fixture.w25.contract_path,
            self.fixture.w25.target_path, None,
            self.fixture.w25.object_receipt)
        self.final_path = self.work / "linker-final.json"
        self.final_path.write_text(json.dumps(self.final))
        self.capsule = self.work / "chain-capsule"
        self.build_capsule(self.capsule, final=True)
        sign_capsule(self.capsule, self.anchors,
                     self.fixture.packager_seed, "packager")
        self.policy = {
            "schema": "basm-chain-policy-v1",
            "version": 1,
            "name": "complete-chain",
            "lane": "host-ld",
            "require_explicit_script": True,
            "require_final_contract": True,
            "preserve_object_bytes": True,
            "roles": {
                "object": "producer",
                "executable": "linker",
                "capsule": "packager",
            },
            "disjoint_role_keys": True,
            "require_nx_stack": True,
            "reject_writable_executable": True,
            "expected": {},
        }
        self.policy_path = self.work / "chain-policy.json"
        self.write_policy(self.policy)

    def tearDown(self):
        self.fixture.tearDown()

    def write_policy(self, policy, name="chain-policy.json"):
        path = self.work / name
        path.write_bytes(canonical_json_bytes(policy))
        self.policy_path = path
        return path

    def build_capsule(self, out, final=True):
        return build_verified_capsule(
            out,
            self.image,
            self.closure,
            self.base,
            self.evidence_path,
            self.post_path,
            self.anchors,
            evidence_role="linker",
            final_contract_result=self.final_path if final else None,
            contract=self.fixture.w25.contract_path if final else None,
            target=self.fixture.w25.target_path if final else None,
            object_receipt=self.fixture.w25.object_receipt if final else None,
            resources=[("resource", self.fixture.resource)],
            configuration=self.fixture.config,
            dependencies=["resource", "configuration", "link-closure",
                          "link-map", "link-tool", "executable-evidence",
                          "post-link-result"] + (
                              ["final-contract-result"] if final else []),
            metadata={"name": "chain"},
        )

    def verify(self, policy=None, packages=None, anchors=None):
        return verify_chain(
            self.capsule,
            packages if packages is not None else self.packages,
            anchors or self.anchors,
            policy or self.policy,
            contract=self.fixture.w25.contract_path,
            target=self.fixture.w25.target_path,
            object_receipt=self.fixture.w25.object_receipt)

    def test_complete_chain_admits(self):
        result = self.verify()
        self.assertEqual(result["decision"], "admit")
        self.assertEqual(result["schema"],
                         "basm-artifact-chain-verification-v1")
        self.assertEqual(result["stages"]["link"]["signer_key_id"],
                         self.evidence["signature"]["key_id"])
        self.assertEqual(result["stages"]["capsule"]["signer_key_id"],
                         hashlib.sha256(self.fixture.packager_public).hexdigest())
        self.assertTrue(result["stages"]["analysis"]["verified"])
        self.assertEqual(result["toolchain_custody"],
                         "not-used-as-artifact-derivation")
        self.assertEqual(result["execution"], "NOT_PERFORMED")
        self.assertTrue(all(item["status"] == "PASS"
                            for item in result["checks"]))
        self.assertEqual(result["decision_digest"],
                         self.verify()["decision_digest"])

    def test_wrong_role_and_expected_identities_are_rejected(self):
        policy = copy.deepcopy(self.policy)
        policy["roles"]["executable"] = "producer"
        with self.assertRaises(ChainError):
            self.verify(policy=policy)
        policy = copy.deepcopy(self.policy)
        policy["expected"]["executable_sha256"] = "0" * 64
        with self.assertRaises(ChainError):
            self.verify(policy=policy)
        policy = copy.deepcopy(self.policy)
        policy["expected"]["capsule_digest"] = "0" * 64
        with self.assertRaises(ChainError):
            self.verify(policy=policy)
        policy = copy.deepcopy(self.policy)
        policy["expected"]["object_packages"] = ["0" * 64]
        with self.assertRaises(ChainError):
            self.verify(policy=policy)

    def test_parent_and_package_substitution_are_rejected(self):
        with self.assertRaises(ChainError):
            self.verify(packages=[self.packages[0]])
        with self.assertRaises(ChainError):
            self.verify(packages=[self.packages[0], self.packages[0]])
        result = evaluate_chain(
            self.capsule, [self.packages[0]], self.anchors, self.policy,
            contract=self.fixture.w25.contract_path,
            target=self.fixture.w25.target_path,
            object_receipt=self.fixture.w25.object_receipt)
        self.assertEqual(result["decision"], "reject")
        self.assertTrue(result["reasons"])

    def test_missing_final_contract_is_rejected(self):
        capsule = self.work / "no-final-capsule"
        self.build_capsule(capsule, final=False)
        sign_capsule(capsule, self.anchors,
                     self.fixture.packager_seed, "packager")
        result = evaluate_chain(
            capsule, self.packages, self.anchors, self.policy,
            contract=self.fixture.w25.contract_path,
            target=self.fixture.w25.target_path,
            object_receipt=self.fixture.w25.object_receipt)
        self.assertEqual(result["decision"], "reject")
        self.assertTrue(any("final-contract" in reason
                            for reason in result["reasons"]))

    def test_capsule_tamper_and_signature_removal_are_rejected(self):
        manifest = json.loads((self.capsule / "manifest.json").read_text())
        member = next(item for item in manifest["members"]
                      if item["id"] == "resource")
        blob = self.capsule / member["path"]
        saved = blob.read_bytes()
        blob.write_bytes(saved + b"tampered")
        with self.assertRaises(ChainError):
            self.verify()
        blob.write_bytes(saved)
        signature = next((self.capsule / "signatures").iterdir())
        signature.unlink()
        with self.assertRaises(ChainError):
            self.verify()

    def test_disjoint_role_keys_are_enforced(self):
        anchors = copy.deepcopy(self.anchors)
        linker = next(key for key in anchors["keys"] if key["role"] == "linker")
        anchors["keys"].append({
            "role": "packager",
            "key_id": linker["key_id"],
            "public_key": linker["public_key"],
            "status": "active",
        })
        with self.assertRaises(ChainError):
            self.verify(anchors=anchors)

    def test_graph_cycle_is_rejected(self):
        with self.assertRaises(ChainError):
            validate_graph(
                ["a", "b", "c"],
                [("a", "b", "derives-from"),
                 ("b", "c", "derives-from"),
                 ("c", "a", "derives-from")])
        with self.assertRaises(ChainError):
            validate_graph(["a", "a"], [])
        with self.assertRaises(ChainError):
            validate_graph(["a"], [("a", "missing", "derives-from")])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ArtifactChain)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)