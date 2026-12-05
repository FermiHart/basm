#!/usr/bin/env python3
"""W14: policy identity, key rotation, revocation and explicit time."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from portable_closure import build_package, canonical_json_bytes  # noqa: E402
from portable_policy import evaluate_policy, load_anchors, load_policy  # noqa: E402
from portable_verify import ed25519_public_key, sign_package  # noqa: E402


class PortableLifecycle(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="basm-lifecycle-")
        self.work = Path(self.temporary.name)
        self.src = self.work / "src"
        self.inc = self.work / "inc"
        self.src.mkdir()
        self.inc.mkdir()
        (self.inc / "inc.inc").write_text("db 1\n")
        (self.src / "main.basm").write_text(
            '%include "inc.inc"\nsection .data\ndb VALUE\n')
        self.basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        self.proof = self.work / "proof.basmproof"
        self.obj = self.work / "out.o"
        import subprocess
        subprocess.run([
            str(self.basm), "--target-profile", "public", "-D", "VALUE=7",
            "-I", str(self.inc), "-f", "elf64", "-o", str(self.obj),
            "--emit-attestation-v4", str(self.proof), str(self.src / "main.basm"),
        ], check=True, capture_output=True, timeout=30)
        config = {
            "schema": "basm-configuration-v1",
            "policy": "basm-profile-v1",
            "profile": "public",
            "format": "elf64",
            "exec_mode": 0,
            "exec_pubkey": "00" * 32,
            "include_paths": [str(self.inc)],
            "defines": [{"name": "VALUE", "value": "7"}],
        }
        self.config_path = self.work / "config.json"
        self.config_path.write_text(json.dumps(config))
        self.base_package = self.work / "base-package"
        build_package(self.proof, self.obj, self.config_path, self.basm,
                      self.base_package, self.work)
        self.seed1 = bytes(range(32))
        self.seed2 = bytes(range(32, 64))
        self.seed1_path = self.work / "seed1"
        self.seed2_path = self.work / "seed2"
        self.seed1_path.write_bytes(self.seed1)
        self.seed2_path.write_bytes(self.seed2)
        self.pub1 = ed25519_public_key(self.seed1)
        self.pub2 = ed25519_public_key(self.seed2)
        self.anchors = {
            "schema": "basm-trust-anchors-v1",
            "version": 1,
            "keys": [
                {
                    "role": "producer",
                    "key_id": hashlib.sha256(self.pub1).hexdigest(),
                    "public_key": self.pub1.hex(),
                    "status": "active",
                    "not_after": 99,
                },
                {
                    "role": "producer",
                    "key_id": hashlib.sha256(self.pub2).hexdigest(),
                    "public_key": self.pub2.hex(),
                    "status": "active",
                    "not_before": 100,
                },
            ],
            "tools": [{
                "id": "basm",
                "sha256": hashlib.sha256(self.basm.read_bytes()).hexdigest(),
                "version": "0.1.0-dev.1",
                "status": "active",
            }],
            "contracts": [],
            "targets": [],
            "checkers": [],
        }
        self.anchor_path = self.work / "anchors.json"
        self.anchor_path.write_bytes(canonical_json_bytes(self.anchors))
        self.policy = {
            "schema": "basm-admission-policy-v1",
            "version": 1,
            "name": "lifecycle-policy",
            "composition": "all",
            "requirements": {
                "portable_version": 1,
                "attestation_version": 4,
                "signatures": [{"role": "producer"}],
                "tools": ["basm"],
                "contracts": [],
                "targets": [],
                "checkers": [],
                "analyses": [],
                "allow_unlisted_members": False,
            },
        }

    def tearDown(self):
        self.temporary.cleanup()

    def package_signed_with(self, name, seed_path):
        package = self.work / name
        shutil.copytree(self.base_package, package)
        sign_package(package, "producer", seed_path)
        return package

    def make_policy(self, mutate=None):
        policy = json.loads(json.dumps(self.policy))
        if mutate:
            mutate(policy)
        path = self.work / "policy.json"
        path.write_bytes(canonical_json_bytes(policy))
        return load_policy(path), path

    def make_anchors(self, mutate=None):
        anchors = json.loads(json.dumps(self.anchors))
        if mutate:
            mutate(anchors)
        path = self.work / "anchors-current.json"
        path.write_bytes(canonical_json_bytes(anchors))
        return load_anchors(path), path

    def test_key_rotation_uses_explicit_time(self):
        current = self.package_signed_with("current", self.seed2_path)
        old = self.package_signed_with("old", self.seed1_path)
        policy, _ = self.make_policy()
        anchors, _ = self.make_anchors()
        self.assertEqual(
            evaluate_policy(policy, anchors, current, now=150)["decision"], "admit")
        self.assertEqual(
            evaluate_policy(policy, anchors, current, now=50)["decision"], "reject")
        self.assertEqual(
            evaluate_policy(policy, anchors, old, now=50)["decision"], "admit")
        self.assertEqual(
            evaluate_policy(policy, anchors, old, now=150)["decision"], "reject")

    def test_bounded_anchors_require_explicit_now(self):
        current = self.package_signed_with("current", self.seed2_path)
        policy, _ = self.make_policy()
        anchors, _ = self.make_anchors()
        result = evaluate_policy(policy, anchors, current)
        self.assertEqual(result["decision"], "reject")
        self.assertTrue(any(item["requirement"] == "signature:producer"
                            for item in result["checks"]))

    def test_policy_validity_interval(self):
        current = self.package_signed_with("current", self.seed2_path)
        policy, _ = self.make_policy(lambda p: p.update(
            {"validity": {"not_before": 100, "not_after": 200}}))
        anchors, _ = self.make_anchors()
        self.assertEqual(
            evaluate_policy(policy, anchors, current, now=150)["decision"], "admit")
        self.assertEqual(
            evaluate_policy(policy, anchors, current, now=50)["decision"], "reject")
        self.assertEqual(
            evaluate_policy(policy, anchors, current, now=250)["decision"], "reject")
        self.assertEqual(
            evaluate_policy(policy, anchors, current)["decision"], "reject")

    def test_policy_digest_pinning(self):
        current = self.package_signed_with("current", self.seed2_path)
        policy, path = self.make_policy()
        anchors, _ = self.make_anchors()
        digest = hashlib.sha256(canonical_json_bytes(policy)).hexdigest()
        self.assertEqual(
            evaluate_policy(policy, anchors, current, now=150,
                            expected_policy_digest=digest)["decision"], "admit")
        self.assertEqual(
            evaluate_policy(policy, anchors, current, now=150,
                            expected_policy_digest="0" * 64)["decision"], "reject")
        changed, _ = self.make_policy(lambda p: p.update({"name": "changed-policy"}))
        self.assertNotEqual(
            hashlib.sha256(canonical_json_bytes(changed)).hexdigest(), digest)

    def test_anchor_and_checker_change_is_detectable(self):
        current = self.package_signed_with("current", self.seed2_path)
        policy, _ = self.make_policy()
        anchors, _ = self.make_anchors()
        digest = hashlib.sha256(canonical_json_bytes(anchors)).hexdigest()
        result = evaluate_policy(policy, anchors, current, now=150,
                                 expected_anchor_digest=digest)
        self.assertEqual(result["decision"], "admit")
        self.assertEqual(result["anchors_digest"], digest)

        def change_checker(data):
            data["checkers"].append({
                "id": "checker-x", "sha256": "1" * 64,
                "version": "1", "status": "active",
            })

        changed, _ = self.make_anchors(change_checker)
        changed_digest = hashlib.sha256(canonical_json_bytes(changed)).hexdigest()
        self.assertNotEqual(changed_digest, digest)
        rejected = evaluate_policy(policy, changed, current, now=150,
                                   expected_anchor_digest=digest)
        self.assertEqual(rejected["decision"], "reject")
        self.assertTrue(any(item["requirement"] == "anchor-digest"
                            for item in rejected["checks"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
