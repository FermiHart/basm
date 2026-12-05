#!/usr/bin/env python3
"""W13: declarative admission policy contract."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from portable_closure import build_package, canonical_json_bytes  # noqa: E402
from portable_policy import (  # noqa: E402
    AnchorError,
    evaluate_policy,
    load_anchors,
    load_policy,
)
from portable_verify import ed25519_public_key, sign_package  # noqa: E402


class PortablePolicy(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="basm-policy-")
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
        self.package = self.work / "package"
        build_package(self.proof, self.obj, self.config_path, self.basm,
                      self.package, self.work)
        self.seed = bytes(range(32))
        self.seed_path = self.work / "seed"
        self.seed_path.write_bytes(self.seed)
        self.public = ed25519_public_key(self.seed)
        sign_package(self.package, "producer", self.seed_path)
        self.anchors = {
            "schema": "basm-trust-anchors-v1",
            "version": 1,
            "keys": [{
                "role": "producer",
                "key_id": __import__("hashlib").sha256(self.public).hexdigest(),
                "public_key": self.public.hex(),
                "status": "active",
            }],
            "tools": [{
                "id": "basm",
                "sha256": __import__("hashlib").sha256(self.basm.read_bytes()).hexdigest(),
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
            "name": "baseline-admission",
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

    def write_policy(self, name="policy.json", mutate=None):
        policy = json.loads(json.dumps(self.policy))
        if mutate:
            mutate(policy)
        path = self.work / name
        path.write_bytes(canonical_json_bytes(policy))
        return path

    def test_policy_validation_and_admission(self):
        policy = load_policy(self.write_policy())
        result = evaluate_policy(policy, load_anchors(self.anchor_path), self.package)
        self.assertEqual(result["decision"], "admit", result)
        self.assertEqual(result["policy"]["name"], "baseline-admission")
        self.assertTrue(all(item["status"] == "PASS" for item in result["checks"]))

    def test_required_role_is_enforced(self):
        policy = load_policy(self.write_policy(mutate=lambda p: p["requirements"].update(
            {"signatures": [{"role": "auditor"}]})))
        result = evaluate_policy(policy, load_anchors(self.anchor_path), self.package)
        self.assertEqual(result["decision"], "reject")
        self.assertTrue(any(item["requirement"] == "signature:auditor"
                            for item in result["checks"]))

    def test_tool_requirement_is_enforced(self):
        policy = load_policy(self.write_policy(mutate=lambda p: p["requirements"].update(
            {"tools": ["other-tool"]})))
        result = evaluate_policy(policy, load_anchors(self.anchor_path), self.package)
        self.assertEqual(result["decision"], "reject")

    def test_expected_digest_is_enforced(self):
        policy = load_policy(self.write_policy(mutate=lambda p: p["requirements"].update(
            {"expected_digest": "0" * 64})))
        result = evaluate_policy(policy, load_anchors(self.anchor_path), self.package)
        self.assertEqual(result["decision"], "reject")

    def test_analysis_requirement_is_not_pretended(self):
        policy = load_policy(self.write_policy(mutate=lambda p: p["requirements"].update(
            {"analyses": ["contract"]})))
        result = evaluate_policy(policy, load_anchors(self.anchor_path), self.package)
        self.assertEqual(result["decision"], "reject")
        self.assertTrue(any(item["requirement"] == "analysis:contract"
                            for item in result["checks"]))

    def test_unknown_policy_fields_are_rejected(self):
        with self.assertRaises(AnchorError):
            load_policy(self.write_policy("unknown.json", lambda p: p.update({"extra": 1})))
        with self.assertRaises(AnchorError):
            load_policy(self.write_policy("unknown-analysis.json",
                lambda p: p["requirements"].update({"analyses": ["magic"]})))


if __name__ == "__main__":
    unittest.main(verbosity=2)
