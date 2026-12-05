#!/usr/bin/env python3
"""W16: optional admission policy in the generation publisher."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from portable_closure import build_package, canonical_json_bytes  # noqa: E402
from portable_verify import ed25519_public_key, sign_package  # noqa: E402


class PublisherPolicy(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="basm-publisher-policy-")
        self.work = Path(self.temporary.name)
        self.src = self.work / "src"
        self.inc = self.work / "inc"
        self.src.mkdir()
        self.inc.mkdir()
        (self.inc / "inc.inc").write_text("db 1\n")
        (self.src / "main.basm").write_text(
            '%include "inc.inc"\nsection .data\ndb VALUE\n')
        self.basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        self.seed = bytes(range(32))
        self.seed_path = self.work / "seed"
        self.seed_path.write_bytes(self.seed)
        self.public = ed25519_public_key(self.seed)
        self.public_path = self.work / "public.key"
        self.public_path.write_bytes(self.public)

        # Build a portable package that binds the same source/object.
        self.proof = self.work / "proof.basmproof"
        self.obj = self.work / "out.o"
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
        self.package = self.work / "portable"
        build_package(self.proof, self.obj, self.config_path, self.basm,
                      self.package, self.work)
        sign_package(self.package, "producer", self.seed_path)

        self.anchors = {
            "schema": "basm-trust-anchors-v1",
            "version": 1,
            "keys": [{
                "role": "producer",
                "key_id": hashlib.sha256(self.public).hexdigest(),
                "public_key": self.public.hex(),
                "status": "active",
            }],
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
            "name": "publisher-policy",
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
        self.policy_path = self.work / "policy.json"
        self.policy_path.write_bytes(canonical_json_bytes(self.policy))
        self.root = self.work / "generation-root"

    def tearDown(self):
        self.temporary.cleanup()

    def publish(self, policy=None, anchors=None, package=None, extra=()):
        argv = [
            sys.executable, str(ROOT / "tools/publish_generation.py"), "publish",
            "--basm", str(self.basm), "--root", str(self.root),
            "--source", str(self.src / "main.basm"),
            "--include", str(self.inc), "--define", "VALUE=7",
            "--trusted-key", str(self.public_path), "--sign", str(self.seed_path),
        ]
        if policy:
            argv += ["--policy", str(policy), "--anchors", str(anchors),
                     "--portable-package", str(package)]
        argv += list(extra)
        return subprocess.run(argv, capture_output=True, text=True, timeout=60)

    def verify(self, policy=None, anchors=None, package=None):
        argv = [
            sys.executable, str(ROOT / "tools/publish_generation.py"), "verify",
            "--basm", str(self.basm), "--root", str(self.root),
            "--trusted-key", str(self.public_path),
        ]
        if policy:
            argv += ["--policy", str(policy), "--anchors", str(anchors),
                     "--portable-package", str(package)]
        return subprocess.run(argv, capture_output=True, text=True, timeout=60)

    def test_policy_publish_and_verify(self):
        result = self.publish(self.policy_path, self.anchor_path, self.package)
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = json.loads((self.root / "current.json").read_text())
        self.assertEqual(manifest["schema"], "basm-generation-v1")
        self.assertEqual(set(manifest), {"schema", "generation", "trust", "files"})
        verified = self.verify(self.policy_path, self.anchor_path, self.package)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        payload = json.loads(verified.stdout)
        self.assertEqual(payload["status"], "verified")
        self.assertEqual(payload["policy_decision"]["decision"], "admit")

    def test_policy_refusal_preserves_previous_generation(self):
        self.assertEqual(self.publish().returncode, 0)
        pointer = (self.root / "current.json").read_bytes()
        generations = sorted((self.root / "generations").iterdir())
        bad_policy = json.loads(json.dumps(self.policy))
        bad_policy["requirements"]["signatures"] = [{"role": "auditor"}]
        bad_path = self.work / "bad-policy.json"
        bad_path.write_bytes(canonical_json_bytes(bad_policy))
        result = self.publish(bad_path, self.anchor_path, self.package)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.root / "current.json").read_bytes(), pointer)
        self.assertEqual(sorted((self.root / "generations").iterdir()), generations)

    def test_verify_refusal_does_not_change_generation(self):
        self.assertEqual(self.publish().returncode, 0)
        pointer = (self.root / "current.json").read_bytes()
        bad_policy = json.loads(json.dumps(self.policy))
        bad_policy["requirements"]["tools"] = ["missing-tool"]
        bad_path = self.work / "bad-tool-policy.json"
        bad_path.write_bytes(canonical_json_bytes(bad_policy))
        result = self.verify(bad_path, self.anchor_path, self.package)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.root / "current.json").read_bytes(), pointer)

    def test_policy_contract_requirement_cannot_bypass_generation(self):
        bad_policy = json.loads(json.dumps(self.policy))
        bad_policy["requirements"]["contracts"] = ["contract-x"]
        bad_path = self.work / "contract-policy.json"
        bad_path.write_bytes(canonical_json_bytes(bad_policy))
        result = self.publish(bad_path, self.anchor_path, self.package)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("contract", result.stderr)
        self.assertFalse((self.root / "current.json").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
