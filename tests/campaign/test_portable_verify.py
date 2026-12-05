#!/usr/bin/env python3
"""W06: independent offline verification and signature authorization."""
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
from portable_closure import build_package  # noqa: E402
from portable_verify import (  # noqa: E402
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    sign_package,
    verify_package,
)


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_test_vector(self):
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc4"
            "4449c5697b326919703bac031cae7f60")
        public = ed25519_public_key(seed)
        signature = ed25519_sign(seed, b"")
        self.assertEqual(
            public.hex(),
            "d75a980182b10ab7d54bfed3c964073a"
            "0ee172f3daa62325af021a68f707511a")
        self.assertEqual(
            signature.hex(),
            "e5564300c360ac729086e2cc806e828a"
            "84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd"
            "25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(ed25519_verify(public, b"", signature))
        self.assertFalse(ed25519_verify(public, b"x", signature))


class PortableVerifier(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="basm-verify-")
        self.work = Path(self.temporary.name)
        self.src = self.work / "src"
        self.inc = self.work / "inc"
        self.src.mkdir()
        self.inc.mkdir()
        (self.inc / "inc.inc").write_text("db 1\n")
        (self.inc / "blob.bin").write_bytes(b"PAYLOAD")
        (self.src / "main.basm").write_text(
            '%include "inc.inc"\nsection .data\nincbin "blob.bin"\ndb VALUE\n')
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
        self.public_path = self.work / "public.key"
        self.public_path.write_bytes(self.public)

    def tearDown(self):
        self.temporary.cleanup()

    def test_unsigned_package_admits_integrity_only(self):
        result = verify_package(self.package)
        self.assertEqual(result["decision"], "admit", result)
        self.assertEqual(result["integrity"], "valid")
        self.assertEqual(result["signatures"], [])
        self.assertEqual(result["analysis"]["status"], "not_checked")
        self.assertEqual(result["expanded_sha256"]["status"],
                         "recorded_not_rederived")

    def test_move_root_preserves_digest_and_admission(self):
        before = verify_package(self.package)
        moved = self.work / "offline [copy] \u00e7"
        shutil.copytree(self.package, moved)
        after = verify_package(moved)
        self.assertEqual(after["decision"], "admit", after)
        self.assertEqual(after["package_digest"], before["package_digest"])

    def test_embedded_signature_requires_external_authorization(self):
        sign_package(self.package, "producer", self.seed_path)
        unanchored = verify_package(self.package)
        self.assertEqual(unanchored["decision"], "admit")
        self.assertFalse(unanchored["signatures"][0]["authorized"])
        self.assertTrue(unanchored["signatures"][0]["cryptographically_valid"])

        anchored = verify_package(self.package, self.public, "producer")
        self.assertEqual(anchored["decision"], "admit", anchored)
        self.assertTrue(anchored["signatures"][0]["authorized"])
        self.assertTrue(anchored["signatures"][0]["cryptographically_valid"])

        wrong = ed25519_public_key(bytes(range(32, 64)))
        rejected = verify_package(self.package, wrong, "producer")
        self.assertEqual(rejected["decision"], "reject")

    def test_tampered_signature_is_rejected(self):
        sign_package(self.package, "producer", self.seed_path)
        signature_file = next((self.package / "signatures").glob("producer-*.json"))
        data = bytearray(signature_file.read_bytes())
        data[-3] = ord("0") if data[-3] != ord("0") else ord("1")
        signature_file.write_bytes(data)
        result = verify_package(self.package, self.public, "producer")
        self.assertEqual(result["decision"], "reject")

    def test_tampered_object_is_rejected(self):
        manifest = json.loads((self.package / "manifest.json").read_text())
        obj = next(item for item in manifest["members"] if item["id"] == "object")
        (self.package / obj["path"]).write_bytes(b"tampered")
        result = verify_package(self.package)
        self.assertEqual(result["decision"], "reject")

    def test_missing_dependency_is_rejected(self):
        manifest = json.loads((self.package / "manifest.json").read_text())
        inc = next(item for item in manifest["members"] if item["id"] == "include-0000")
        (self.package / inc["path"]).unlink()
        result = verify_package(self.package)
        self.assertEqual(result["decision"], "reject")

    def test_tool_divergence_is_rejected(self):
        manifest = json.loads((self.package / "manifest.json").read_text())
        tool = next(item for item in manifest["members"] if item["id"] == "tool")
        (self.package / tool["path"]).write_bytes(b"different tool")
        result = verify_package(self.package)
        self.assertEqual(result["decision"], "reject")


if __name__ == "__main__":
    unittest.main(verbosity=2)
