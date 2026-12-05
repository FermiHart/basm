#!/usr/bin/env python3
"""W12: external anchor selection and authorized identities."""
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
    authorize_package,
    find_artifact,
    load_anchors,
)
from portable_verify import (  # noqa: E402
    ed25519_public_key,
    sign_package,
    verify_package,
)


class PortableAnchors(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="basm-anchors-")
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
                "id": "basm", "sha256": __import__("hashlib").sha256(
                    self.basm.read_bytes()).hexdigest(),
                "version": "0.1.0-dev.1", "status": "active",
            }],
            "contracts": [],
            "targets": [],
            "checkers": [],
        }

    def tearDown(self):
        self.temporary.cleanup()

    def write_anchors(self, name="anchors.json", mutate=None):
        data = json.loads(json.dumps(self.anchors))
        if mutate:
            mutate(data)
        path = self.work / name
        path.write_bytes(canonical_json_bytes(data))
        return path

    def test_anchor_store_validation(self):
        anchors = load_anchors(self.write_anchors())
        self.assertEqual(len(anchors["keys"]), 1)
        self.assertEqual(len(anchors["tools"]), 1)
        with self.assertRaises(AnchorError):
            self.write_anchors("bad-key.json", lambda data: data["keys"][0].update(
                {"key_id": "0" * 64}))
            load_anchors(self.work / "bad-key.json")

    def test_listed_key_is_authorized(self):
        sign_package(self.package, "producer", self.seed_path)
        result = authorize_package(self.package, load_anchors(self.write_anchors()))
        self.assertEqual(result["decision"], "admit", result)
        self.assertEqual(result["authorized_anchor"]["role"], "producer")
        self.assertTrue(result["signatures"][0]["authorized"])

    def test_unlisted_key_is_rejected(self):
        other = bytes(range(32, 64))
        other_path = self.work / "other.seed"
        other_path.write_bytes(other)
        sign_package(self.package, "producer", other_path)
        result = authorize_package(self.package, load_anchors(self.write_anchors()))
        self.assertEqual(result["decision"], "reject")
        self.assertIsNone(result["authorized_anchor"])

    def test_revoked_anchor_is_rejected(self):
        sign_package(self.package, "producer", self.seed_path)
        def revoke(data):
            data["keys"][0]["status"] = "revoked"
            data["keys"][0]["revoked"] = True

        result = authorize_package(self.package, load_anchors(self.write_anchors(mutate=revoke)))
        self.assertEqual(result["decision"], "reject")

    def test_artifact_anchors(self):
        anchors = load_anchors(self.write_anchors())
        tool = find_artifact(anchors, "tools", "basm")
        self.assertEqual(tool["version"], "0.1.0-dev.1")
        with self.assertRaises(AnchorError):
            find_artifact(anchors, "tools", "basm", "0" * 64)

    def test_legacy_trusted_key_interface_is_unchanged(self):
        sign_package(self.package, "producer", self.seed_path)
        result = verify_package(self.package, self.public, "producer")
        self.assertEqual(result["decision"], "admit")
        self.assertTrue(result["signatures"][0]["authorized"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
