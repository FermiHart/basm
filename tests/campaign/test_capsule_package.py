#!/usr/bin/env python3
"""W27: verified capsule build, signatures and deterministic transport."""
from __future__ import annotations

import copy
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
sys.path.insert(0, str(ROOT / "tests" / "campaign"))
from capsule import (  # noqa: E402
    CapsulePackageError,
    build_verified_capsule,
    pack_capsule,
    sign_capsule,
    unpack_capsule,
    verify_signature,
)
from capsule_contract import (  # noqa: E402
    CapsuleError,
    verify_capsule,
)
from portable_closure import canonical_json_bytes  # noqa: E402
from portable_policy import load_anchors  # noqa: E402
from portable_verify import ed25519_public_key  # noqa: E402
from test_final_contract import FinalImageContract  # noqa: E402


class CapsulePackage(unittest.TestCase):
    def setUp(self):
        self.w25 = FinalImageContract()
        self.w25.setUp()
        self.w23 = self.w25.fixture.fixture
        self.chain = self.w23.fixture
        self.work = self.w25.work
        self.image = self.w25.image
        self.closure = self.chain.closure
        self.base = self.work
        self.evidence = self.w25.fixture.evidence_path
        self.post_link = self.w25.post_link_path
        self.final_result = self.w25.check()
        self.assertEqual(self.final_result["status"],
                         "VERIFIED_WITHIN_MODEL", self.final_result)
        self.final_path = self.work / "final-contract-result.json"
        self.final_path.write_text(json.dumps(self.final_result))
        self.resource = self.work / "resource.txt"
        self.resource.write_text("declared resource\n")
        self.secret = self.work / "secret.txt"
        self.secret.write_text("PRIVATE-CAPSULE-SENTINEL\n")
        self.config = self.work / "capsule-config.json"
        self.config.write_text('{"schema":"capsule-config-v1"}\n')
        self.packager_seed = bytes(range(64, 96))
        self.packager_public = ed25519_public_key(self.packager_seed)
        anchors = load_anchors(self.w23.anchors_path)
        anchors["keys"].append({
            "role": "packager",
            "key_id": hashlib.sha256(self.packager_public).hexdigest(),
            "public_key": self.packager_public.hex(),
            "status": "active",
        })
        self.anchors = anchors
        self.anchors_path = self.work / "capsule-anchors.json"
        self.anchors_path.write_bytes(canonical_json_bytes(anchors))
        self.capsule = self.work / "capsule"
        self.build()

    def tearDown(self):
        self.w25.tearDown()

    def build(self, out=None):
        return build_verified_capsule(
            out or self.capsule,
            self.image,
            self.closure,
            self.base,
            self.evidence,
            self.post_link,
            self.anchors,
            evidence_role="producer",
            final_contract_result=self.final_path,
            contract=self.w25.contract_path,
            target=self.w25.target_path,
            object_receipt=self.w25.object_receipt,
            resources=[("resource", self.resource)],
            configuration=self.config,
            dependencies=["resource", "configuration", "link-closure",
                          "link-map", "link-tool", "executable-evidence",
                          "post-link-result", "final-contract-result"],
            metadata={"name": "demo"},
        )

    def test_build_sign_verify_and_roundtrip(self):
        result = verify_capsule(self.capsule)
        self.assertEqual(result["decision"], "admit")
        signed = sign_capsule(self.capsule, self.anchors, self.packager_seed)
        self.assertEqual(signed["role"], "packager")
        verified = verify_signature(self.capsule, self.anchors)
        self.assertTrue(verified["valid"])
        self.assertEqual(verified["signature"]["capsule_digest"],
                         result["capsule_digest"])

        archive1 = self.work / "one" / "capsule.tar.gz"
        archive2 = self.work / "two" / "capsule.tar.gz"
        first = pack_capsule(self.capsule, archive1)
        second = pack_capsule(self.capsule, archive2)
        self.assertEqual(archive1.read_bytes(), archive2.read_bytes())
        self.assertEqual(first["sha256"], second["sha256"])
        destination = self.work / "offline [cápsula]"
        unpacked = unpack_capsule(archive1, destination,
                                  self.anchors, "packager")
        self.assertEqual(unpacked["capsule_digest"],
                         result["capsule_digest"])
        self.assertEqual(unpacked["executable_sha256"],
                         result["executable_sha256"])
        self.assertEqual(verify_capsule(destination)["decision"], "admit")
        self.assertTrue(verify_signature(destination,
                                         self.anchors)["valid"])

    def test_tamper_and_undeclared_files_are_rejected(self):
        manifest = json.loads((self.capsule / "manifest.json").read_text())
        member = next(item for item in manifest["members"]
                      if item["id"] == "resource")
        blob = self.capsule / member["path"]
        saved = blob.read_bytes()
        blob.write_bytes(saved + b"tampered")
        with self.assertRaises(CapsuleError):
            verify_capsule(self.capsule)
        with self.assertRaises(CapsulePackageError):
            pack_capsule(self.capsule, self.work / "bad.tar.gz")
        blob.write_bytes(saved)
        (self.capsule / "secret.txt").write_text("PRIVATE-CAPSULE-SENTINEL")
        with self.assertRaises(CapsuleError):
            verify_capsule(self.capsule)
        self.assertFalse(any(
            b"PRIVATE-CAPSULE-SENTINEL" in path.read_bytes()
            for path in (self.capsule / "blobs" / "sha256").iterdir()
        ))

    def test_build_failure_does_not_promote_capsule(self):
        with self.image.open("ab") as stream:
            stream.write(b"tampered")
        out = self.work / "must-not-exist"
        with self.assertRaises(Exception):
            self.build(out)
        self.assertFalse(out.exists())

    def test_signature_role_is_enforced(self):
        producer_seed = self.w23.seed
        with self.assertRaises(CapsulePackageError):
            sign_capsule(self.capsule, self.anchors, producer_seed,
                         role="packager")
        sign_capsule(self.capsule, self.anchors, self.packager_seed)
        with self.assertRaises(CapsulePackageError):
            verify_signature(self.capsule, self.anchors, role="producer")

    def test_unpack_failures_preserve_destination(self):
        sign_capsule(self.capsule, self.anchors, self.packager_seed)
        archive = self.work / "capsule.tar.gz"
        pack_capsule(self.capsule, archive)
        destination = self.work / "existing"
        destination.mkdir()
        sentinel = destination / "sentinel"
        sentinel.write_text("preserve")
        with self.assertRaises(CapsulePackageError):
            unpack_capsule(archive, destination, self.anchors, "packager")
        self.assertEqual(sentinel.read_text(), "preserve")

        tampered = self.work / "tampered" / "capsule.tar.gz"
        tampered.parent.mkdir()
        shutil.copy2(archive, tampered)
        shutil.copy2(archive.with_name(archive.name + ".sha256"),
                     tampered.with_name(tampered.name + ".sha256"))
        with tampered.open("ab") as stream:
            stream.write(b"tampered")
        missing = self.work / "missing-destination"
        with self.assertRaises(CapsulePackageError):
            unpack_capsule(tampered, missing, self.anchors, "packager")
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CapsulePackage)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)