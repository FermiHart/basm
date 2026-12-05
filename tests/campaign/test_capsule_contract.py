#!/usr/bin/env python3
"""W26: capsule manifest, closure and consumer obligations."""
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
from capsule_contract import (  # noqa: E402
    CapsuleError,
    build_capsule,
    capsule_digest,
    load_manifest,
    verify_capsule,
)
from portable_closure import canonical_json_bytes  # noqa: E402
from test_post_link import PostLinkVerification  # noqa: E402


class CapsuleContract(unittest.TestCase):
    def setUp(self):
        self.fixture = PostLinkVerification()
        self.fixture.setUp()
        self.work = self.fixture.work
        self.image = self.fixture.image
        self.source_dir = self.work / "capsule-inputs"
        self.source_dir.mkdir()
        self.resource = self.source_dir / "resource.txt"
        self.resource.write_text("declared resource\n")
        self.secret = self.source_dir / "secret.txt"
        self.secret.write_text("PRIVATE-SENTINEL-DO-NOT-PACKAGE\n")
        self.config = self.source_dir / "config.json"
        self.config.write_text('{"schema":"example-config-v1","mode":"demo"}\n')
        self.chain = self.fixture.fixture.fixture
        self.closure = self.chain.closure
        self.evidence = self.fixture.evidence_path
        self.capsule = self.work / "capsule"
        self.manifest = build_capsule(
            self.capsule,
            self.image,
            resources=[("resource", self.resource)],
            configuration=self.config,
            chain_evidence=[
                ("link-closure", "basm-link-closure-v1", self.closure),
                ("executable-evidence", "basm-executable-evidence-v1",
                 self.evidence),
            ],
            dependencies=["resource", "configuration", "link-closure",
                          "executable-evidence"],
            metadata={"name": "demo"},
        )

    def tearDown(self):
        self.fixture.tearDown()

    def test_build_verify_and_move(self):
        result = verify_capsule(self.capsule)
        self.assertEqual(result["decision"], "admit")
        self.assertEqual(result["capsule_digest"], capsule_digest(self.manifest))
        executable = next(item for item in self.manifest["members"]
                          if item["role"] == "executable")
        self.assertEqual(result["executable_sha256"], executable["sha256"])
        self.assertFalse(result["execution_verified"])
        self.assertFalse(result["confinement_verified"])
        moved = self.work / "moved [cápsula]"
        shutil.copytree(self.capsule, moved)
        moved_result = verify_capsule(moved)
        self.assertEqual(moved_result["decision"], "admit")
        self.assertEqual(moved_result["capsule_digest"],
                         result["capsule_digest"])
        self.assertNotIn("secret", json.dumps(self.manifest))
        self.assertFalse(any(
            b"PRIVATE-SENTINEL" in path.read_bytes()
            for path in (self.capsule / "blobs" / "sha256").iterdir()
        ))

    def test_removed_altered_and_undeclared_files_are_rejected(self):
        member = next(item for item in self.manifest["members"]
                      if item["id"] == "resource")
        blob = self.capsule / member["path"]
        saved = blob.read_bytes()
        blob.unlink()
        with self.assertRaises(CapsuleError):
            verify_capsule(self.capsule)
        blob.write_bytes(saved)
        self.assertEqual(verify_capsule(self.capsule)["decision"], "admit")
        blob.write_bytes(saved + b"tampered")
        with self.assertRaises(CapsuleError):
            verify_capsule(self.capsule)
        blob.write_bytes(saved)
        (self.capsule / "undeclared.txt").write_text("extra")
        with self.assertRaises(CapsuleError):
            verify_capsule(self.capsule)
        (self.capsule / "undeclared.txt").unlink()
        (self.capsule / "blobs" / "sha256" / ("f" * 64)).write_bytes(b"extra")
        with self.assertRaises(CapsuleError):
            verify_capsule(self.capsule)

    def test_symlink_and_hardlink_aliases_are_rejected(self):
        member = next(item for item in self.manifest["members"]
                      if item["id"] == "resource")
        blob = self.capsule / member["path"]
        saved = blob.read_bytes()
        outside = self.work / "outside"
        outside.write_bytes(saved)
        blob.unlink()
        blob.symlink_to(outside)
        with self.assertRaises(CapsuleError):
            verify_capsule(self.capsule)
        blob.unlink()
        os.link(outside, blob)
        with self.assertRaises(CapsuleError):
            verify_capsule(self.capsule)

    def test_manifest_mutations_are_rejected(self):
        mutations = []
        changed = copy.deepcopy(self.manifest)
        changed["extra"] = True
        mutations.append(changed)
        changed = copy.deepcopy(self.manifest)
        changed["members"].append(dict(changed["members"][0]))
        mutations.append(changed)
        changed = copy.deepcopy(self.manifest)
        changed["members"][0]["path"] = "../escape"
        mutations.append(changed)
        changed = copy.deepcopy(self.manifest)
        changed["members"][0]["path"] = "/absolute"
        mutations.append(changed)
        changed = copy.deepcopy(self.manifest)
        changed["consumer"]["isolation"] = "claimed"
        mutations.append(changed)
        for manifest in mutations:
            (self.capsule / "manifest.json").write_bytes(
                canonical_json_bytes(manifest))
            with self.assertRaises(CapsuleError):
                load_manifest(self.capsule / "manifest.json")
            with self.assertRaises(CapsuleError):
                verify_capsule(self.capsule)

    def test_dependencies_and_consumer_are_explicit(self):
        self.assertEqual(self.manifest["dependencies"],
                         ["resource", "configuration", "link-closure",
                          "executable-evidence"])
        self.assertEqual(self.manifest["consumer"], {
            "runtime": "linux-x86_64-static",
            "entry_symbol": "_start",
            "isolation": "none",
            "network": "none",
            "filesystem": "none",
        })
        with self.assertRaises(CapsuleError):
            build_capsule(
                self.work / "bad-dependency",
                self.image,
                dependencies=["missing"],
            )


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CapsuleContract)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)