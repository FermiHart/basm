#!/usr/bin/env python3
"""W05: portable consumed-input closure over Basm v4 snapshots."""
from __future__ import annotations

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
from portable_closure import canonical_json_bytes  # noqa: E402
from portable_evidence import EvidencePathError, Member, PackagePaths  # noqa: E402


class PortableClosure(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="basm-closure-")
        self.work = Path(self.temporary.name)
        self.src = self.work / "src"
        self.inc = self.work / "include dir"
        self.src.mkdir()
        self.inc.mkdir()
        (self.inc / "inc.inc").write_text("db 1\n")
        (self.inc / "blob.bin").write_bytes(b"PAYLOAD")
        (self.src / "main.basm").write_text(
            '%include "inc.inc"\nsection .data\nincbin "blob.bin"\ndb VALUE\n')
        (self.src / "secret.txt").write_text("not consumed and must not be packaged\n")
        self.basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        self.proof = self.work / "proof.basmproof"
        self.obj = self.work / "out.o"
        subprocess.run([
            str(self.basm), "--target-profile", "public", "-D", "VALUE=7",
            "-I", str(self.inc), "-f", "elf64", "-o", str(self.obj),
            "--emit-attestation-v4", str(self.proof), str(self.src / "main.basm"),
        ], check=True, capture_output=True, timeout=30)
        self.config = {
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
        self.config_path.write_text(json.dumps(self.config))
        self.package = self.work / "package with spaces"

    def tearDown(self):
        self.temporary.cleanup()

    def build(self, package=None, config_path=None, proof=None, obj=None):
        return subprocess.run([
            sys.executable, str(ROOT / "tools/portable_closure.py"), "build",
            "--proof", str(proof or self.proof),
            "--object", str(obj or self.obj),
            "--config", str(config_path or self.config_path),
            "--tool", str(self.basm),
            "--out", str(package or self.package),
            "--base-dir", str(self.work),
        ], capture_output=True, text=True, timeout=30)

    def test_build_portable_closure(self):
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest_bytes = (self.package / "manifest.json").read_bytes()
        self.assertTrue(manifest_bytes.endswith(b"\n"))
        manifest = json.loads(manifest_bytes)
        self.assertEqual(canonical_json_bytes(manifest), manifest_bytes)
        members = {item["id"]: item for item in manifest["members"]}
        self.assertEqual(set(members), {
            "object", "proof", "source", "configuration", "tool",
            "include-0000", "incbin-0000",
        })
        self.assertEqual(members["proof"]["version"], 4)
        self.assertEqual(members["proof"]["format"], "basm-attestation-v4")
        relations = {(r["from"], r["to"], r["kind"]) for r in manifest["relations"]}
        self.assertIn(("object", "include-0000", "consumes"), relations)
        self.assertIn(("object", "incbin-0000", "consumes"), relations)
        self.assertIn(("object", "source", "consumes"), relations)
        self.assertIn(("proof", "object", "attests"), relations)
        self.assertIn(("object", "configuration", "configured-by"), relations)
        self.assertIn(("object", "tool", "produced-by"), relations)

        resolved_members = [
            Member(item["id"], item["role"], item["path"], item["sha256"],
                   item["size"], item["required"])
            for item in manifest["members"]
        ]
        resolved = PackagePaths(self.package).resolve_all(resolved_members)
        self.assertEqual(resolved["proof"].read_bytes(), self.proof.read_bytes())
        self.assertFalse(any(
            path.read_bytes() == b"not consumed and must not be packaged\n"
            for path in self.package.rglob("*") if path.is_file()
        ))

        moved = self.work / "offline copy [new root] \u00e7"
        shutil.copytree(self.package, moved)
        moved_resolved = PackagePaths(moved).resolve_all(resolved_members)
        self.assertEqual(moved_resolved["proof"].read_bytes(), self.proof.read_bytes())
        self.assertEqual(moved_resolved["object"].read_bytes(), self.obj.read_bytes())

    def test_configuration_mismatch_is_rejected(self):
        self.config["defines"][0]["value"] = "8"
        self.config_path.write_text(json.dumps(self.config))
        result = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("configuration", result.stderr)
        self.assertFalse((self.package / "manifest.json").exists())

    def test_missing_or_changed_dependency_is_rejected(self):
        (self.inc / "blob.bin").write_bytes(b"CHANGED")
        result = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dependency", result.stderr)

    def test_tampered_proof_is_rejected(self):
        data = self.proof.read_bytes()
        marker = b"dependency: 2 "
        start = data.index(marker) + len(marker)
        data = data[:start] + bytes([data[start] ^ 1]) + data[start + 1:]
        self.proof.write_bytes(data)
        result = self.build()
        self.assertNotEqual(result.returncode, 0)

    def test_modified_or_missing_blob_is_rejected(self):
        self.assertEqual(self.build().returncode, 0)
        manifest = json.loads((self.package / "manifest.json").read_text())
        members = [
            Member(item["id"], item["role"], item["path"], item["sha256"],
                   item["size"], item["required"])
            for item in manifest["members"]
        ]
        include = next(item for item in manifest["members"] if item["id"] == "include-0000")
        blob = self.package / include["path"]
        original = blob.read_bytes()
        blob.write_bytes(original + b"tampered")
        with self.assertRaises(EvidencePathError):
            PackagePaths(self.package).resolve_all(members)
        blob.unlink()
        with self.assertRaises(EvidencePathError):
            PackagePaths(self.package).resolve_all(members)
        blob.write_bytes(original)
        PackagePaths(self.package).resolve_all(members)


if __name__ == "__main__":
    unittest.main(verbosity=2)
