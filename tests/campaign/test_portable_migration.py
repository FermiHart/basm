#!/usr/bin/env python3
"""W08: migration compatibility and reproducible portable roots."""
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
from portable_closure import ClosureError, build_package  # noqa: E402
from portable_verify import verify_package  # noqa: E402


class PortableMigration(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="basm-migration-")
        self.work = Path(self.temporary.name)
        self.basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        self.compat = Path(os.environ.get("BASM_COMPAT", ROOT / "build/host/basm-compat"))
        self.elftool = Path(os.environ.get("ELFTOOL", ROOT / "build/host/elftool"))

    def tearDown(self):
        self.temporary.cleanup()

    def make_tree(self, root: Path):
        (root / "src").mkdir(parents=True)
        (root / "inc").mkdir()
        (root / "src" / "main.basm").write_text(
            '%include "inc.inc"\nsection .data\nincbin "blob.bin"\ndb VALUE\n')
        (root / "inc" / "inc.inc").write_text("db 1\n")
        (root / "inc" / "blob.bin").write_bytes(b"PAYLOAD")

    def build_relative(self, root: Path):
        self.make_tree(root)
        subprocess.run([
            str(self.basm), "--target-profile", "public", "-D", "VALUE=7",
            "-I", "inc", "-f", "elf64", "-o", "out.o",
            "--emit-attestation-v4", "proof.basmproof", "src/main.basm",
        ], cwd=root, check=True, capture_output=True, timeout=30)
        config = {
            "schema": "basm-configuration-v1",
            "policy": "basm-profile-v1",
            "profile": "public",
            "format": "elf64",
            "exec_mode": 0,
            "exec_pubkey": "00" * 32,
            "include_paths": ["inc"],
            "defines": [{"name": "VALUE", "value": "7"}],
        }
        (root / "config.json").write_text(json.dumps(config))
        build_package(root / "proof.basmproof", root / "out.o", root / "config.json",
                      self.basm, root / "pkg", root)
        return root

    def test_relative_roots_are_reproducible(self):
        first = self.build_relative(self.work / "root-a")
        second = self.build_relative(self.work / "root-b")
        self.assertEqual((first / "out.o").read_bytes(), (second / "out.o").read_bytes())
        self.assertEqual(
            (first / "proof.basmproof").read_bytes(),
            (second / "proof.basmproof").read_bytes())
        first_result = verify_package(first / "pkg")
        second_result = verify_package(second / "pkg")
        self.assertEqual(first_result["decision"], "admit", first_result)
        self.assertEqual(second_result["decision"], "admit", second_result)
        self.assertEqual(first_result["package_digest"],
                         second_result["package_digest"])

    def test_absolute_include_path_changes_metadata_not_object(self):
        relative = self.work / "relative"
        self.build_relative(relative)
        absolute = self.work / "absolute"
        self.make_tree(absolute)
        subprocess.run([
            str(self.basm), "--target-profile", "public", "-D", "VALUE=7",
            "-I", str(absolute / "inc"), "-f", "elf64", "-o", "out.o",
            "--emit-attestation-v4", "proof.basmproof", "src/main.basm",
        ], cwd=absolute, check=True, capture_output=True, timeout=30)
        config = {
            "schema": "basm-configuration-v1",
            "policy": "basm-profile-v1",
            "profile": "public",
            "format": "elf64",
            "exec_mode": 0,
            "exec_pubkey": "00" * 32,
            "include_paths": [str(absolute / "inc")],
            "defines": [{"name": "VALUE", "value": "7"}],
        }
        (absolute / "config.json").write_text(json.dumps(config))
        build_package(absolute / "proof.basmproof", absolute / "out.o",
                      absolute / "config.json", self.basm, absolute / "pkg", absolute)
        self.assertEqual((relative / "out.o").read_bytes(),
                         (absolute / "out.o").read_bytes())
        self.assertNotEqual(
            (relative / "proof.basmproof").read_bytes(),
            (absolute / "proof.basmproof").read_bytes())
        self.assertNotEqual(
            verify_package(relative / "pkg")["package_digest"],
            verify_package(absolute / "pkg")["package_digest"])

    def test_legacy_proofs_stay_readable_and_unmodified(self):
        source = self.work / "legacy.basm"
        source.write_text("section .text\nret\n")
        for version, extra in (("v2", []), ("v3", ["--target-profile", "public"])):
            proof = self.work / f"legacy-{version}.proof"
            obj = self.work / f"legacy-{version}.o"
            subprocess.run([
                str(self.compat), *extra, "-f", "elf64", "-o", str(obj),
                "--emit-attestation", str(proof), str(source),
            ], check=True, capture_output=True, timeout=30)
            before = proof.read_bytes()
            subprocess.run([
                str(self.compat), "--verify-attestation", str(proof),
            ], check=True, capture_output=True, timeout=30)
            subprocess.run([
                str(self.elftool), "attest", "--tool", str(self.compat), str(proof),
            ], check=True, capture_output=True, timeout=30)
            self.assertEqual(proof.read_bytes(), before)
            with self.assertRaises(ClosureError):
                build_package(proof, obj, self.work / "missing-config.json",
                              self.basm, self.work / f"legacy-{version}-pkg",
                              self.work)
            self.assertEqual(proof.read_bytes(), before)

    def test_ordinary_assembly_has_no_implicit_evidence(self):
        source = self.work / "plain.basm"
        source.write_text("section .text\nret\n")
        output = self.work / "plain.bin"
        subprocess.run([
            str(self.basm), "-f", "bin", "-o", str(output), str(source),
        ], check=True, capture_output=True, timeout=30)
        self.assertEqual(output.read_bytes(), b"\xc3")
        self.assertFalse((self.work / "manifest.json").exists())
        self.assertFalse(list(self.work.glob("*.basmproof")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
