#!/usr/bin/env python3
"""W07: deterministic transport and safe evidence publication."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from portable_closure import build_package  # noqa: E402
from portable_transport import (  # noqa: E402
    TransportError,
    pack_package,
    unpack_package,
)
from portable_verify import ed25519_public_key, sign_package, verify_package  # noqa: E402


class PortableTransport(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="basm-transport-")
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
        sign_package(self.package, "producer", self.seed_path)
        self.archive_dir = self.work / "archives"
        self.archive_dir.mkdir()

    def tearDown(self):
        self.temporary.cleanup()

    def pack(self, name="evidence.tar.gz"):
        return pack_package(self.package, self.archive_dir / name,
                            self.public, "producer")

    def write_checksum(self, archive):
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        archive.with_name(archive.name + ".sha256").write_text(
            digest + "  " + archive.name + "\n")

    def test_pack_is_deterministic_and_excludes_undeclared_files(self):
        (self.package / "undeclared.txt").write_text("not part of the package")
        (self.package / "blobs" / "sha256" / ("f" * 64)).write_bytes(b"unreferenced")
        first = self.pack("first.tar.gz")
        second = self.pack("second.tar.gz")
        self.assertEqual(
            Path(first["archive"]).read_bytes(),
            Path(second["archive"]).read_bytes())
        self.assertEqual(first["sha256"], second["sha256"])
        with tarfile.open(first["archive"], "r:gz") as bundle:
            names = set(bundle.getnames())
        self.assertIn("basm-evidence/manifest.json", names)
        self.assertFalse(any("undeclared" in name or "f" * 64 in name for name in names))
        self.assertTrue(all(
            name == "basm-evidence/manifest.json"
            or name.startswith("basm-evidence/blobs/sha256/")
            or name.startswith("basm-evidence/signatures/")
            for name in names))

    def test_unpack_roundtrip_preserves_identity_and_authorization(self):
        packed = self.pack()
        destination = self.work / "unpacked [offline]"
        result = unpack_package(Path(packed["archive"]), destination,
                                self.public, "producer")
        self.assertEqual(result["decision"], "admit", result)
        self.assertEqual(result["package_digest"], packed["package_digest"])
        self.assertTrue(result["signatures"][0]["authorized"])
        self.assertEqual(
            verify_package(destination, self.public, "producer")["package_digest"],
            packed["package_digest"])

    def test_checksum_mismatch_and_missing_sidecar_are_rejected(self):
        packed = self.pack()
        archive = Path(packed["archive"])
        archive.write_bytes(archive.read_bytes() + b"corrupt")
        destination = self.work / "must-not-exist"
        with self.assertRaises(TransportError):
            unpack_package(archive, destination, self.public, "producer")
        self.assertFalse(destination.exists())

        packed = self.pack("second.tar.gz")
        archive = Path(packed["archive"])
        archive.with_name(archive.name + ".sha256").unlink()
        with self.assertRaises(TransportError):
            unpack_package(archive, self.work / "no-sidecar", self.public, "producer")
        self.assertFalse((self.work / "no-sidecar").exists())

    def test_existing_destination_is_not_touched(self):
        packed = self.pack()
        destination = self.work / "existing"
        destination.mkdir()
        sentinel = destination / "sentinel"
        sentinel.write_text("preserve me")
        with self.assertRaises(TransportError):
            unpack_package(Path(packed["archive"]), destination,
                           self.public, "producer")
        self.assertEqual(sentinel.read_text(), "preserve me")

    def test_traversal_and_symlink_archives_are_rejected(self):
        for kind in ("traversal", "symlink"):
            archive = self.archive_dir / (kind + ".tar.gz")
            with tarfile.open(archive, "w:gz") as bundle:
                if kind == "traversal":
                    data = b"evil"
                    info = tarfile.TarInfo("basm-evidence/../../evil")
                    info.size = len(data)
                    bundle.addfile(info, io.BytesIO(data))
                else:
                    info = tarfile.TarInfo("basm-evidence/blobs/sha256/link")
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/etc/passwd"
                    bundle.addfile(info)
            self.write_checksum(archive)
            destination = self.work / ("reject-" + kind)
            with self.assertRaises(TransportError):
                unpack_package(archive, destination, self.public, "producer")
            self.assertFalse(destination.exists())

    def test_tampered_package_cannot_be_packed(self):
        manifest = json.loads((self.package / "manifest.json").read_text())
        obj = next(item for item in manifest["members"] if item["id"] == "object")
        (self.package / obj["path"]).write_bytes(b"tampered")
        with self.assertRaises(TransportError):
            self.pack("tampered.tar.gz")

    def test_failed_publication_preserves_previous_archive_pair(self):
        packed = self.pack("stable.tar.gz")
        archive = Path(packed["archive"])
        checksum = Path(packed["checksum"])
        old_archive = archive.read_bytes()
        old_checksum = checksum.read_bytes()
        with mock.patch("portable_transport.publish_pair",
                        side_effect=OSError("injected publication failure")):
            with self.assertRaises(OSError):
                self.pack("stable.tar.gz")
        self.assertEqual(archive.read_bytes(), old_archive)
        self.assertEqual(checksum.read_bytes(), old_checksum)


if __name__ == "__main__":
    unittest.main(verbosity=2)
