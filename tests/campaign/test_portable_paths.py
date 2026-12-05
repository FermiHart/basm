#!/usr/bin/env python3
"""W04: portable identity and path resolution regressions."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from portable_evidence import EvidencePathError, Member, PackagePaths, sha256_file  # noqa: E402


class PortablePaths(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="basm-portable-paths-")
        self.base = Path(self.temporary.name)
        self.root = self.base / "pkg with spaces [v1] ü"
        (self.root / "blobs" / "sha256").mkdir(parents=True)

    def tearDown(self):
        self.temporary.cleanup()

    def blob(self, data: bytes, name: str | None = None) -> tuple[str, int, Path]:
        digest = hashlib.sha256(data).hexdigest()
        path = self.root / "blobs" / "sha256" / (name or digest)
        path.write_bytes(data)
        return digest, len(data), path

    def member(self, member_id="object", data=b"object", **kwargs):
        digest, size, _ = self.blob(data)
        values = dict(id=member_id, role="artifact", path=f"blobs/sha256/{digest}",
                      sha256=digest, size=size)
        values.update(kwargs)
        return Member(**values)

    def test_move_root_preserves_content_identity_and_legacy_bytes(self):
        legacy = b"source_path: /producer/private/path.basm\nsource_sha256: " + b"00" * 32 + b"\n"
        member = self.member("proof", legacy)
        first = PackagePaths(self.root).resolve_member(member)
        original = first.read_bytes()
        moved_root = self.base / "moved package [offline] \u00e7"
        shutil.copytree(self.root, moved_root)
        moved = PackagePaths(moved_root).resolve_member(member)
        self.assertEqual(moved.read_bytes(), original)
        self.assertEqual(original, legacy)
        self.assertEqual(sha256_file(moved), member.sha256)

    def test_same_blob_can_serve_two_logical_ids(self):
        digest, size, _ = self.blob(b"shared")
        members = [
            Member("object", "artifact", f"blobs/sha256/{digest}", digest, size),
            Member("source", "source", f"blobs/sha256/{digest}", digest, size),
        ]
        resolved = PackagePaths(self.root).resolve_all(members)
        self.assertEqual(resolved["object"], resolved["source"])

    def test_duplicate_ids_are_rejected(self):
        member = self.member()
        with self.assertRaises(EvidencePathError):
            PackagePaths(self.root).resolve_all([member, member])

    def test_bad_paths_are_rejected(self):
        digest, size, _ = self.blob(b"payload")
        bad = [
            "../outside",
            "/absolute/path",
            "blobs/sha256/../" + digest,
            "blobs//sha256/" + digest,
            "blobs/sha256/" + digest + "/extra",
            "blobs/sha256/./" + digest,
            "blobs\\sha256\\" + digest,
            "blobs/sha256/" + digest + "\x00",
        ]
        for path in bad:
            with self.subTest(path=path):
                member = Member("object", "artifact", path, digest, size)
                with self.assertRaises(EvidencePathError):
                    PackagePaths(self.root).resolve_member(member)

    def test_symlink_root_and_symlink_blob_are_rejected(self):
        digest, size, path = self.blob(b"payload")
        alias_root = self.base / "root-link"
        alias_root.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(EvidencePathError):
            PackagePaths(alias_root)

        path.unlink()
        outside = self.base / "outside"
        outside.write_bytes(b"payload")
        path.symlink_to(outside)
        member = Member("object", "artifact", f"blobs/sha256/{digest}", digest, size)
        with self.assertRaises(EvidencePathError):
            PackagePaths(self.root).resolve_member(member)

    def test_symlink_parent_is_rejected(self):
        digest, size, _ = self.blob(b"payload")
        real = self.root / "real"
        real.mkdir()
        (real / digest).write_bytes(b"payload")
        shutil.rmtree(self.root / "blobs")
        (self.root / "blobs").symlink_to(real, target_is_directory=True)
        member = Member("object", "artifact", f"blobs/sha256/{digest}", digest, size)
        with self.assertRaises(EvidencePathError):
            PackagePaths(self.root).resolve_member(member)

    def test_hardlink_alias_is_rejected(self):
        digest, size, first = self.blob(b"payload")
        second = self.root / "blobs" / "sha256" / ("1" * 64)
        os.link(first, second)
        member = Member("object", "artifact", f"blobs/sha256/{digest}", digest, size)
        with self.assertRaises(EvidencePathError):
            PackagePaths(self.root).resolve_member(member)

    def test_size_digest_and_regular_file_are_checked(self):
        digest, size, path = self.blob(b"payload")
        with self.assertRaises(EvidencePathError):
            PackagePaths(self.root).resolve_member(
                Member("object", "artifact", f"blobs/sha256/{digest}", digest, size + 1))
        with self.assertRaises(EvidencePathError):
            PackagePaths(self.root).resolve_member(
                Member("object", "artifact", f"blobs/sha256/{digest}", "0" * 64, size))
        path.unlink()
        os.mkfifo(path)
        with self.assertRaises(EvidencePathError):
            PackagePaths(self.root).resolve_member(
                Member("object", "artifact", f"blobs/sha256/{digest}", digest, size))

    def test_invalid_ids_and_roots_are_rejected(self):
        digest, size, _ = self.blob(b"payload")
        for bad_id in ("", "UPPER", "../x", "a/b", "a" * 65):
            with self.subTest(bad_id=bad_id):
                member = Member(bad_id, "artifact", f"blobs/sha256/{digest}", digest, size)
                with self.assertRaises(EvidencePathError):
                    PackagePaths(self.root).resolve_member(member)
        with self.assertRaises(EvidencePathError):
            PackagePaths(self.base / "missing")
        file_root = self.base / "not-a-directory"
        file_root.write_bytes(b"x")
        with self.assertRaises(EvidencePathError):
            PackagePaths(file_root)


if __name__ == "__main__":
    unittest.main(verbosity=2)
