#!/usr/bin/env python3
"""W24: independent final-image structure and derivation checks."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests" / "campaign"))
from elf_image import ELFImageError, read_image  # noqa: E402
from executable_evidence import write_evidence  # noqa: E402
from post_link import verify_post_link  # noqa: E402
from test_executable_evidence import ExecutableEvidence  # noqa: E402


class PostLinkVerification(unittest.TestCase):
    def setUp(self):
        self.fixture = ExecutableEvidence()
        self.fixture.setUp()
        self.work = self.fixture.work
        self.image = self.fixture.fixture.output
        self.evidence_path = self.work / "post-link-evidence.json"
        evidence = self.fixture.make_evidence()
        write_evidence(self.evidence_path, evidence)
        self.anchors_path = self.fixture.anchors_path

    def tearDown(self):
        self.fixture.tearDown()

    def test_structure_entry_permissions_and_ranges(self):
        parsed = read_image(self.image)
        self.assertEqual(parsed.summary()["type"], "ET_EXEC")
        self.assertTrue(parsed.entry)
        self.assertTrue(any(segment["type"] == 1 and segment["flags"] & 1
                            for segment in parsed.segments))
        self.assertTrue(all(segment["permissions"] in ("R", "RW", "RX", "R X", "")
                            or "W" not in segment["permissions"]
                            or "X" not in segment["permissions"]
                            for segment in parsed.segments))
        result = verify_post_link(self.image)
        self.assertEqual(result["decision"], "admit")
        self.assertEqual(result["mode"], "structural-only")
        self.assertTrue(result["entry_verified"])
        self.assertTrue(result["permissions_verified"])
        self.assertTrue(result["ranges_verified"])
        self.assertFalse(result["execution_verified"])
        self.assertEqual(result["functional_result"], "NOT_CHECKED")

    def test_malformed_headers_segments_and_stack_are_rejected(self):
        data = self.image.read_bytes()
        mutations = []

        truncated = self.work / "truncated"
        truncated.write_bytes(data[: len(data) // 2])
        mutations.append(truncated)

        bad_magic = self.work / "bad-magic"
        changed = bytearray(data)
        changed[0:4] = b"NOPE"
        bad_magic.write_bytes(changed)
        mutations.append(bad_magic)

        bad_entry = self.work / "bad-entry"
        changed = bytearray(data)
        struct.pack_into("<Q", changed, 0x18, 0xDEADBEEF)
        bad_entry.write_bytes(changed)
        mutations.append(bad_entry)

        bad_phoff = self.work / "bad-phoff"
        changed = bytearray(data)
        struct.pack_into("<Q", changed, 0x20, 0xFFFFFFFF)
        bad_phoff.write_bytes(changed)
        mutations.append(bad_phoff)

        bad_shoff = self.work / "bad-shoff"
        changed = bytearray(data)
        struct.pack_into("<Q", changed, 0x28, 0xFFFFFFFF)
        bad_shoff.write_bytes(changed)
        mutations.append(bad_shoff)

        phoff = struct.unpack_from("<Q", data, 0x20)[0]
        phnum = struct.unpack_from("<H", data, 0x38)[0]
        stack = None
        first_load = None
        for index in range(phnum):
            offset = phoff + index * 56
            p_type = struct.unpack_from("<I", data, offset)[0]
            if p_type == 1 and first_load is None:
                first_load = offset
            if p_type == 0x6474E551:
                stack = offset
        self.assertIsNotNone(first_load)
        self.assertIsNotNone(stack)

        writable_executable = self.work / "wx"
        changed = bytearray(data)
        struct.pack_into("<I", changed, first_load + 4, 7)
        writable_executable.write_bytes(changed)
        mutations.append(writable_executable)

        executable_stack = self.work / "exec-stack"
        changed = bytearray(data)
        struct.pack_into("<I", changed, stack + 4, 7)
        executable_stack.write_bytes(changed)
        mutations.append(executable_stack)

        bad_filesz = self.work / "bad-filesz"
        changed = bytearray(data)
        struct.pack_into("<Q", changed, first_load + 32, len(data) + 1)
        bad_filesz.write_bytes(changed)
        mutations.append(bad_filesz)

        for path in mutations:
            with self.assertRaises(ELFImageError, msg=path.name):
                read_image(path)

    def test_evidence_binds_final_image(self):
        result = verify_post_link(
            self.image, self.evidence_path, self.work, self.anchors_path,
            closure=self.fixture.fixture.closure)
        self.assertEqual(result["decision"], "admit")
        self.assertEqual(result["mode"], "evidence-bound")
        self.assertTrue(result["derivation_verified"])
        self.assertFalse(result["evidence"]["execution_verified"])

        with self.image.open("ab") as stream:
            stream.write(b"tampered")
        with self.assertRaises(ELFImageError):
            verify_post_link(self.image)
        with self.assertRaises(Exception):
            verify_post_link(self.image, self.evidence_path,
                             self.work, self.anchors_path,
                             closure=self.fixture.fixture.closure)

    def test_substituted_valid_image_is_rejected(self):
        other = self.work / "other.basm"
        other.write_text(
            "bits 64\nsection .text\nglobal _start\n"
            "_start: mov eax, 60\nmov edi, 1\nsyscall\n")
        other_obj = self.work / "other.o"
        subprocess.run([
            str(self.fixture.fixture.basm), "--target-profile", "public",
            "-f", "elf64", "-o", str(other_obj), str(other),
        ], check=True, capture_output=True, timeout=30)
        other_image = self.work / "other-image"
        subprocess.run(["ld", "-o", str(other_image), str(other_obj)],
                       check=True, capture_output=True, timeout=30)
        self.assertEqual(verify_post_link(other_image)["decision"], "admit")
        with self.assertRaises(Exception):
            verify_post_link(other_image, self.evidence_path,
                             self.work, self.anchors_path,
                             closure=self.fixture.fixture.closure)

    def test_cli_failure_has_no_traceback(self):
        result = subprocess.run([
            sys.executable, str(ROOT / "tools/post_link.py"), "verify",
            "--image", str(self.image),
            "--expected-image-digest", "0" * 64,
        ], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)
        payload = json.loads(result.stderr)
        self.assertEqual(payload["decision"], "reject")
        self.assertFalse(payload["execution_verified"])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PostLinkVerification)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)