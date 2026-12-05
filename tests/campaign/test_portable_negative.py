#!/usr/bin/env python3
"""W09: adversarial corpus for portable evidence parsers and transports."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from portable_closure import (  # noqa: E402
    ClosureError,
    build_package,
    canonical_json_bytes,
)
from portable_evidence import EvidencePathError, PackagePaths  # noqa: E402
from portable_transport import TransportError, unpack_package  # noqa: E402
from portable_verify import VerifyError, sign_package, verify_package  # noqa: E402

CASES = []


def case(name):
    CASES.append(name)


class NegativeCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="basm-negative-")
        cls.work = Path(cls.temporary.name)
        cls.src = cls.work / "src"
        cls.inc = cls.work / "inc"
        cls.src.mkdir()
        cls.inc.mkdir()
        (cls.inc / "inc.inc").write_text("db 1\n")
        (cls.inc / "blob.bin").write_bytes(b"PAYLOAD")
        (cls.src / "main.basm").write_text(
            '%include "inc.inc"\nsection .data\nincbin "blob.bin"\ndb VALUE\n')
        cls.basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        cls.compat = Path(os.environ.get("BASM_COMPAT", ROOT / "build/host/basm-compat"))
        cls.proof = cls.work / "proof.basmproof"
        cls.obj = cls.work / "out.o"
        subprocess.run([
            str(cls.basm), "--target-profile", "public", "-D", "VALUE=7",
            "-I", str(cls.inc), "-f", "elf64", "-o", str(cls.obj),
            "--emit-attestation-v4", str(cls.proof), str(cls.src / "main.basm"),
        ], check=True, capture_output=True, timeout=30)
        config = {
            "schema": "basm-configuration-v1",
            "policy": "basm-profile-v1",
            "profile": "public",
            "format": "elf64",
            "exec_mode": 0,
            "exec_pubkey": "00" * 32,
            "include_paths": [str(cls.inc)],
            "defines": [{"name": "VALUE", "value": "7"}],
        }
        cls.config_path = cls.work / "config.json"
        cls.config_path.write_text(json.dumps(config))
        cls.package = cls.work / "base-package"
        build_package(cls.proof, cls.obj, cls.config_path, cls.basm,
                      cls.package, cls.work)
        cls.manifest = json.loads((cls.package / "manifest.json").read_text())
        cls.seed = bytes(range(32))
        cls.seed_path = cls.work / "seed"
        cls.seed_path.write_bytes(cls.seed)
        cls.public = __import__("portable_verify").ed25519_public_key(cls.seed)
        sign_package(cls.package, "producer", cls.seed_path)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def clone(self, name):
        target = self.work / name
        shutil.copytree(self.package, target)
        return target

    def assert_reject(self, result, name):
        self.assertEqual(result["decision"], "reject", (name, result))
        self.assertTrue(result["reasons"], name)
        self.assertNotIn("Traceback", " ".join(result["reasons"]), name)
        case(name)

    def mutate_manifest(self, root, mutate):
        manifest = json.loads((self.package / "manifest.json").read_text())
        mutate(manifest)
        (root / "manifest.json").write_bytes(canonical_json_bytes(manifest))

    def test_manifest_parser_refusals(self):
        valid = (self.package / "manifest.json").read_bytes()
        raw_cases = {
            "truncated": valid[: len(valid) // 2],
            "invalid-utf8": b"\xff\xfe",
            "noncanonical-whitespace": valid + b" \n",
            "float": valid.replace(b'"version":1', b'"version":1.5'),
            "duplicate-key": valid.replace(
                b'"version":1', b'"version":1,"version":1'),
            "deep-json": b"[" * 40 + b"]" * 40,
        }
        for name, raw in raw_cases.items():
            root = self.clone("manifest-" + name)
            (root / "manifest.json").write_bytes(raw)
            self.assert_reject(verify_package(root), "manifest-" + name)
        root = self.clone("manifest-large")
        (root / "manifest.json").write_bytes(b" " * (1024 * 1024 + 1))
        self.assert_reject(verify_package(root), "manifest-large")

    def test_manifest_schema_and_member_refusals(self):
        def unknown_top(manifest):
            manifest["unknown"] = 1

        def version(manifest):
            manifest["version"] = 2

        def schema(manifest):
            manifest["schema"] = "other"

        def duplicate_id(manifest):
            manifest["members"].append(dict(manifest["members"][0]))

        def unsorted(manifest):
            manifest["members"].reverse()

        def unknown_role(manifest):
            manifest["members"][0]["role"] = "mystery"

        def bad_path(manifest):
            manifest["members"][0]["path"] = "../escape"

        def bad_digest(manifest):
            manifest["members"][0]["sha256"] = "0" * 64

        def bad_size(manifest):
            manifest["members"][0]["size"] = -1

        def required_false(manifest):
            for member in manifest["members"]:
                if member["id"] == "object":
                    member["required"] = False

        def missing_source(manifest):
            manifest["members"] = [m for m in manifest["members"] if m["id"] != "source"]
            manifest["relations"] = [r for r in manifest["relations"]
                                     if r["to"] != "source"]

        def extra_dependency(manifest):
            digest = hashlib.sha256(b"extra").hexdigest()
            manifest["members"].append({
                "id": "include-9999", "role": "include",
                "path": f"blobs/sha256/{digest}", "sha256": digest,
                "size": 5, "required": True, "format": "raw",
            })

        mutations = {
            "unknown-top": unknown_top,
            "version": version,
            "schema": schema,
            "duplicate-id": duplicate_id,
            "unsorted-members": unsorted,
            "unknown-role": unknown_role,
            "bad-path": bad_path,
            "bad-digest": bad_digest,
            "bad-size": bad_size,
            "required-false": required_false,
            "missing-source": missing_source,
            "extra-dependency": extra_dependency,
        }
        for name, mutate in mutations.items():
            root = self.clone("member-" + name)
            self.mutate_manifest(root, mutate)
            self.assert_reject(verify_package(root), "member-" + name)

    def test_relation_refusals(self):
        def duplicate_relation(manifest):
            manifest["relations"].append(dict(manifest["relations"][0]))

        def unknown_kind(manifest):
            manifest["relations"][0]["kind"] = "mystery"

        def role_mismatch(manifest):
            manifest["relations"][0]["from"] = "source"

        def cycle(manifest):
            digest = hashlib.sha256(b"x").hexdigest()
            for member_id in ("x1", "x2"):
                manifest["members"].append({
                    "id": member_id, "role": "executable",
                    "path": f"blobs/sha256/{digest}", "sha256": digest,
                    "size": 1, "required": False, "format": "elf64",
                })
            manifest["relations"].append(
                {"from": "x1", "to": "x2", "kind": "derived-from"})
            manifest["relations"].append(
                {"from": "x2", "to": "x1", "kind": "derived-from"})
            manifest["relations"].sort(key=lambda r: (r["from"], r["to"], r["kind"]))

        for name, mutate in {
            "duplicate-relation": duplicate_relation,
            "unknown-kind": unknown_kind,
            "role-mismatch": role_mismatch,
            "cycle": cycle,
        }.items():
            root = self.clone("relation-" + name)
            self.mutate_manifest(root, mutate)
            self.assert_reject(verify_package(root), "relation-" + name)

    def test_signature_refusals(self):
        signature_file = next((self.package / "signatures").glob("producer-*.json"))
        envelope = json.loads(signature_file.read_text())
        for name, mutate in {
            "unknown-field": lambda value: value.update({"extra": 1}),
            "bad-algorithm": lambda value: value.update({"algorithm": "none"}),
            "bad-key-id": lambda value: value.update({"key_id": "0" * 64}),
            "bad-signature": lambda value: value.update({"signature": "00" * 64}),
        }.items():
            root = self.clone("signature-" + name)
            target = next((root / "signatures").glob("producer-*.json"))
            changed = dict(envelope)
            mutate(changed)
            target.write_bytes(canonical_json_bytes(changed))
            self.assert_reject(verify_package(root, self.public, "producer"),
                               "signature-" + name)
        root = self.clone("signature-duplicate")
        target = next((root / "signatures").glob("producer-*.json"))
        duplicate = root / "signatures" / ("copy-" + target.name)
        duplicate.write_bytes(target.read_bytes())
        self.assert_reject(verify_package(root), "signature-duplicate")

    def test_resolution_refusals(self):
        # Symlink, FIFO and hardlink aliases must fail without blocking.
        root = self.clone("resolve-symlink")
        blob = next((root / "blobs" / "sha256").iterdir())
        outside = self.work / "outside"
        outside.write_bytes(blob.read_bytes())
        blob.unlink()
        blob.symlink_to(outside)
        self.assert_reject(verify_package(root), "resolve-symlink")

        root = self.clone("resolve-fifo")
        blob = next((root / "blobs" / "sha256").iterdir())
        blob.unlink()
        os.mkfifo(blob)
        self.assert_reject(verify_package(root), "resolve-fifo")

        root = self.clone("resolve-hardlink")
        first = next((root / "blobs" / "sha256").iterdir())
        alias = root / "blobs" / "sha256" / ("1" * 64)
        os.link(first, alias)
        self.assert_reject(verify_package(root), "resolve-hardlink")

    def test_closure_refusals(self):
        # v2 is readable elsewhere but not a portable closure input.
        source = self.work / "legacy.basm"
        source.write_text("section .text\nret\n")
        legacy_proof = self.work / "legacy-v2.proof"
        legacy_obj = self.work / "legacy-v2.o"
        subprocess.run([
            str(self.compat), "-f", "elf64", "-o", str(legacy_obj),
            "--emit-attestation", str(legacy_proof), str(source),
        ], check=True, capture_output=True, timeout=30)
        with self.assertRaises(ClosureError):
            build_package(legacy_proof, legacy_obj, self.config_path,
                          self.basm, self.work / "legacy-pkg", self.work)
        case("closure-v2-refused")

        for name, data in {
            "truncated": self.proof.read_bytes()[:20],
            "nul": self.proof.read_bytes() + b"\x00",
            "duplicate-field": self.proof.read_bytes().replace(
                b"dependency_count: ", b"dependency_count: 1\ndependency_count: ", 1),
        }.items():
            proof = self.work / (name + ".proof")
            proof.write_bytes(data)
            with self.assertRaises((ClosureError, ValueError)):
                build_package(proof, self.obj, self.config_path, self.basm,
                              self.work / (name + "-pkg"), self.work)
            case("closure-" + name)

    def test_transport_refusals(self):
        archive_dir = self.work / "archives"
        archive_dir.mkdir(exist_ok=True)
        manifest = (self.package / "manifest.json").read_bytes()
        member = next(iter((self.package / "blobs" / "sha256").iterdir()))
        payload = member.read_bytes()
        variants = {}

        def make_tar(name, entries):
            path = archive_dir / (name + ".tar.gz")
            with tarfile.open(path, "w:gz") as bundle:
                for info, data in entries:
                    bundle.addfile(info, io.BytesIO(data) if data is not None else None)
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            path.with_name(path.name + ".sha256").write_text(
                digest + "  " + path.name + "\n")
            return path

        info = tarfile.TarInfo("basm-evidence/manifest.json")
        info.size = len(manifest)
        variants["truncated"] = make_tar("truncated", [(info, manifest)])
        variants["missing-manifest"] = make_tar("missing-manifest", [])
        info = tarfile.TarInfo("other/manifest.json")
        info.size = len(manifest)
        variants["wrong-prefix"] = make_tar("wrong-prefix", [(info, manifest)])
        info = tarfile.TarInfo("basm-evidence/manifest.json")
        info.size = len(manifest)
        variants["duplicate-member"] = make_tar(
            "duplicate-member", [(info, manifest), (info, manifest)])
        info = tarfile.TarInfo("basm-evidence/../../escape")
        info.size = 1
        variants["traversal"] = make_tar("traversal", [(info, b"x")])
        info = tarfile.TarInfo("basm-evidence/blobs/sha256/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        variants["symlink"] = make_tar("symlink", [(info, None)])
        info = tarfile.TarInfo("basm-evidence/blobs/sha256/fifo")
        info.type = tarfile.FIFOTYPE
        variants["fifo"] = make_tar("fifo", [(info, None)])
        info = tarfile.TarInfo("basm-evidence/extra")
        info.size = 1
        variants["extra-member"] = make_tar("extra-member", [(info, b"x")])
        info = tarfile.TarInfo("basm-evidence/manifest.json")
        info.size = len(manifest)
        variants["checksum-mismatch"] = make_tar("checksum-mismatch", [(info, manifest)])
        archive = variants["checksum-mismatch"]
        archive.write_bytes(archive.read_bytes() + b"corrupt")

        for name, archive in variants.items():
            destination = self.work / ("transport-" + name)
            with self.assertRaises(TransportError, msg=name):
                unpack_package(archive, destination, self.public, "producer")
            self.assertFalse(destination.exists(), name)
            case("transport-" + name)

    def test_cli_refusals_have_no_traceback(self):
        root = self.clone("cli-bad-manifest")
        (root / "manifest.json").write_bytes(b'{"schema":')
        result = subprocess.run([
            sys.executable, str(ROOT / "tools/portable_verify.py"),
            "verify", "--package", str(root),
        ], capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"Traceback", result.stderr)
        case("cli-bad-manifest")

        archive = self.work / "archives" / "bad.tar.gz"
        archive.parent.mkdir(exist_ok=True)
        with tarfile.open(archive, "w:gz") as bundle:
            data = b"x"
            info = tarfile.TarInfo("basm-evidence/../../evil")
            info.size = 1
            bundle.addfile(info, io.BytesIO(data))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        archive.with_name(archive.name + ".sha256").write_text(
            digest + "  " + archive.name + "\n")
        result = subprocess.run([
            sys.executable, str(ROOT / "tools/portable_transport.py"),
            "unpack", "--archive", str(archive),
            "--out", str(self.work / "cli-transport-out"),
        ], capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"Traceback", result.stderr)
        case("cli-bad-transport")


def main():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(NegativeCorpus)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report_path = os.environ.get("PORTABLE_NEGATIVE_REPORT")
    if report_path:
        report = {
            "schema": "basm-portable-negative-v1",
            "cases": CASES,
            "tests_run": result.testsRun,
            "failures": len(result.failures),
            "errors": len(result.errors),
            "status": "PASS" if result.wasSuccessful() else "FAIL",
        }
        Path(report_path).parent.mkdir(parents=True, exist_ok=True)
        Path(report_path).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
