#!/usr/bin/env python3
"""W23: signed final-executable evidence and admitted object bindings."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests" / "campaign"))
from executable_evidence import (  # noqa: E402
    ExecutableEvidenceError,
    create_evidence,
    load_evidence,
    verify_evidence,
    write_evidence,
)
from portable_closure import build_package, canonical_json_bytes  # noqa: E402
from portable_policy import load_anchors  # noqa: E402
from portable_verify import (
    ed25519_public_key,
    sign_package,
)
from test_link_closure import LinkClosure  # noqa: E402


class ExecutableEvidence(unittest.TestCase):
    def setUp(self):
        self.fixture = LinkClosure()
        self.fixture.setUp()
        self.work = self.fixture.work
        self.seed = self.fixture.seed if hasattr(self.fixture, "seed") else bytes(range(32))
        # LinkClosure uses the same fixed seed as the other synthetic fixtures.
        self.seed_path = self.work / "seed"
        if not self.seed_path.exists():
            self.seed_path.write_bytes(self.seed)
        self.public = ed25519_public_key(self.seed)
        self.anchors = {
            "schema": "basm-trust-anchors-v1",
            "version": 1,
            "keys": [{
                "role": "producer",
                "key_id": hashlib.sha256(self.public).hexdigest(),
                "public_key": self.public.hex(),
                "status": "active",
            }],
            "tools": [],
            "contracts": [],
            "targets": [],
            "checkers": [],
        }
        self.anchors_path = self.work / "anchors.json"
        self.anchors_path.write_bytes(canonical_json_bytes(self.anchors))
        self.anchors = load_anchors(self.anchors_path)
        self.main_package = self.make_package(
            "main", self.fixture.source, self.fixture.main_obj)
        self.helper_package = self.make_package(
            "helper", self.fixture.helper, self.fixture.helper_obj)
        self.fixture.link(["-T", "layout.ld", "main.o", "libhelpers.a"])
        self.evidence_path = self.work / "executable-evidence.json"

    def tearDown(self):
        self.fixture.tearDown()

    def make_package(self, name, source, obj):
        proof = self.work / (name + ".basmproof")
        subprocess.run([
            str(self.fixture.basm), "--target-profile", "public",
            "-f", "elf64", "-o", str(obj),
            "--emit-attestation-v4", str(proof), str(source),
        ], check=True, capture_output=True, timeout=30)
        config = {
            "schema": "basm-configuration-v1",
            "policy": "basm-profile-v1",
            "profile": "public",
            "format": "elf64",
            "exec_mode": 0,
            "exec_pubkey": "00" * 32,
            "include_paths": [],
            "defines": [],
        }
        config_path = self.work / (name + "-config.json")
        config_path.write_text(json.dumps(config))
        package = self.work / (name + "-package")
        if package.exists():
            shutil.rmtree(package)
        build_package(proof, obj, config_path, self.fixture.basm,
                      package, self.work)
        sign_package(package, "producer", self.seed_path)
        return package

    def make_evidence(self, packages=None):
        return create_evidence(
            self.fixture.closure, self.work,
            packages if packages is not None else
            [self.main_package, self.helper_package],
            self.anchors, self.seed)

    def test_evidence_binds_admitted_objects_and_final_image(self):
        evidence = self.make_evidence()
        write_evidence(self.evidence_path, evidence)
        self.assertEqual(len(evidence["objects"]), 2)
        self.assertEqual({item["source"] for item in evidence["objects"]},
                         {"input", "archive-member"})
        self.assertEqual(len(evidence["packages"]), 2)
        self.assertEqual(evidence["executable"]["sha256"],
                         hashlib.sha256(self.fixture.output.read_bytes()).hexdigest())
        result = verify_evidence(evidence, self.work, self.anchors)
        self.assertEqual(result["decision"], "admit")
        self.assertEqual(result["objects"], 2)
        self.assertFalse(result["execution_verified"])
        self.assertFalse(result["admission_revalidated"])
        loaded = load_evidence(self.evidence_path)
        self.assertEqual(loaded, evidence)

    def test_every_code_object_needs_an_admitted_package(self):
        with self.assertRaises(ExecutableEvidenceError):
            self.make_evidence([self.main_package])
        with self.assertRaises(ExecutableEvidenceError):
            self.make_evidence([self.helper_package])
        with self.assertRaises(ExecutableEvidenceError):
            create_evidence(self.fixture.closure, self.work,
                            [self.main_package, self.helper_package],
                            self.anchors, bytes(range(32, 64)))

    def test_tampered_image_inputs_and_evidence_are_rejected(self):
        evidence = self.make_evidence()
        with self.fixture.output.open("ab") as stream:
            stream.write(b"tampered")
        with self.assertRaises(ExecutableEvidenceError):
            verify_evidence(evidence, self.work, self.anchors)
        self.fixture.link(["-T", "layout.ld", "main.o", "libhelpers.a"])
        self.assertEqual(verify_evidence(
            evidence, self.work, self.anchors)["decision"], "admit")

        with self.fixture.main_obj.open("ab") as stream:
            stream.write(b"tampered")
        with self.assertRaises(ExecutableEvidenceError):
            verify_evidence(evidence, self.work, self.anchors, check_inputs=True)
        self.fixture.link(["-T", "layout.ld", "main.o", "libhelpers.a"])

        changed = copy.deepcopy(evidence)
        changed["executable"]["sha256"] = "0" * 64
        with self.assertRaises(ExecutableEvidenceError):
            verify_evidence(changed, self.work, self.anchors)
        changed = copy.deepcopy(evidence)
        changed["closure"]["arguments"].append("--forged")
        with self.assertRaises(ExecutableEvidenceError):
            verify_evidence(changed, self.work, self.anchors)
        changed = copy.deepcopy(evidence)
        changed["signature"]["signature"] = "0" * 128
        with self.assertRaises(ExecutableEvidenceError):
            verify_evidence(changed, self.work, self.anchors)
        changed = copy.deepcopy(evidence)
        changed["signature"]["role"] = "auditor"
        with self.assertRaises(ExecutableEvidenceError):
            verify_evidence(changed, self.work, self.anchors)

    def test_relocated_image_and_expected_digests(self):
        evidence = self.make_evidence()
        consumer = self.work / "consumer"
        consumer.mkdir()
        image = consumer / "program"
        shutil.copy2(self.fixture.output, image)
        result = verify_evidence(
            evidence, self.work, self.anchors, executable=image,
            expected_executable_digest=evidence["executable"]["sha256"],
            expected_closure_digest=evidence["closure_sha256"])
        self.assertEqual(result["decision"], "admit")
        with self.assertRaises(ExecutableEvidenceError):
            verify_evidence(evidence, self.work, self.anchors,
                            executable=image,
                            expected_executable_digest="0" * 64)
        with self.assertRaises(ExecutableEvidenceError):
            verify_evidence(evidence, self.work, self.anchors,
                            expected_closure_digest="0" * 64)

    def test_cli_exit_codes_and_role(self):
        evidence = self.make_evidence()
        write_evidence(self.evidence_path, evidence)
        result = subprocess.run([
            sys.executable, str(ROOT / "tools/executable_evidence.py"),
            "verify", "--evidence", str(self.evidence_path),
            "--base-dir", str(self.work),
            "--anchors", str(self.anchors_path),
        ], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["decision"], "admit")
        result = subprocess.run([
            sys.executable, str(ROOT / "tools/executable_evidence.py"),
            "verify", "--evidence", str(self.evidence_path),
            "--base-dir", str(self.work),
            "--anchors", str(self.anchors_path), "--role", "auditor",
        ], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)


def main():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ExecutableEvidence)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())