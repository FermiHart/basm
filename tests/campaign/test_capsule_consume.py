#!/usr/bin/env python3
"""W29: controlled local capsule admission and exact-byte execution."""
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
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests" / "campaign"))
from capsule import build_verified_capsule, sign_capsule  # noqa: E402
from capsule_consume import (  # noqa: E402
    CapsuleConsumeError,
    create_admission,
    load_admission,
    run_admission,
    verify_admission,
)
from chain_verify import load_policy, verify_chain  # noqa: E402
from executable_evidence import create_evidence, write_evidence  # noqa: E402
from link_closure import link  # noqa: E402
from portable_closure import build_package, canonical_json_bytes  # noqa: E402
from portable_policy import load_anchors  # noqa: E402
from portable_verify import ed25519_public_key, sign_package  # noqa: E402
from post_link import verify_post_link  # noqa: E402


class CapsuleConsumption(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="basm-consume-")
        self.work = Path(self.temporary.name)
        self.basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        self.ld = Path(shutil.which("ld") or "/usr/bin/ld")
        self.source = ROOT / "examples/hello_linux_x86_64.basm"
        self.seeds = {
            "producer": bytes(range(32)),
            "linker": bytes(range(32, 64)),
            "packager": bytes(range(64, 96)),
            "consumer": bytes(range(96, 128)),
        }
        self.seed_paths = {}
        keys = []
        for role, seed in self.seeds.items():
            path = self.work / (role + ".seed")
            path.write_bytes(seed)
            self.seed_paths[role] = path
            public = ed25519_public_key(seed)
            keys.append({
                "role": role,
                "key_id": hashlib.sha256(public).hexdigest(),
                "public_key": public.hex(),
                "status": "active",
            })
        self.anchors = {
            "schema": "basm-trust-anchors-v1",
            "version": 1,
            "keys": keys,
            "tools": [],
            "contracts": [],
            "targets": [],
            "checkers": [],
        }
        self.anchors_path = self.work / "anchors.json"
        self.anchors_path.write_bytes(canonical_json_bytes(self.anchors))
        self.anchors = load_anchors(self.anchors_path)

        self.obj = self.work / "hello.o"
        self.proof = self.work / "hello.basmproof"
        import subprocess
        subprocess.run([
            str(self.basm), "--target-profile", "public", "-f", "elf64",
            "-o", str(self.obj), "--emit-attestation-v4", str(self.proof),
            "--sign", str(self.seed_paths["producer"]), str(self.source),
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
        config_path = self.work / "config.json"
        config_path.write_text(json.dumps(config))
        self.package = self.work / "package"
        build_package(self.proof, self.obj, config_path, self.basm,
                      self.package, self.work)
        sign_package(self.package, "producer", self.seed_paths["producer"])

        self.script = self.work / "hello.ld"
        self.script.write_text(
            "SECTIONS\n{\n  . = 0x400000;\n"
            "  .text : { *(.text) }\n"
            "  .rodata : { *(.rodata) }\n"
            "  .note.GNU-stack : { *(.note.GNU-stack) }\n}\n")
        self.image = self.work / "hello"
        self.closure = self.work / "closure.json"
        self.map = self.work / "hello.map"
        link(self.ld, self.work, self.image, self.closure, self.map,
             ["-T", "hello.ld", "hello.o"])
        self.evidence = create_evidence(
            self.closure, self.work, [self.package], self.anchors,
            self.seeds["linker"], role="linker", object_role="producer")
        self.evidence_path = self.work / "evidence.json"
        write_evidence(self.evidence_path, self.evidence)
        self.post = verify_post_link(
            self.image, self.evidence_path, self.work, self.anchors,
            role="linker", closure=self.closure)
        self.post_path = self.work / "post-link.json"
        self.post_path.write_text(json.dumps(self.post))
        self.capsule = self.work / "capsule"
        self.build_capsule(self.capsule, metadata={"name": "hello"})
        sign_capsule(self.capsule, self.anchors,
                     self.seeds["packager"], "packager")
        self.policy = {
            "schema": "basm-chain-policy-v1",
            "version": 1,
            "name": "hello-chain",
            "lane": "host-ld",
            "require_explicit_script": True,
            "require_final_contract": False,
            "preserve_object_bytes": False,
            "roles": {
                "object": "producer",
                "executable": "linker",
                "capsule": "packager",
            },
            "disjoint_role_keys": True,
            "require_nx_stack": True,
            "reject_writable_executable": True,
            "expected": {},
        }
        self.policy_path = self.work / "policy.json"
        self.policy_path.write_bytes(canonical_json_bytes(self.policy))
        self.chain = verify_chain(
            self.capsule, [self.package], self.anchors, self.policy)
        self.assertEqual(self.chain["decision"], "admit")
        self.admission = create_admission(
            self.chain, self.anchors, self.seeds["consumer"], "consumer")
        self.admission_path = self.work / "admission.json"
        self.admission_path.write_bytes(canonical_json_bytes(self.admission))

    def tearDown(self):
        self.temporary.cleanup()

    def build_capsule(self, out, metadata):
        return build_verified_capsule(
            out, self.image, self.closure, self.work,
            self.evidence_path, self.post_path, self.anchors,
            evidence_role="linker",
            final_contract_result=None, contract=None,
            resources=[], configuration=None,
            dependencies=["link-closure", "link-map", "link-tool",
                          "executable-evidence", "post-link-result"],
            metadata=metadata)

    def test_admission_does_not_execute(self):
        with mock.patch("capsule_consume.subprocess.run",
                        side_effect=AssertionError("execution attempted")):
            admission = create_admission(
                self.chain, self.anchors, self.seeds["consumer"], "consumer")
        self.assertEqual(admission["decision"], "admit")
        self.assertIn("execution", admission["unverified"])
        self.assertTrue(verify_admission(admission, self.anchors)["valid"])

    def test_exact_admitted_bytes_are_executed_on_host(self):
        result = run_admission(
            self.admission, self.capsule, [self.package], self.anchors,
            self.policy,
            expected_capsule_digest=self.admission["capsule_digest"],
            expected_executable_digest=self.admission["executable_sha256"],
            timeout=5)
        self.assertEqual(result["execution"], "PERFORMED_HOST")
        self.assertEqual(result["exit_code"], 0)
        self.assertFalse(result["timed_out"])
        self.assertEqual(result["stdout"], "Hello from BearBasm!\n")
        self.assertEqual(result["stderr"], "")
        self.assertEqual(result["executable_sha256"],
                         self.admission["executable_sha256"])
        self.assertTrue(result["chain_revalidated"])
        self.assertTrue(result["admission_revalidated"])
        self.assertEqual(result["sandbox"], "none")
        self.assertEqual(result["beyond_guest"], "NOT_RUN")

    def test_tampered_capsule_is_rejected_before_execution(self):
        tampered = self.work / "tampered-capsule"
        shutil.copytree(self.capsule, tampered)
        manifest = json.loads((tampered / "manifest.json").read_text())
        member = next(item for item in manifest["members"]
                      if item["role"] == "executable")
        with (tampered / member["path"]).open("ab") as stream:
            stream.write(b"tampered")
        with mock.patch("capsule_consume._run_memfd") as execute:
            with self.assertRaises(CapsuleConsumeError):
                run_admission(
                    self.admission, tampered, [self.package],
                    self.anchors, self.policy,
                    expected_capsule_digest=self.admission["capsule_digest"],
                    expected_executable_digest=self.admission["executable_sha256"])
            execute.assert_not_called()

    def test_other_valid_capsule_does_not_inherit_admission(self):
        other = self.work / "other-capsule"
        self.build_capsule(other, metadata={"name": "other"})
        sign_capsule(other, self.anchors, self.seeds["packager"], "packager")
        with mock.patch("capsule_consume._run_memfd") as execute:
            with self.assertRaises(CapsuleConsumeError):
                run_admission(
                    self.admission, other, [self.package],
                    self.anchors, self.policy,
                    expected_capsule_digest=self.admission["capsule_digest"],
                    expected_executable_digest=self.admission["executable_sha256"])
            execute.assert_not_called()

    def test_wrong_signer_and_expected_identity_are_rejected(self):
        with self.assertRaises(CapsuleConsumeError):
            create_admission(self.chain, self.anchors,
                             self.seeds["producer"], "consumer")
        changed = copy.deepcopy(self.admission)
        changed["signature"]["signature"] = "0" * 128
        with self.assertRaises(CapsuleConsumeError):
            verify_admission(changed, self.anchors)
        with mock.patch("capsule_consume._run_memfd") as execute:
            with self.assertRaises(CapsuleConsumeError):
                run_admission(
                    self.admission, self.capsule, [self.package],
                    self.anchors, self.policy,
                    expected_capsule_digest="0" * 64,
                    expected_executable_digest=self.admission["executable_sha256"])
            execute.assert_not_called()

    def test_admission_file_is_canonical_and_portable(self):
        loaded = load_admission(self.admission_path)
        self.assertEqual(loaded, self.admission)
        self.assertEqual(loaded["decision"], "admit")
        self.assertIn("runtime-confinement", loaded["unverified"])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CapsuleConsumption)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)