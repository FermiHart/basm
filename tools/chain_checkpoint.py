#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W30: reproducible object -> executable -> capsule checkpoint.

Only the reviewed benign host fixture is executed.  Negative cases are
verified to stop before execution; no remote publication is performed.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from typing import Any
from unittest import mock

from capsule import build_verified_capsule, sign_capsule
from capsule_consume import create_admission, run_admission
from capsule_contract import CapsuleError, verify_capsule
from chain_verify import (
    ChainError,
    load_policy,
    validate_graph,
    verify_chain,
)
from contract_check import check as check_object
from executable_evidence import (
    create_evidence,
    load_evidence,
    verify_evidence,
    write_evidence,
)
from final_contract import check_final_image
from link_closure import link, verify_closure
from portable_closure import build_package, canonical_json_bytes
from portable_policy import load_anchors
from portable_verify import ed25519_public_key, sign_package
from post_link import verify_post_link
from product_flow import run_flow

SCHEMA = "basm-chain-checkpoint-v1"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_json(path: Path, value: Any) -> None:
    path.write_bytes(canonical_json_bytes(value))


def _build_chain(root: Path, basm: Path, ld: Path) -> dict[str, Any]:
    root.mkdir(parents=True)
    seeds = {
        "producer": bytes(range(32)),
        "linker": bytes(range(32, 64)),
        "packager": bytes(range(64, 96)),
        "consumer": bytes(range(96, 128)),
    }
    seed_paths = {}
    keys = []
    for role, seed in seeds.items():
        path = root / (role + ".seed")
        path.write_bytes(seed)
        seed_paths[role] = path
        public = ed25519_public_key(seed)
        keys.append({
            "role": role,
            "key_id": hashlib.sha256(public).hexdigest(),
            "public_key": public.hex(),
            "status": "active",
        })
    anchors = {
        "schema": "basm-trust-anchors-v1",
        "version": 1,
        "keys": keys,
        "tools": [],
        "contracts": [],
        "targets": [],
        "checkers": [],
    }
    anchors_path = root / "anchors.json"
    _write_json(anchors_path, anchors)
    anchors = load_anchors(anchors_path)

    main_source = root / "main.basm"
    main_source.write_text(
        "bits 64\nextern helper\nsection .text\n"
        "global _start:function (_start_end - _start)\n"
        "_start: call helper\nmov eax, 60\nxor edi, edi\nsyscall\n"
        "_start_end:\n")
    helper_source = root / "helper.basm"
    helper_source.write_text(
        "bits 64\nsection .text\n"
        "global helper:function (helper_end - helper)\n"
        "helper: ret\nhelper_end:\n")
    main_obj = root / "main.o"
    helper_obj = root / "helper.o"
    main_proof = root / "main.basmproof"
    helper_proof = root / "helper.basmproof"
    for source, obj, proof in ((main_source, main_obj, main_proof),
                               (helper_source, helper_obj, helper_proof)):
        subprocess.run([
            str(basm), "--target-profile", "public", "-f", "elf64",
            "-o", str(obj), "--emit-attestation-v4", str(proof),
            "--sign", str(seed_paths["producer"]), str(source),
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
    config_path = root / "configuration.json"
    config_path.write_text(json.dumps(config))
    packages = []
    for name, obj, proof in (("main", main_obj, main_proof),
                             ("helper", helper_obj, helper_proof)):
        package = root / (name + "-package")
        build_package(proof, obj, config_path, basm, package, root)
        sign_package(package, "producer", seed_paths["producer"])
        packages.append(package)

    archive = root / "libhelper.a"
    subprocess.run(["ar", "rcsD", str(archive), str(helper_obj)],
                   check=True, capture_output=True, timeout=30)
    script = root / "layout.ld"
    script.write_text(
        "SECTIONS\n{\n  . = 0x400000;\n"
        "  .text : { *(.text) }\n"
        "  .note.GNU-stack : { *(.note.GNU-stack) }\n}\n")
    image = root / "program"
    closure_path = root / "closure.json"
    map_path = root / "program.map"
    link(ld, root, image, closure_path, map_path,
         ["-T", "layout.ld", "main.o", "libhelper.a"])

    evidence = create_evidence(
        closure_path, root, packages, anchors, seeds["linker"],
        role="linker", object_role="producer")
    evidence_path = root / "executable-evidence.json"
    write_evidence(evidence_path, evidence)
    post = verify_post_link(image, evidence_path, root, anchors,
                            role="linker", closure=closure_path)
    post_path = root / "post-link.json"
    post_path.write_text(json.dumps(post))

    contract = {
        "schema": "bearbasm-contract-v1",
        "function": "helper",
        "abi": "sysv-amd64",
        "domain": "hosted-user",
        "requires": {"features": ["base"], "os_state": {}},
        "clobbers": ["rflags"],
        "max_stack_bytes": 0,
    }
    contract_path = root / "helper-contract.json"
    contract_path.write_text(json.dumps(contract))
    target_path = root / "target.json"
    target_path.write_text(json.dumps({
        "schema": "bearbasm-contract-target-v1",
        "domain": "hosted-user",
        "features": ["base"],
        "os_state": {},
    }))
    object_result = check_object(helper_obj, contract_path, target_path)
    if object_result["status"] != "VERIFIED_WITHIN_MODEL":
        raise ChainError("checkpoint-object", "object contract failed")
    object_receipt = root / "object-receipt.json"
    object_receipt.write_text(json.dumps(object_result))
    final = check_final_image(
        image, post_path, contract_path, target_path, None,
        object_receipt)
    if final["status"] != "VERIFIED_WITHIN_MODEL":
        raise ChainError("checkpoint-final", "final contract failed")
    final_path = root / "final-contract.json"
    final_path.write_text(json.dumps(final))

    resource = root / "resource.txt"
    resource.write_text("checkpoint resource\n")
    capsule = root / "capsule"
    build_verified_capsule(
        capsule, image, closure_path, root, evidence_path, post_path,
        anchors, evidence_role="linker",
        final_contract_result=final_path,
        contract=contract_path, target=target_path,
        object_receipt=object_receipt,
        resources=[("resource", resource)],
        configuration=config_path,
        dependencies=["resource", "configuration", "link-closure",
                      "link-map", "link-tool", "executable-evidence",
                      "post-link-result", "final-contract-result"],
        metadata={"name": "checkpoint"})
    sign_capsule(capsule, anchors, seeds["packager"], "packager")
    policy = {
        "schema": "basm-chain-policy-v1",
        "version": 1,
        "name": "checkpoint-chain",
        "lane": "host-ld",
        "require_explicit_script": True,
        "require_final_contract": True,
        "preserve_object_bytes": True,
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
    policy_path = root / "chain-policy.json"
    _write_json(policy_path, policy)
    chain = verify_chain(
        capsule, packages, anchors, policy,
        contract=contract_path, target=target_path,
        object_receipt=object_receipt)
    admission = create_admission(chain, anchors, seeds["consumer"],
                                 "consumer")
    admission_path = root / "admission.json"
    _write_json(admission_path, admission)
    execution = run_admission(
        admission, capsule, packages, anchors, policy,
        expected_capsule_digest=admission["capsule_digest"],
        expected_executable_digest=admission["executable_sha256"],
        contract=contract_path, target=target_path,
        object_receipt=object_receipt, timeout=5)
    return {
        "root": root,
        "packages": packages,
        "anchors": anchors,
        "policy": policy,
        "capsule": capsule,
        "closure": closure_path,
        "evidence": evidence_path,
        "post": post_path,
        "final": final_path,
        "contract": contract_path,
        "target": target_path,
        "object_receipt": object_receipt,
        "chain": chain,
        "admission": admission,
        "execution": execution,
    }


def _negatives(artifacts: dict[str, Any]) -> list[dict[str, str]]:
    root = artifacts["root"]
    negatives_root = root.parent / "negatives"
    negatives_root.mkdir()
    cases = []

    def record(name: str, callback) -> None:
        try:
            callback()
            outcome = "accept"
        except (ChainError, CapsuleError, ValueError, OSError, KeyError,
                TypeError, AssertionError):
            outcome = "reject"
        cases.append({"case": name, "expected": "reject", "outcome": outcome})

    def link_input_tamper():
        target = negatives_root / "link"
        shutil.copytree(root, target)
        # The chain builder uses root itself as the link base.
        closure = target / "closure.json"
        if not closure.exists():
            shutil.copy2(artifacts["closure"], closure)
        with (target / "main.o").open("ab") as stream:
            stream.write(b"tampered")
        verify_closure(closure, target)

    record("link-input-tamper", link_input_tamper)

    def evidence_tamper():
        evidence = load_evidence(artifacts["evidence"])
        evidence["executable"]["sha256"] = "0" * 64
        path = negatives_root / "evidence.json"
        path.write_bytes(canonical_json_bytes(evidence))
        verify_evidence(evidence, root, artifacts["anchors"],
                        role="linker")

    record("executable-evidence-tamper", evidence_tamper)

    def capsule_tamper():
        capsule = negatives_root / "capsule-tamper"
        shutil.copytree(artifacts["capsule"], capsule)
        manifest = json.loads((capsule / "manifest.json").read_text())
        member = next(item for item in manifest["members"]
                      if item["role"] == "executable")
        with (capsule / member["path"]).open("ab") as stream:
            stream.write(b"tampered")
        verify_capsule(capsule)

    record("capsule-executable-tamper", capsule_tamper)

    def member_removed():
        capsule = negatives_root / "capsule-removed"
        shutil.copytree(artifacts["capsule"], capsule)
        manifest = json.loads((capsule / "manifest.json").read_text())
        member = next(item for item in manifest["members"]
                      if item["id"] == "resource")
        (capsule / member["path"]).unlink()
        verify_capsule(capsule)

    record("capsule-member-removed", member_removed)

    def wrong_role():
        policy = copy.deepcopy(artifacts["policy"])
        policy["roles"]["executable"] = "producer"
        verify_chain(artifacts["capsule"], artifacts["packages"],
                     artifacts["anchors"], policy,
                     contract=artifacts["contract"],
                     target=artifacts["target"],
                     object_receipt=artifacts["object_receipt"])

    record("wrong-role", wrong_role)

    def wrong_admission():
        with mock.patch("capsule_consume._run_memfd") as execute:
            run_admission(
                artifacts["admission"], artifacts["capsule"],
                artifacts["packages"], artifacts["anchors"],
                artifacts["policy"],
                expected_capsule_digest="0" * 64,
                expected_executable_digest=
                artifacts["admission"]["executable_sha256"],
                contract=artifacts["contract"],
                target=artifacts["target"],
                object_receipt=artifacts["object_receipt"])
            execute.assert_not_called()

    record("wrong-admission-identity", wrong_admission)

    def cycle():
        validate_graph(
            ["a", "b"],
            [("a", "b", "derives-from"), ("b", "a", "derives-from")])

    record("graph-cycle", cycle)
    return cases


def run_checkpoint(work: Path, basm: Path) -> dict[str, Any]:
    work = work.resolve()
    if work.exists() and any(work.iterdir()):
        raise ValueError("checkpoint work directory must be empty")
    work.mkdir(parents=True, exist_ok=True)
    product = run_flow(work / "product", basm)
    artifacts = _build_chain(work / "chain-build", basm,
                             Path(shutil.which("ld") or "/usr/bin/ld"))
    negatives = _negatives(artifacts)
    if any(case["outcome"] != "reject" for case in negatives):
        raise ChainError("checkpoint-negatives", "negative case was accepted")

    replicas = []
    for name in ("a", "b"):
        replica = work / ("replica-" + name)
        replica.mkdir()
        capsule = replica / "capsule"
        shutil.copytree(artifacts["capsule"], capsule)
        packages = []
        for package in artifacts["packages"]:
            target = replica / package.name
            shutil.copytree(package, target)
            packages.append(target)
        chain = verify_chain(
            capsule, packages, artifacts["anchors"], artifacts["policy"],
            contract=artifacts["contract"], target=artifacts["target"],
            object_receipt=artifacts["object_receipt"])
        execution = run_admission(
            artifacts["admission"], capsule, packages,
            artifacts["anchors"], artifacts["policy"],
            expected_capsule_digest=artifacts["admission"]["capsule_digest"],
            expected_executable_digest=
            artifacts["admission"]["executable_sha256"],
            contract=artifacts["contract"], target=artifacts["target"],
            object_receipt=artifacts["object_receipt"], timeout=5)
        replicas.append({
            "decision_digest": chain["decision_digest"],
            "capsule_digest": chain["stages"]["capsule"]["digest"],
            "executable_sha256": chain["stages"]["image"]["sha256"],
            "exit_code": execution["exit_code"],
            "stdout": execution["stdout"],
        })
    if replicas[0] != replicas[1]:
        raise ChainError("checkpoint-reproducibility", "replicas differ")

    return {
        "schema": SCHEMA,
        "status": "PASS",
        "product": {
            "status": product["status"],
            "package_digest": product["package_digest"],
            "archive_sha256": product["archive_sha256"],
            "decision_digest": product["decision_digest"],
        },
        "chain": {
            "decision_digest": artifacts["chain"]["decision_digest"],
            "capsule_digest": artifacts["chain"]["stages"]["capsule"]["digest"],
            "executable_sha256": artifacts["chain"]["stages"]["image"]["sha256"],
            "closure_sha256": artifacts["chain"]["stages"]["link"]["closure_sha256"],
            "analysis_code_sha256":
                artifacts["chain"]["stages"]["analysis"]["code_sha256"],
            "objects": len(artifacts["chain"]["stages"]["objects"]),
        },
        "execution": {
            "exit_code": artifacts["execution"]["exit_code"],
            "stdout": artifacts["execution"]["stdout"],
            "host": artifacts["execution"]["host"],
            "beyond_guest": artifacts["execution"]["beyond_guest"],
            "sandbox": artifacts["execution"]["sandbox"],
        },
        "replicas": replicas,
        "negatives": negatives,
        "toolchains": {
            "basm_sha256": _sha256(basm),
            "ld_sha256": _sha256(Path(shutil.which("ld") or "/usr/bin/ld")),
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "lanes": {
            "host": "PASS",
            "bear_linker": "UNAVAILABLE",
            "sovereign": "UNAVAILABLE",
            "beyond_guest": "UNAVAILABLE",
        },
        "payload_execution": "reviewed-host-fixture-only",
    }


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--basm", type=Path,
                        default=Path(os.environ.get("BASM", "build/host/basm")))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        report = run_checkpoint(args.work, args.basm)
        if args.output:
            args.output.write_text(json.dumps(report, indent=2,
                                              sort_keys=True) + "\n")
        print(json.dumps(report, sort_keys=True))
        return 0 if report["status"] == "PASS" else 1
    except (ChainError, CapsuleError, OSError, ValueError, KeyError,
            TypeError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "FAIL", "reason": str(exc)}),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())