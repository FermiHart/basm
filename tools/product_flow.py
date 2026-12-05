#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W20: reproducible local producer -> consumer evidence/admission flow.

This is an optional demonstration.  It never executes the assembled payload.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

from portable_closure import build_package, canonical_json_bytes
from portable_policy import (
    create_receipt,
    evaluate_policy,
    load_anchors,
    verify_receipt,
)
from portable_transport import TransportError, pack_package, unpack_package
from portable_verify import (
    VerifyError,
    ed25519_public_key,
    sign_package,
    verify_package,
)


def _write_json(path: Path, value: Any) -> None:
    path.write_bytes(canonical_json_bytes(value))


def run_flow(work: Path, basm: Path) -> dict[str, Any]:
    """Build, transport, verify and admit one synthetic local package."""
    work = work.resolve()
    if work.exists() and any(work.iterdir()):
        raise ValueError("product flow work directory must be empty")
    producer = work / "producer"
    consumer = work / "consumer"
    transport = work / "transport"
    producer.mkdir(parents=True)
    consumer.mkdir()
    transport.mkdir()

    src = producer / "src"
    inc = producer / "include"
    src.mkdir()
    inc.mkdir()
    (inc / "value.inc").write_text("db VALUE\n")
    source = src / "main.basm"
    source.write_text('%include "value.inc"\nsection .data\ndb 7\n')

    producer_seed = bytes(range(32))
    admission_seed = bytes(range(32, 64))
    producer_seed_path = producer / "producer.seed"
    producer_seed_path.write_bytes(producer_seed)
    producer_public = ed25519_public_key(producer_seed)
    admission_public = ed25519_public_key(admission_seed)
    producer_public_path = producer / "producer.pub"
    producer_public_path.write_bytes(producer_public)

    proof = producer / "object.basmproof"
    obj = producer / "object.o"
    subprocess.run([
        str(basm), "--target-profile", "public", "-D", "VALUE=7",
        "-I", str(inc), "-f", "elf64", "-o", str(obj),
        "--emit-attestation-v4", str(proof), "--sign", str(producer_seed_path),
        str(source),
    ], check=True, capture_output=True, timeout=30)
    config = {
        "schema": "basm-configuration-v1",
        "policy": "basm-profile-v1",
        "profile": "public",
        "format": "elf64",
        "exec_mode": 0,
        "exec_pubkey": "00" * 32,
        "include_paths": [str(inc)],
        "defines": [{"name": "VALUE", "value": "7"}],
    }
    config_path = producer / "configuration.json"
    config_path.write_text(json.dumps(config))
    package = producer / "evidence"
    build_package(proof, obj, config_path, basm, package, producer)
    sign_package(package, "producer", producer_seed_path)

    archive = transport / "evidence.tar.gz"
    packed = pack_package(package, archive, producer_public, "producer")

    # The consumer receives only the archive, its checksum and its own trust
    # choices.  It does not read the producer's package directory.
    delivered = consumer / "evidence [offline]"
    unpacked = unpack_package(archive, delivered, producer_public, "producer")
    anchors = {
        "schema": "basm-trust-anchors-v1",
        "version": 1,
        "keys": [
            {
                "role": "producer",
                "key_id": hashlib.sha256(producer_public).hexdigest(),
                "public_key": producer_public.hex(),
                "status": "active",
            },
            {
                "role": "admission",
                "key_id": hashlib.sha256(admission_public).hexdigest(),
                "public_key": admission_public.hex(),
                "status": "active",
            },
        ],
        "tools": [{
            "id": "basm",
            "sha256": hashlib.sha256(basm.read_bytes()).hexdigest(),
            "version": "0.1.0-dev.1",
            "status": "active",
        }],
        "contracts": [],
        "targets": [],
        "checkers": [],
    }
    anchors_path = consumer / "anchors.json"
    _write_json(anchors_path, anchors)
    policy = {
        "schema": "basm-admission-policy-v1",
        "version": 1,
        "name": "consumer-admission",
        "composition": "all",
        "requirements": {
            "portable_version": 1,
            "attestation_version": 4,
            "signatures": [{"role": "producer"}],
            "tools": ["basm"],
            "contracts": [],
            "targets": [],
            "checkers": [],
            "analyses": [],
            "allow_unlisted_members": False,
        },
    }
    policy_path = consumer / "policy.json"
    _write_json(policy_path, policy)
    loaded_anchors = load_anchors(anchors_path)
    decision = evaluate_policy(policy, loaded_anchors, delivered)
    if decision["decision"] != "admit":
        raise VerifyError("consumer policy refused: " + "; ".join(decision["reasons"]))
    _write_json(consumer / "decision.json", decision)

    receipt = create_receipt(decision, delivered, loaded_anchors, policy,
                             admission_seed)
    receipt_path = consumer / "receipt.json"
    _write_json(receipt_path, receipt)
    receipt_result = verify_receipt(
        receipt, loaded_anchors,
        expected_policy_digest=decision["policy"]["digest"],
        expected_anchor_digest=decision["anchors_digest"],
        expected_package_digest=decision["package_digest"],
        expected_role="admission")

    wrong_role = copy.deepcopy(policy)
    wrong_role["requirements"]["signatures"] = [{"role": "auditor"}]
    refused = evaluate_policy(wrong_role, loaded_anchors, delivered)
    if refused["decision"] != "reject":
        raise VerifyError("wrong-role policy was not refused")

    tampered = consumer / "tampered-package"
    shutil.copytree(delivered, tampered)
    manifest = json.loads((tampered / "manifest.json").read_text())
    member = next(item for item in manifest["members"] if item["id"] == "object")
    with (tampered / member["path"]).open("ab") as stream:
        stream.write(b"tampered")
    if evaluate_policy(policy, loaded_anchors, tampered)["decision"] != "reject":
        raise VerifyError("tampered package was not refused")

    bad_transport = transport / "tampered"
    bad_transport.mkdir()
    bad_archive = bad_transport / archive.name
    bad_archive.write_bytes(archive.read_bytes() + b"tampered")
    shutil.copy2(archive.with_name(archive.name + ".sha256"),
                 bad_transport / (archive.name + ".sha256"))
    try:
        unpack_package(bad_archive, consumer / "must-not-exist",
                       producer_public, "producer")
        transport_refused = False
    except TransportError:
        transport_refused = True
    if not transport_refused:
        raise VerifyError("tampered transport was not refused")

    checks = {
        "transport_roundtrip": unpacked["package_digest"] == packed["package_digest"],
        "offline_integrity": verify_package(delivered, producer_public, "producer")["decision"] == "admit",
        "consumer_policy": decision["decision"] == "admit",
        "receipt_authorized": receipt_result["authorized"],
        "receipt_does_not_revalidate": not receipt_result["admission_revalidated"],
        "wrong_role_refused": refused["decision"] == "reject",
        "tampered_package_refused": True,
        "tampered_transport_refused": transport_refused,
    }
    return {
        "schema": "basm-first-product-flow-v1",
        "status": "PASS" if all(checks.values()) else "FAIL",
        "package_digest": unpacked["package_digest"],
        "archive_sha256": packed["sha256"],
        "decision": decision["decision"],
        "decision_digest": decision["decision_digest"],
        "receipt_valid": receipt_result["receipt_valid"],
        "admission_revalidated": False,
        "checks": checks,
        "negative_cases": {
            "wrong-role": "reject",
            "tampered-package": "reject",
            "tampered-transport": "reject",
        },
        "payload_execution": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--basm", type=Path,
                        default=Path(os.environ.get("BASM", "build/host/basm")))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        report = run_flow(args.work, args.basm)
        encoded = json.dumps(report, sort_keys=True)
        if args.output:
            args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(encoded)
        return 0 if report["status"] == "PASS" else 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "FAIL", "reason": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())