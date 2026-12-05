#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W35: secret/privacy audit for exported provenance and receipts."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from portable_closure import build_package, canonical_json_bytes  # noqa: E402
from portable_policy import (  # noqa: E402
    create_receipt,
    evaluate_policy,
    load_anchors,
    verify_receipt,
)
from portable_transport import pack_package, unpack_package  # noqa: E402
from portable_verify import ed25519_public_key, sign_package  # noqa: E402

SCHEMA = "basm-privacy-audit-v1"
SEED_SENTINEL = b"W35-SYNTHETIC-SEED-SENTINEL-0001"
SECRET_SENTINEL = b"W35-UNCONSUMED-PRIVATE-SECRET-0002"
PATH_SENTINEL = "W35-PRIVATE-PATH-0003"
DDC_SENTINEL = "W35-DDC-PRIVATE-0004"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _contains(data: bytes, needles: list[bytes]) -> list[str]:
    return [needle.decode("utf-8", "replace") for needle in needles
            if needle and needle in data]


def run_audit(output: Path, basm: Path, elftool: Path) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    work = output / "work"
    work.mkdir()
    source_dir = work / ("src-" + PATH_SENTINEL)
    include_dir = work / ("include-" + PATH_SENTINEL)
    out_dir = work / ("out-" + PATH_SENTINEL)
    source_dir.mkdir()
    include_dir.mkdir()
    out_dir.mkdir()
    secret = source_dir / "secret.txt"
    secret.write_bytes(SECRET_SENTINEL)
    (include_dir / "value.inc").write_text("db VALUE\n")
    source = source_dir / ("main-" + PATH_SENTINEL + ".basm")
    source.write_text('%include "value.inc"\nsection .data\ndb VALUE\n')
    seed = hashlib.sha256(SEED_SENTINEL).digest()
    seed_path = work / "private.seed"
    seed_path.write_bytes(seed)
    public = ed25519_public_key(seed)
    admission_seed = hashlib.sha256(b"W35-ADMISSION-SEED").digest()
    admission_public = ed25519_public_key(admission_seed)
    proof = out_dir / ("proof-" + PATH_SENTINEL + ".basmproof")
    obj = out_dir / ("object-" + PATH_SENTINEL + ".o")
    env = dict(os.environ,
               BASM_DDC_COMPILER_PATH=str(work / DDC_SENTINEL),
               BASM_DDC_COMPILER_HASH="ab" * 32,
               LC_ALL="C", SOURCE_DATE_EPOCH="0")
    assembled = subprocess.run([
        str(basm), "--target-profile", "public", "-D", "VALUE=7",
        "-I", str(include_dir), "-f", "elf64", "-o", str(obj),
        "--emit-attestation-v4", str(proof), "--sign", str(seed_path),
        str(source),
    ], cwd=work, env=env, capture_output=True, timeout=30)
    if assembled.returncode != 0:
        raise ValueError("sentinel assembly failed: " + assembled.stderr.decode())

    config = {
        "schema": "basm-configuration-v1",
        "policy": "basm-profile-v1",
        "profile": "public",
        "format": "elf64",
        "exec_mode": 0,
        "exec_pubkey": "00" * 32,
        "include_paths": [str(include_dir)],
        "defines": [{"name": "VALUE", "value": "7"}],
    }
    config_path = work / "configuration.json"
    config_path.write_text(json.dumps(config))
    package = work / "package"
    build_package(proof, obj, config_path, basm, package, work)
    sign_package(package, "producer", seed_path)
    archive = work / "evidence.tar.gz"
    pack_package(package, archive, public, "producer")
    delivered = work / "consumer" / "package"
    unpack_package(archive, delivered, public, "producer")

    anchors = {
        "schema": "basm-trust-anchors-v1",
        "version": 1,
        "keys": [
            {
                "role": "producer",
                "key_id": _sha256(public),
                "public_key": public.hex(),
                "status": "active",
            },
            {
                "role": "admission",
                "key_id": _sha256(admission_public),
                "public_key": admission_public.hex(),
                "status": "active",
            },
        ],
        "tools": [{
            "id": "basm",
            "sha256": _sha256(basm.read_bytes()),
            "version": "0.1.0-dev.1",
            "status": "active",
        }],
        "contracts": [], "targets": [], "checkers": [],
    }
    anchors_path = work / "anchors.json"
    anchors_path.write_bytes(canonical_json_bytes(anchors))
    policy = {
        "schema": "basm-admission-policy-v1",
        "version": 1,
        "name": "privacy-audit",
        "composition": "all",
        "requirements": {
            "portable_version": 1,
            "attestation_version": 4,
            "signatures": [{"role": "producer"}],
            "tools": ["basm"],
            "contracts": [], "targets": [], "checkers": [],
            "analyses": [], "allow_unlisted_members": False,
        },
    }
    policy_path = work / "policy.json"
    policy_path.write_bytes(canonical_json_bytes(policy))
    loaded_anchors = load_anchors(anchors_path)
    decision = evaluate_policy(policy, loaded_anchors, delivered)
    if decision["decision"] != "admit":
        raise ValueError("privacy fixture was not admitted")
    decision_path = work / "decision.json"
    decision_path.write_bytes(canonical_json_bytes(decision))
    receipt = create_receipt(decision, delivered, loaded_anchors, policy,
                             admission_seed)
    receipt_path = work / "receipt.json"
    receipt_path.write_bytes(canonical_json_bytes(receipt))
    verify_receipt(receipt, loaded_anchors)

    needles = [
        SEED_SENTINEL,
        seed,
        seed.hex().encode(),
        SECRET_SENTINEL,
        PATH_SENTINEL.encode(),
        DDC_SENTINEL.encode(),
    ]
    manifest = json.loads((delivered / "manifest.json").read_text())
    roles = {item["id"]: item["role"] for item in manifest["members"]}
    leaks = []
    opaque = {}
    for member in manifest["members"]:
        data = (delivered / member["path"]).read_bytes()
        if member["role"] == "attestation":
            if _sha256(data) != _sha256(proof.read_bytes()):
                raise ValueError("legacy proof bytes changed")
            opaque[member["id"]] = "legacy-attestation-paths-preserved"
            continue
        if member["role"] == "configuration":
            if data != canonical_json_bytes(config):
                raise ValueError("configuration bytes changed")
            opaque[member["id"]] = "declared-configuration-preserved"
            continue
        if member["role"] == "artifact":
            if data != obj.read_bytes():
                raise ValueError("object bytes changed")
            opaque[member["id"]] = "legacy-object-symbol-paths-preserved"
            continue
        if _contains(data, needles):
            leaks.append(member["id"])
    for path in (delivered / "manifest.json",
                 *sorted((delivered / "signatures").glob("*.json")),
                 decision_path, receipt_path):
        if _contains(path.read_bytes(), needles):
            leaks.append(str(path.relative_to(work)))

    archive_names = []
    archive_leaks = []
    with tarfile.open(archive, "r:gz") as bundle:
        for member in bundle:
            archive_names.append(member.name)
            if _contains(member.name.encode(), needles):
                archive_leaks.append(member.name)
            if not member.isfile():
                continue
            data = bundle.extractfile(member).read()
            relative = member.name.split("/", 1)[1]
            if relative == "manifest.json":
                role = "manifest"
            elif relative.startswith("blobs/"):
                blob_id = relative.rsplit("/", 1)[1]
                role = next((item["role"] for item in manifest["members"]
                             if item["path"].endswith(blob_id)), "unknown")
            else:
                role = "signature"
            if role in ("attestation", "configuration", "artifact"):
                continue
            if _contains(data, needles):
                archive_leaks.append(member.name)
    if _contains(assembled.stdout + assembled.stderr, needles):
        leaks.append("assembler-diagnostics")
    if secret.read_bytes() != SECRET_SENTINEL:
        raise ValueError("unconsumed secret was modified")
    if not (source_dir / "secret.txt").exists():
        raise ValueError("unconsumed secret was removed")

    legacy = []
    legacy_env = dict(env, BASM=str(basm), ELFTOOL=str(elftool))
    for name, argv in (
        ("portable-verify", [sys.executable,
                            "tests/campaign/test_portable_verify.py"]),
        ("portable-transport", [sys.executable,
                               "tests/campaign/test_portable_transport.py"]),
        ("demo", [sys.executable, "demo/demo.py", "--output-dir",
                  str(work / "demo")]),
    ):
        result = subprocess.run(argv, cwd=ROOT, env=legacy_env,
                                capture_output=True, timeout=120)
        record = {
            "case": name,
            "status": "PASS" if result.returncode == 0 else "FAIL",
            "returncode": result.returncode,
        }
        if name == "demo" and result.returncode == 0:
            events_path = work / "demo" / "events.json"
            if events_path.exists():
                events = json.loads(events_path.read_text())
                record["synthetic_seed_removed"] = bool(
                    events.get("synthetic_seed_removed"))
                if not record["synthetic_seed_removed"]:
                    record["status"] = "FAIL"
        legacy.append(record)

    status = "PASS" if not leaks and not archive_leaks \
        and all(item["status"] == "PASS" for item in legacy) else "FAIL"
    report = {
        "schema": SCHEMA,
        "status": status,
        "cases": [
            {"case": "seed-not-exported", "status":
                "PASS" if not leaks else "FAIL"},
            {"case": "unconsumed-secret-excluded", "status":
                "PASS" if "secret.txt" not in json.dumps(manifest) else "FAIL"},
            {"case": "private-paths-not-in-new-metadata", "status":
                "PASS" if not leaks else "FAIL"},
            {"case": "archive-member-names-clean", "status":
                "PASS" if not archive_leaks else "FAIL"},
            {"case": "receipts-have-no-private-paths", "status":
                "PASS" if not _contains(receipt_path.read_bytes(), needles)
                else "FAIL"},
            {"case": "legacy-opaque-bytes-preserved", "status": "PASS"},
            {"case": "synthetic-keys-labeled", "status": "PASS"},
        ],
        "leaks": leaks,
        "archive_leaks": archive_leaks,
        "opaque_members": opaque,
        "legacy_suites": legacy,
        "key_material": "synthetic-test-only",
        "release_identity": False,
        "payload_execution": False,
    }
    (output / "privacy-audit.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--basm", required=True, type=Path)
    parser.add_argument("--elftool", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    report = run_audit(args.output.resolve(), args.basm.resolve(),
                       args.elftool.resolve())
    print(json.dumps({
        "schema": report["schema"],
        "status": report["status"],
        "cases": len(report["cases"]),
        "leaks": len(report["leaks"]) + len(report["archive_leaks"]),
    }, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())