#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W10: reproduce the B1 portable-evidence checkpoint end to end."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from portable_closure import build_package
from portable_transport import pack_package, unpack_package
from portable_verify import ed25519_public_key, sign_package, verify_package

ROOT = Path(__file__).resolve().parents[1]


def make_producer(base: Path, name: str, basm: Path):
    root = base / name
    (root / "src").mkdir(parents=True)
    (root / "inc").mkdir()
    (root / "src" / "main.basm").write_text(
        '%include "inc.inc"\nsection .data\nincbin "blob.bin"\ndb VALUE\n')
    (root / "inc" / "inc.inc").write_text("db 1\n")
    (root / "inc" / "blob.bin").write_bytes(b"PAYLOAD")
    subprocess.run([
        str(basm), "--target-profile", "public", "-D", "VALUE=7",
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
                  basm, root / "pkg", root)
    return root


def legacy_compatibility(base: Path, compat: Path, elftool: Path):
    results = {}
    source = base / "legacy.basm"
    source.write_text("section .text\nret\n")
    for version, extra in (("v2", []), ("v3", ["--target-profile", "public"])):
        proof = base / f"legacy-{version}.proof"
        obj = base / f"legacy-{version}.o"
        subprocess.run([
            str(compat), *extra, "-f", "elf64", "-o", str(obj),
            "--emit-attestation", str(proof), str(source),
        ], check=True, capture_output=True, timeout=30)
        before = hashlib.sha256(proof.read_bytes()).hexdigest()
        subprocess.run([str(compat), "--verify-attestation", str(proof)],
                       check=True, capture_output=True, timeout=30)
        subprocess.run([str(elftool), "attest", "--tool", str(compat), str(proof)],
                       check=True, capture_output=True, timeout=30)
        after = hashlib.sha256(proof.read_bytes()).hexdigest()
        results[version] = {"sha256": before, "unchanged": before == after,
                            "basm_verify": "PASS", "elftool_verify": "PASS"}
    return results


def run_checkpoint(output: Path | None = None) -> dict:
    basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
    compat = Path(os.environ.get("BASM_COMPAT", ROOT / "build/host/basm-compat"))
    elftool = Path(os.environ.get("ELFTOOL", ROOT / "build/host/elftool"))
    with tempfile.TemporaryDirectory(prefix="basm-w10-checkpoint-") as temporary:
        base = Path(temporary)
        seed = bytes(range(32))
        seed_path = base / "synthetic-test-seed"
        seed_path.write_bytes(seed)
        public = ed25519_public_key(seed)

        producer_a = make_producer(base, "producer-a", basm)
        producer_b = make_producer(base, "producer-b", basm)
        sign_package(producer_a / "pkg", "producer", seed_path)
        sign_package(producer_b / "pkg", "producer", seed_path)
        packed_a = pack_package(producer_a / "pkg", base / "a.tar.gz", public, "producer")
        packed_b = pack_package(producer_b / "pkg", base / "b.tar.gz", public, "producer")
        archive_a = Path(packed_a["archive"]).read_bytes()
        archive_b = Path(packed_b["archive"]).read_bytes()
        reproducible = archive_a == archive_b

        consumer = base / "consumer [offline] \u00e7"
        unpacked = unpack_package(Path(packed_a["archive"]), consumer, public, "producer")
        verified = verify_package(consumer, public, "producer")
        legacy = legacy_compatibility(base, compat, elftool)

        env = dict(os.environ)
        env["BASM"] = str(basm)
        env["BASM_COMPAT"] = str(compat)
        env["ELFTOOL"] = str(elftool)
        env["PORTABLE_NEGATIVE_REPORT"] = str(base / "negative.json")
        negative = subprocess.run([
            sys.executable, str(ROOT / "tests/campaign/test_portable_negative.py"),
        ], cwd=ROOT, env=env, capture_output=True, text=True, timeout=180)
        negative_report = json.loads((base / "negative.json").read_text())

        checks = {
            "reproducible_archives": archive_a == archive_b,
            "offline_admit": verified["decision"] == "admit",
            "signature_authorized": bool(verified["signatures"]
                                         and verified["signatures"][0]["authorized"]),
            "legacy_unchanged": all(item["unchanged"] for item in legacy.values()),
            "negative_corpus": negative.returncode == 0
                               and negative_report["status"] == "PASS",
        }
        report = {
            "schema": "basm-portable-checkpoint-v1",
            "wave": "W10",
            "status": "PASS" if all(checks.values()) else "FAIL",
            "checks": checks,
            "package_digest": verified.get("package_digest"),
            "archive_sha256": packed_a["sha256"],
            "reproducible": reproducible,
            "verification": verified,
            "legacy": legacy,
            "negative": negative_report,
            "limitations": [
                "Sovereign and Beyond lanes remain unavailable in this workspace.",
                "expanded_sha256 is recorded, not rederived.",
                "Analysis is not executed by the W06 verifier.",
                "Optional legacy parity failures from W01 remain triaged, not hidden.",
                "No push, tag, release, or remote publication was performed.",
            ],
        }
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = run_checkpoint(args.output)
    print(json.dumps({"status": report["status"],
                      "package_digest": report["package_digest"],
                      "archive_sha256": report["archive_sha256"]},
                     sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
