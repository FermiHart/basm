#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W40: final integrated local candidate checkpoint."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

from chain_checkpoint import run_checkpoint as run_chain_checkpoint
from product_flow import run_flow
from qualify_candidate import _source_identity, _sha256
from review_candidate import run_review
from qualify_candidate import run_qualification

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "basm-integrated-candidate-v1"


def _wave_audit() -> dict[str, Any]:
    roadmap = json.loads((ROOT / ".github/basm-roadmap.json").read_text())
    distribution = os.environ.get("BASM_PACKAGE_REPRO") == "1"
    waves = {item["id"]: item for item in roadmap["waves"]}
    records = []
    gaps = []
    for index in range(1, 40):
        wave = f"W{index:02d}"
        directory = ROOT / "docs" / "waves" / wave.lower()
        acceptance = directory / "ACCEPTANCE.md"
        evidence = directory / "evidence"
        files = sorted(path.name for path in evidence.glob("*")) \
            if evidence.is_dir() else []
        status = waves.get(wave, {}).get("status")
        record = {
            "wave": wave,
            "status": status,
            "acceptance": acceptance.is_file(),
            "evidence_files": len(files),
        }
        records.append(record)
        if status != "ACCEPTED" or not acceptance.is_file() \
                or (not files and not distribution):
            gaps.append(record)
    return {
        "accepted": sum(1 for item in records if item["status"] == "ACCEPTED"),
        "evidence_mode": "source-package-contracts" if distribution else "full",
        "waves": records,
        "gaps": gaps,
    }


def _ordinary_assembly(output: Path, basm: Path) -> dict[str, Any]:
    target = output / "bytes.bin"
    env = {"PATH": "/nonexistent", "SOURCE_DATE_EPOCH": "0"}
    result = subprocess.run([
        "/usr/bin/env", "-i", "PATH=/nonexistent", "SOURCE_DATE_EPOCH=0",
        str(basm), "-f", "bin", "-o", str(target),
        str(ROOT / "examples/bytes.basm"),
    ], cwd=output, env=env, capture_output=True, timeout=30)
    expected = b"BASM\x01\0\0\0"
    if result.returncode != 0 or not target.is_file() \
            or target.read_bytes() != expected:
        raise ValueError("ordinary assembly failed without auxiliary tools")
    return {
        "status": "PASS",
        "bytes_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        "auxiliary_dependency": False,
        "path": "env -i PATH=/nonexistent",
    }


def run_final_checkpoint(output: Path, basm: Path, compat: Path,
                         elftool: Path, full: bool = False) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    waves = _wave_audit()
    if waves["gaps"]:
        raise ValueError("wave evidence is incomplete")
    product = run_flow(output / "product", basm)
    chain = run_chain_checkpoint(output / "chain", basm)
    ordinary = _ordinary_assembly(output, basm)
    source = _source_identity()
    gate = None
    qualification = None
    review = None
    if full:
        env = dict(os.environ, LC_ALL="C", SOURCE_DATE_EPOCH="0")
        gate_path = output / "gate-checks.json"
        result = subprocess.run([
            sys.executable, "tools/check_standalone.py",
            "--basm", str(basm), "--compat", str(compat),
            "--elftool", str(elftool), "--output", str(gate_path),
        ], cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
        (output / "gate.stdout").write_text(result.stdout)
        (output / "gate.stderr").write_text(result.stderr)
        if result.returncode != 0 or not gate_path.is_file():
            raise ValueError("integrated gate failed")
        gate = json.loads(gate_path.read_text())
        if gate.get("status") != "PASS":
            raise ValueError("integrated gate did not pass")
        qualification = run_qualification(
            output / "qualification", basm, compat, elftool,
            include_gate=False)
        if qualification["status"] != "PASS":
            raise ValueError("qualification did not pass")
        review = run_review(output / "review", basm, compat, elftool,
                            include_gate=False)
        if review["status"] != "PASS":
            raise ValueError("independent review did not pass")

    report = {
        "schema": SCHEMA,
        "status": "PASS",
        "revision": source,
        "binaries": {
            "basm": _sha256(basm),
            "basm_compat": _sha256(compat),
            "elftool": _sha256(elftool),
        },
        "waves": waves,
        "ordinary_assembly": ordinary,
        "product": {
            "status": product["status"],
            "package_digest": product["package_digest"],
            "archive_sha256": product["archive_sha256"],
            "decision_digest": product["decision_digest"],
            "receipt_valid": product["receipt_valid"],
        },
        "chain": {
            "status": chain["status"],
            "decision_digest": chain["chain"]["decision_digest"],
            "capsule_digest": chain["chain"]["capsule_digest"],
            "executable_sha256": chain["chain"]["executable_sha256"],
            "analysis_code_sha256": chain["chain"]["analysis_code_sha256"],
            "replicas_equal": chain["replicas"][0] == chain["replicas"][1],
            "negatives": len(chain["negatives"]),
            "execution": chain["execution"],
        },
        "gate": {
            "status": gate["status"] if gate else "NOT_RUN",
            "passed": gate.get("passed") if gate else None,
            "failed": gate.get("failed") if gate else None,
            "sha256": _sha256(output / "gate-checks.json") if gate else None,
        },
        "qualification": {
            "status": qualification["status"] if qualification else "NOT_RUN",
            "sanitizer": qualification["sanitizer"]["status"]
            if qualification else "NOT_RUN",
            "legacy_optional": len(qualification["legacy_optional"])
            if qualification else 0,
        },
        "review": {
            "status": review["status"] if review else "NOT_RUN",
            "verdict": review["verdict"] if review else "NOT_RUN",
            "blocking": len(review["blocking_defects"]) if review else None,
        },
        "lanes": {
            "host": "PASS",
            "sovereign": "UNAVAILABLE",
            "bear_linker": "UNAVAILABLE",
            "beyond_guest": "UNAVAILABLE",
            "ap_lab": "UNAVAILABLE",
        },
        "limitations": [
            "sovereign, BearLinker, Beyond/guest and AP/lab are unavailable",
            "LeakSanitizer was not run (detect_leaks=0)",
            "legacy optional parity failures remain documented in W38",
            "host memfd execution is a reviewed fixture only; sandbox:none",
            "source packages exclude raw wave evidence",
            "remote publication remains paused",
        ],
        "payload_execution": "reviewed-host-fixtures-only",
        "remote_publication": False,
    }
    (output / "final-candidate.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--basm", required=True, type=Path)
    parser.add_argument("--compat", required=True, type=Path)
    parser.add_argument("--elftool", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args(argv)
    report = run_final_checkpoint(args.output.resolve(), args.basm.resolve(),
                                  args.compat.resolve(), args.elftool.resolve(),
                                  full=args.full)
    print(json.dumps({
        "schema": report["schema"],
        "status": report["status"],
        "waves": report["waves"]["accepted"],
        "gate": report["gate"]["status"],
        "review": report["review"]["status"],
    }, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())