#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W31: integrated host interface/toolchain matrix.

Unavailable sovereign, BearLinker, AP and Beyond guest lanes are recorded, not
executed or counted as passes.  Ordinary assembly is also checked with an
empty environment and no usable PATH.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _command(label: str, argv: list[str], output: Path,
             env: dict[str, str] | None = None,
             required: bool = True, timeout: int = 180) -> dict[str, Any]:
    started = time.monotonic()
    try:
        result = subprocess.run(argv, cwd=ROOT, env=env,
                                capture_output=True, timeout=timeout)
        status = "PASS" if result.returncode == 0 else "FAIL"
        record = {
            "case": label,
            "argv": [str(item) for item in argv],
            "returncode": result.returncode,
            "status": status,
            "required": required,
            "seconds": round(time.monotonic() - started, 3),
            "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
            "stderr_sha256": hashlib.sha256(result.stderr).hexdigest(),
            "stdout_bytes": len(result.stdout),
            "stderr_bytes": len(result.stderr),
        }
        (output / (label + ".stdout")).write_bytes(result.stdout)
        (output / (label + ".stderr")).write_bytes(result.stderr)
    except subprocess.TimeoutExpired as exc:
        record = {
            "case": label,
            "argv": [str(item) for item in argv],
            "status": "FAIL",
            "required": required,
            "seconds": round(time.monotonic() - started, 3),
            "timeout": True,
            "stdout_bytes": len(exc.stdout or b""),
            "stderr_bytes": len(exc.stderr or b""),
        }
    except OSError as exc:
        record = {
            "case": label,
            "argv": [str(item) for item in argv],
            "status": "UNAVAILABLE" if not required else "FAIL",
            "required": required,
            "reason": str(exc),
            "seconds": round(time.monotonic() - started, 3),
        }
    return record


def run_matrix(output: Path, basm: Path, compat: Path,
               elftool: Path) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    py = Path(sys.executable)
    env = dict(os.environ, LC_ALL="C", SOURCE_DATE_EPOCH="0")
    env.pop("BASM_DDC_COMPILER_PATH", None)
    env.pop("BASM_DDC_COMPILER_HASH", None)
    host_env = dict(env, BASM=str(compat), ELFTOOL=str(elftool))
    public_env = dict(env, BASM=str(basm), ELFTOOL=str(elftool))
    rel8_basm = output / "rel8-basm"
    shutil.copy2(compat, rel8_basm)
    rel8_basm.chmod(0o755)
    rel8_env = dict(host_env, BASM=str(rel8_basm))
    cases = [
        _command("cli", [py, "tests/standalone/test_cli.py",
                         "--basm", basm, "--compat", compat], output, env),
        _command("inputs", [py, "tests/campaign/test_inputs.py",
                            "--basm", compat, "--profiles",
                            "public,beyond,compatibility", "--json-out",
                            output / "inputs.json"], output, env),
        _command("batch", [py, "tests/campaign/test_batch.py",
                           "--basm", compat], output, env),
        _command("profile", [py, "tests/campaign/test_profile.py",
                             "--basm", compat], output, env),
        _command("generation-version", [
            py, "tests/campaign/test_generation_version.py", "--basm", compat
        ], output, env),
        _command("review-regressions", [
            py, "tests/campaign/test_review_regressions.py", "--basm", basm,
            "--json", output / "review.json"
        ], output, env),
        _command("contracts", [py, "tests/campaign/test_contracts.py"],
                 output, dict(env, BASM_CANDIDATE=str(basm))),
        _command("rel8-cache", ["sh", "tests/rel8_escrow_test.sh"],
                 output, rel8_env),
        _command("elftool-attest", ["sh", "tests/elftool_attest_test.sh"],
                 output, host_env),
        _command("elftool-diff", ["sh", "tests/elftool_diff_test.sh"],
                 output, host_env),
        _command("exec-proof", [py, "tests/campaign/test_exec_proof.py",
                                "--basm", compat], output, env),
        _command("trust", [py, "tests/campaign/test_trust.py",
                           "--basm", compat, "--elftool", elftool,
                           "--json", output / "trust.json",
                           "--work-dir", output / "trust-cases"],
                 output, env),
        _command("intent-encoding", ["sh", "tests/intent_encoding_test.sh"],
                 output, host_env),
        _command("intent-trace", ["sh", "tests/intent_trace_test.sh"],
                 output, public_env),
        _command("intent-cfg", ["sh", "tests/intent_cfg_test.sh"],
                 output, public_env),
    ]

    plain = output / "plain.bin"
    no_tools = _command("no-auxiliary-tools", [
        "/usr/bin/env", "-i", "PATH=/nonexistent", "SOURCE_DATE_EPOCH=0",
        str(compat), "-f", "bin", "-o", str(plain),
        str(ROOT / "examples/bytes.basm"),
    ], output, None)
    if no_tools["status"] == "PASS":
        expected = b"BASM\x01\0\0\0"
        no_tools["bytes_preserved"] = plain.is_file() \
            and plain.read_bytes() == expected
        if not no_tools["bytes_preserved"]:
            no_tools["status"] = "FAIL"
    cases.append(no_tools)

    lanes = {
        "host": "PASS" if all(
            case["status"] == "PASS" for case in cases if case["required"]
        ) else "FAIL",
        "sovereign": "UNAVAILABLE",
        "bear_linker": "UNAVAILABLE",
        "beyond_guest": "UNAVAILABLE",
        "ap_lab": "UNAVAILABLE",
    }
    status = "PASS" if lanes["host"] == "PASS" else "FAIL"
    report = {
        "schema": "basm-integration-matrix-v1",
        "status": status,
        "platform": platform.platform(),
        "binaries": {
            "basm": _sha256(basm),
            "basm_compat": _sha256(compat),
            "elftool": _sha256(elftool),
        },
        "cases": cases,
        "lanes": lanes,
        "unavailable_reason": (
            "Bear, BearLinker, sovereign toolchain, AP and Beyond guest "
            "corpus/binaries are absent or not qualified in this workspace"
        ),
    }
    (output / "matrix.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--basm", required=True, type=Path)
    parser.add_argument("--compat", required=True, type=Path)
    parser.add_argument("--elftool", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    report = run_matrix(args.output.resolve(), args.basm.resolve(),
                        args.compat.resolve(), args.elftool.resolve())
    print(json.dumps({
        "schema": report["schema"],
        "status": report["status"],
        "cases": len(report["cases"]),
        "host": report["lanes"]["host"],
        "unavailable": [name for name, state in report["lanes"].items()
                        if state == "UNAVAILABLE"],
    }, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())