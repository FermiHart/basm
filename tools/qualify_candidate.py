#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W38: integrated candidate qualification with independent and sanitizer gates."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "basm-candidate-qualification-v1"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _source_identity() -> dict[str, Any]:
    try:
        names = subprocess.check_output(
            ["git", "-C", str(ROOT), "ls-files", "-z"],
            stderr=subprocess.DEVNULL)
        entries = [(raw.decode("utf-8"), ROOT / raw.decode("utf-8"))
                   for raw in names.split(b"\0") if raw]
        commit = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            text=True, stderr=subprocess.DEVNULL).strip()
        dirty = subprocess.check_output(
            ["git", "-C", str(ROOT), "status", "--porcelain"],
            text=True, stderr=subprocess.DEVNULL)
        mode = "git"
        worktree_dirty = bool(dirty)
    except (subprocess.CalledProcessError, OSError):
        entries = []
        for path in ROOT.rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            relative = path.relative_to(ROOT)
            if any(part in (".git", "build", "dist", "__pycache__",
                            "node_modules") for part in relative.parts):
                continue
            entries.append((relative.as_posix(), path))
        commit = None
        mode = "filesystem"
        worktree_dirty = False
    digest = hashlib.sha256()
    count = 0
    for name, path in sorted(entries):
        if not path.is_file() or path.is_symlink():
            continue
        data = path.read_bytes()
        digest.update(name.encode() + b"\0" + str(len(data)).encode()
                      + b"\0" + data)
        count += 1
    return {
        "commit": commit,
        "worktree_dirty": worktree_dirty,
        "source_mode": mode,
        "source_files": count,
        "source_digest": digest.hexdigest(),
    }


def _run(output: Path, name: str, argv: list[str],
         env: dict[str, str], required: bool = True,
         timeout: int = 300) -> dict[str, Any]:
    started = time.monotonic()
    try:
        result = subprocess.run(argv, cwd=ROOT, env=env,
                                capture_output=True, timeout=timeout)
        status = "PASS" if result.returncode == 0 else "FAIL"
        record = {
            "case": name,
            "status": status,
            "required": required,
            "returncode": result.returncode,
            "duration_ms": round((time.monotonic() - started) * 1000, 3),
            "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
            "stderr_sha256": hashlib.sha256(result.stderr).hexdigest(),
            "sanitizer_diagnostic": any(
                marker in result.stderr for marker in (
                    b"AddressSanitizer", b"UndefinedBehaviorSanitizer",
                    b"LeakSanitizer", b"runtime error:")),
        }
        (output / (name + ".stdout")).write_bytes(result.stdout)
        (output / (name + ".stderr")).write_bytes(result.stderr)
    except subprocess.TimeoutExpired as exc:
        record = {
            "case": name,
            "status": "FAIL",
            "required": required,
            "timeout": True,
            "duration_ms": round((time.monotonic() - started) * 1000, 3),
            "stdout_sha256": hashlib.sha256(exc.stdout or b"").hexdigest(),
            "stderr_sha256": hashlib.sha256(exc.stderr or b"").hexdigest(),
        }
    return record


def _compile_sanitizer(work: Path, env: dict[str, str]) -> Path:
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        raise RuntimeError("host compiler unavailable")
    binary = work / "basm-sanitize"
    command = [
        cc, "-O1", "-g", "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer", "-Wno-misleading-indentation",
        "-Wno-stringop-truncation", "-Wno-format-truncation",
        "-I", str(ROOT), str(ROOT / "basm.c"), str(ROOT / "sign.c"),
        str(ROOT / "crypto/ed25519.c"), "-o", str(binary),
    ]
    subprocess.run(command, cwd=ROOT, env=env, check=True,
                   capture_output=True, timeout=180)
    return binary


def run_qualification(output: Path, basm: Path, compat: Path,
                      elftool: Path, include_gate: bool = True) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    work = output / "work"
    work.mkdir(exist_ok=True)
    source = _source_identity()
    binaries = {
        "basm": _sha256(basm),
        "basm_compat": _sha256(compat),
        "elftool": _sha256(elftool),
    }
    env = dict(os.environ, LC_ALL="C", SOURCE_DATE_EPOCH="0")
    py = sys.executable
    cases = []
    gate = None
    if include_gate:
        gate = _run(output, "standalone-gate", [
            py, "tools/check_standalone.py", "--basm", str(basm),
            "--compat", str(compat), "--elftool", str(elftool),
            "--output", str(work / "checks.json"),
        ], env, timeout=900)
        gate_report = None
        if (work / "checks.json").is_file():
            gate_report = json.loads((work / "checks.json").read_text())
        gate["gate_status"] = gate_report.get("status") if gate_report else None
        gate["passed"] = gate_report.get("passed") if gate_report else None
        gate["failed"] = gate_report.get("failed") if gate_report else None
        if gate["status"] != "PASS" or not gate_report \
                or gate_report.get("status") != "PASS":
            gate["status"] = "FAIL"
        cases.append(gate)

    extra_env = dict(env, BASM_CANDIDATE=str(basm))
    cases.append(_run(output, "contracts", [
        py, "tests/campaign/test_contracts.py"
    ], extra_env, timeout=300))
    cases.append(_run(output, "elftool-native", [
        py, "tests/campaign/test_elf.py", "--binary", str(elftool),
        "--no-sanitize",
    ], env, timeout=300))
    cases.append(_run(output, "elf-independent-sanitizer", [
        py, "tests/campaign/test_elf.py",
    ], dict(env, CC="gcc", ASAN_OPTIONS="detect_leaks=0:halt_on_error=1",
            UBSAN_OPTIONS="halt_on_error=1"), timeout=300))

    nasm = shutil.which("nasm") or "/usr/bin/nasm"
    cases.append(_run(output, "relocation-nasm", [
        py, "tests/campaign/relocation_nasm_test.py", "--basm", str(basm),
        "--nasm", nasm, "--wave", "4", "--output-dir",
        str(work / "relocations"),
    ], env, timeout=300))
    cases.append(_run(output, "generation-version", [
        py, "tests/campaign/test_generation_version.py", "--basm", str(compat),
    ], env, timeout=300))
    cases.append(_run(output, "review-regressions", [
        py, "tests/campaign/test_review_regressions.py", "--basm", str(basm),
        "--json", str(work / "review.json"),
    ], env, timeout=300))
    cases.append(_run(output, "io-snapshot", [
        py, "tests/campaign/test_io_snapshot.py", "--cc", "gcc",
        "--output-dir", str(work / "io-snapshot"),
    ], env, timeout=300))
    cases.append(_run(output, "io-paths", [
        py, "tests/campaign/test_io_paths.py", "--cc", "gcc",
        "--output-dir", str(work / "io-paths"),
    ], env, timeout=300))

    sanitizer_binary = _compile_sanitizer(work, env)
    sanitizer_env = dict(
        env,
        ASAN_OPTIONS="detect_leaks=0:halt_on_error=1:abort_on_error=1",
        UBSAN_OPTIONS="halt_on_error=1",
    )
    sanitizer_cases = [
        _run(output, "sanitizer-inputs", [
            py, "tests/campaign/test_inputs.py", "--basm", str(sanitizer_binary),
            "--profiles", "public,beyond,compatibility",
            "--json-out", str(work / "sanitizer-inputs.json"),
        ], sanitizer_env, timeout=300),
        _run(output, "sanitizer-writer", [
            py, "tests/campaign/test_writer.py", "--basm", str(sanitizer_binary),
        ], sanitizer_env, timeout=300),
        _run(output, "sanitizer-batch", [
            py, "tests/campaign/test_batch.py", "--basm", str(sanitizer_binary),
        ], sanitizer_env, timeout=300),
        _run(output, "sanitizer-profile", [
            py, "tests/campaign/test_profile.py", "--basm", str(sanitizer_binary),
        ], sanitizer_env, timeout=300),
    ]
    cases.extend(sanitizer_cases)
    sanitizer_ok = all(
        case["status"] == "PASS" and not case.get("sanitizer_diagnostic")
        for case in sanitizer_cases
    )

    legacy = []
    optional = [
        ("encoding-regressions", [py, "tests/campaign/n2_encoding_regressions.py",
                                  "--basm", str(basm), "--public", str(basm),
                                  "--nasm", nasm, "--through", "8",
                                  "--output-dir", str(work / "encoding")]),
        ("critical-regression", ["sh", "tests/critical_regression_test.sh"]),
        ("newfunctionsize", ["sh", "tests/newfunctionsizegate.sh"]),
        ("notype-extent", [py, "tests/notype_extent_test.py",
                           "--basm", str(compat), "--elftool", str(elftool)]),
        ("diff-test", ["sh", "tests/diff_test.sh"]),
        ("bethos-compat", ["sh", "tests/bethos_compat_waves.sh"]),
    ]
    legacy_env = dict(env, BASM=str(compat), ELFTOOL=str(elftool),
                      NASM=shutil.which("nasm") or "nasm")
    for name, argv in optional:
        if not Path(argv[1]).exists():
            legacy.append({"case": name, "status": "UNAVAILABLE",
                           "required": False})
            continue
        record = _run(output, "legacy-" + name, argv, legacy_env,
                      required=False, timeout=300)
        record["required"] = False
        legacy.append(record)

    after = {
        "basm": _sha256(basm),
        "basm_compat": _sha256(compat),
        "elftool": _sha256(elftool),
    }
    required_ok = all(case["status"] == "PASS" for case in cases)
    if gate is not None:
        required_ok = required_ok and gate.get("gate_status") == "PASS"
    status = "PASS" if required_ok and sanitizer_ok \
        and after == binaries else "FAIL"
    report = {
        "schema": SCHEMA,
        "status": status,
        "source": source,
        "binaries_before": binaries,
        "binaries_after": after,
        "gate": gate,
        "cases": cases,
        "sanitizer": {
            "status": "PASS" if sanitizer_ok else "FAIL",
            "engine": "ASan+UBSan",
            "leak_detection": "NOT_RUN (detect_leaks=0)",
            "binary_sha256": _sha256(sanitizer_binary),
            "cases": [case["case"] for case in sanitizer_cases],
        },
        "legacy_optional": legacy,
        "lanes": {
            "host": "PASS" if status == "PASS" else "FAIL",
            "sovereign": "UNAVAILABLE",
            "beyond_guest": "UNAVAILABLE",
            "bear_linker": "UNAVAILABLE",
            "ap_lab": "UNAVAILABLE",
        },
        "payload_execution": "reviewed-host-fixtures-only",
    }
    (output / "qualification.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--basm", required=True, type=Path)
    parser.add_argument("--compat", required=True, type=Path)
    parser.add_argument("--elftool", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--skip-gate", action="store_true")
    args = parser.parse_args(argv)
    report = run_qualification(args.output.resolve(), args.basm.resolve(),
                               args.compat.resolve(), args.elftool.resolve(),
                               include_gate=not args.skip_gate)
    print(json.dumps({
        "schema": report["schema"],
        "status": report["status"],
        "cases": len(report["cases"]),
        "legacy": len(report["legacy_optional"]),
        "sanitizer": report["sanitizer"]["status"],
    }, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())