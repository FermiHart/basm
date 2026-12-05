#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W33: observed resource costs and controlled budget refusals.

Measurements are observations, not invented performance targets.  Every
workload is verified before its samples are compared.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from capsule_contract import CapsuleError, validate_manifest  # noqa: E402
from elf_image import ELFImageError, read_image  # noqa: E402
from portable_closure import build_package, canonical_json_bytes  # noqa: E402
from portable_policy import load_anchors, load_policy  # noqa: E402
from portable_transport import TransportError, unpack_package  # noqa: E402
from portable_verify import ed25519_public_key, sign_package, verify_package  # noqa: E402

SCHEMA = "basm-resource-profile-v1"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run_measured(argv: list[str], env: dict[str, str],
                  timeout: float = 30.0) -> dict[str, Any]:
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        started = time.monotonic()
        pid = os.fork()
        if pid == 0:
            try:
                os.dup2(stdout.fileno(), 1)
                os.dup2(stderr.fileno(), 2)
                os.execve(argv[0], argv, env)
            except BaseException:
                os._exit(127)
        timed_out = False

        def alarm(_signum, _frame):
            raise TimeoutError

        previous = signal.signal(signal.SIGALRM, alarm)
        signal.setitimer(signal.ITIMER_REAL, timeout)
        try:
            while True:
                try:
                    _, status, usage = os.wait4(pid, 0)
                    break
                except InterruptedError:
                    continue
        except TimeoutError:
            timed_out = True
            os.kill(pid, signal.SIGKILL)
            _, status, usage = os.wait4(pid, 0)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
        elapsed = (time.monotonic() - started) * 1000
        stdout.seek(0)
        stderr.seek(0)
        out = stdout.read(1024 * 1024 + 1)
        err = stderr.read(1024 * 1024 + 1)
        if len(out) > 1024 * 1024 or len(err) > 1024 * 1024:
            raise ValueError("measured output exceeds limit")
        return {
            "returncode": os.waitstatus_to_exitcode(status),
            "timed_out": timed_out,
            "wall_ms": round(elapsed, 3),
            "max_rss_kib": usage.ru_maxrss,
            "stdout": out,
            "stderr": err,
        }


def _summary(values: list[float]) -> dict[str, float]:
    return {
        "median": round(statistics.median(values), 3),
        "min": round(min(values), 3),
        "max": round(max(values), 3),
    }


def _tar_oversize(path: Path, sizes: list[int]) -> None:
    with tarfile.open(path, "w:gz") as bundle:
        for index, size in enumerate(sizes):
            member = tarfile.TarInfo(
                f"basm-evidence/blobs/sha256/{index:064x}")
            member.size = size
            bundle.addfile(member)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    path.with_name(path.name + ".sha256").write_text(
        digest + "  " + path.name + "\n")


def _excess_cases(work: Path, basm: Path) -> list[dict[str, Any]]:
    cases = []

    def record(name: str, callback: Callable[[], Any],
               expected: tuple[type[BaseException], ...]) -> None:
        started = time.monotonic()
        outcome = "accept"
        detail = ""
        try:
            callback()
        except expected as exc:
            outcome = "reject"
            detail = type(exc).__name__
        except BaseException as exc:
            outcome = "crash"
            detail = type(exc).__name__
        cases.append({
            "case": name,
            "expected": "controlled-refusal",
            "outcome": outcome,
            "detail": detail,
            "duration_ms": round((time.monotonic() - started) * 1000, 3),
        })

    archive = work / "oversize-member.tar.gz"
    _tar_oversize(archive, [1024**3 + 1])
    record("transport-member-budget", lambda: unpack_package(
        archive, work / "oversize-member-out"), (TransportError,))
    archive = work / "oversize-total.tar.gz"
    _tar_oversize(archive, [1024**3] * 5)
    record("transport-total-budget", lambda: unpack_package(
        archive, work / "oversize-total-out"), (TransportError,))

    def manifest_budget():
        members = []
        for index in range(4097):
            digest = f"{index:064x}"
            members.append({
                "id": f"m{index:04d}",
                "role": "resource",
                "path": f"blobs/sha256/{digest}",
                "sha256": digest,
                "size": 0,
                "format": "raw",
            })
        validate_manifest({
            "schema": "basm-capsule-manifest-v1",
            "version": 1,
            "executable": "m0000",
            "members": members,
            "consumer": {
                "runtime": "linux-x86_64-static",
                "entry_symbol": "_start",
                "isolation": "none",
                "network": "none",
                "filesystem": "none",
            },
        })

    record("capsule-member-count", manifest_budget, (CapsuleError,))

    elf = work / "declared-overflow.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 60)
    record("elf-declared-range", lambda: read_image(elf), (ELFImageError,))

    sparse = work / "oversized.basm"
    with sparse.open("wb") as stream:
        stream.truncate(16 * 1024 * 1024 + 1)
    output = work / "oversized.o"
    measured = _run_measured([
        str(basm), "--target-profile", "public", "-f", "elf64",
        "-o", str(output), str(sparse),
    ], dict(os.environ, LC_ALL="C", SOURCE_DATE_EPOCH="0"))
    cases.append({
        "case": "source-size-budget",
        "expected": "controlled-refusal",
        "outcome": "reject" if measured["returncode"] in (1, 2)
        and not measured["timed_out"] else "accept",
        "detail": f"rc={measured['returncode']}",
        "duration_ms": measured["wall_ms"],
        "max_rss_kib": measured["max_rss_kib"],
        "output_created": output.exists(),
    })
    return cases


def _legacy_suites(basm: Path, output: Path) -> list[dict[str, Any]]:
    commands = [
        ("preprocessor-limits", ["sh", "tests/preprocessor_limits_test.sh"]),
        ("text-capacity", ["sh", "tests/text_capacity_test.sh"]),
        ("expression-cache", ["sh", "tests/expression_cache_capacity_test.sh"]),
        ("atomic-publication", [sys.executable,
                                "tests/atomic_publish_test.py", str(basm)]),
        ("performance-infrastructure", [sys.executable,
                                        "tests/campaign/perf_infrastructure_test.py"]),
    ]
    env = dict(os.environ, LC_ALL="C", SOURCE_DATE_EPOCH="0",
               BASM=str(basm),
               ELFTOOL=os.environ.get("ELFTOOL", str(ROOT / "build/host/elftool")))
    results = []
    for name, argv in commands:
        started = time.monotonic()
        try:
            completed = subprocess.run(argv, cwd=ROOT, env=env,
                                       capture_output=True, timeout=120)
            status = "PASS" if completed.returncode == 0 else "FAIL"
            record = {
                "case": name,
                "status": status,
                "returncode": completed.returncode,
                "duration_ms": round((time.monotonic() - started) * 1000, 3),
                "stdout_sha256": hashlib.sha256(completed.stdout).hexdigest(),
                "stderr_sha256": hashlib.sha256(completed.stderr).hexdigest(),
            }
            (output / (name + ".stdout")).write_bytes(completed.stdout)
            (output / (name + ".stderr")).write_bytes(completed.stderr)
        except subprocess.TimeoutExpired:
            record = {"case": name, "status": "FAIL", "timeout": True}
        results.append(record)
    return results


def run_profile(output: Path, basm: Path, repetitions: int = 3) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    work = output / "work"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir()
    env = dict(os.environ, LC_ALL="C", SOURCE_DATE_EPOCH="0")
    inc = work / "inc"
    inc.mkdir()
    (inc / "value.inc").write_text("db VALUE\n")
    source = work / "main.basm"
    source.write_text('%include "value.inc"\nsection .text\n'
                      'global _start\n_start: mov eax, 60\nxor edi, 0\nsyscall\n')
    seed = bytes(range(32))
    seed_path = work / "seed"
    seed_path.write_bytes(seed)
    public = ed25519_public_key(seed)
    public_path = work / "public.key"
    public_path.write_bytes(public)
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
    config_path = work / "config.json"
    config_path.write_text(json.dumps(config))
    proof = work / "proof.basmproof"
    obj = work / "attested.o"
    subprocess.run([
        str(basm), "--target-profile", "public", "-D", "VALUE=7",
        "-I", str(inc), "-f", "elf64", "-o", str(obj),
        "--emit-attestation-v4", str(proof), "--sign", str(seed_path),
        str(source),
    ], check=True, capture_output=True, timeout=30)
    package = work / "package"
    build_package(proof, obj, config_path, basm, package, work)
    sign_package(package, "producer", seed_path)
    anchors = {
        "schema": "basm-trust-anchors-v1",
        "version": 1,
        "keys": [{
            "role": "producer",
            "key_id": hashlib.sha256(public).hexdigest(),
            "public_key": public.hex(),
            "status": "active",
        }],
        "tools": [{
            "id": "basm",
            "sha256": hashlib.sha256(basm.read_bytes()).hexdigest(),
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
        "name": "resource-profile",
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
    archive = work / "evidence.tar.gz"
    unpacked = work / "unpacked"

    workloads = []
    for name, argv, artifact in (
        ("ordinary-assembly", [
            str(basm), "--target-profile", "public", "-D", "VALUE=7",
            "-I", str(inc), "-f", "elf64", "-o", str(work / "ordinary.o"),
            str(source),
        ], work / "ordinary.o"),
        ("attested-assembly", [
            str(basm), "--target-profile", "public", "-D", "VALUE=7",
            "-I", str(inc), "-f", "elf64", "-o", str(obj),
            "--emit-attestation-v4", str(proof), "--sign", str(seed_path),
            str(source),
        ], obj),
        ("portable-closure", [
            sys.executable, "tools/portable_closure.py", "build",
            "--proof", str(proof), "--object", str(obj),
            "--config", str(config_path), "--tool", str(basm),
            "--out", str(package), "--base-dir", str(work),
        ], package),
        ("portable-verify", [
            sys.executable, "tools/portable_verify.py", "verify",
            "--package", str(package), "--trusted-key", str(public_path),
        ], package),
        ("policy-evaluate", [
            sys.executable, "tools/portable_policy.py", "evaluate",
            "--package", str(package), "--policy", str(policy_path),
            "--anchors", str(anchors_path),
        ], package),
        ("transport-pack", [
            sys.executable, "tools/portable_transport.py", "pack",
            "--package", str(package), "--out", str(archive),
            "--trusted-key", str(public_path),
        ], archive),
        ("transport-unpack", [
            sys.executable, "tools/portable_transport.py", "unpack",
            "--archive", str(archive), "--out", str(unpacked),
            "--trusted-key", str(public_path),
        ], unpacked),
    ):
        workloads.append({"name": name, "argv": argv, "artifact": artifact})

    samples: dict[str, list[dict[str, Any]]] = {w["name"]: [] for w in workloads}
    for _ in range(repetitions):
        for workload in workloads:
            name = workload["name"]
            if name == "portable-closure" and package.exists():
                shutil.rmtree(package)
            if name == "transport-unpack" and unpacked.exists():
                shutil.rmtree(unpacked)
            measured = _run_measured(workload["argv"], env)
            if measured["returncode"] != 0 or measured["timed_out"]:
                raise ValueError(f"workload failed: {name}: {measured['stderr'][:200]!r}")
            artifact = workload["artifact"]
            if name in ("portable-verify", "policy-evaluate"):
                result = json.loads(measured["stdout"])
                if result.get("decision") != "admit":
                    raise ValueError(f"workload refused: {name}")
                identity = {
                    "sha256": hashlib.sha256(measured["stdout"]).hexdigest(),
                    "bytes": len(measured["stdout"]),
                }
            elif name == "portable-closure":
                verified = verify_package(package)
                if verified["decision"] != "admit":
                    raise ValueError("closure artifact is not verifiable")
                identity = {
                    "sha256": verified["package_digest"],
                    "bytes": (package / "manifest.json").stat().st_size,
                }
                # Signing is a separate producer step, outside the measured
                # closure build; it prepares the subsequent consumer samples.
                sign_package(package, "producer", seed_path)
            elif name == "transport-pack":
                identity = {
                    "sha256": _sha256(archive),
                    "bytes": archive.stat().st_size,
                }
            elif name == "transport-unpack":
                verified = verify_package(unpacked)
                if verified["decision"] != "admit":
                    raise ValueError("unpacked artifact is not verifiable")
                identity = {
                    "sha256": verified["package_digest"],
                    "bytes": (unpacked / "manifest.json").stat().st_size,
                }
            else:
                if not artifact.is_file():
                    raise ValueError(f"missing artifact: {name}")
                identity = {
                    "sha256": _sha256(artifact),
                    "bytes": artifact.stat().st_size,
                }
            samples[name].append({
                "wall_ms": measured["wall_ms"],
                "max_rss_kib": measured["max_rss_kib"],
                "artifact": identity,
            })

    workload_reports = []
    for workload in workloads:
        name = workload["name"]
        entries = samples[name]
        artifacts = {json.dumps(entry["artifact"], sort_keys=True)
                     for entry in entries}
        if len(artifacts) != 1:
            raise ValueError(f"artifact changed between samples: {name}")
        workload_reports.append({
            "name": name,
            "samples": entries,
            "wall_ms": _summary([entry["wall_ms"] for entry in entries]),
            "max_rss_kib": max(entry["max_rss_kib"] for entry in entries),
            "artifact": entries[0]["artifact"],
            "artifact_verified": True,
        })

    excess = _excess_cases(work, basm)
    legacy = _legacy_suites(basm, output)
    status = "PASS" if all(
        case["outcome"] == "reject" and not case.get("output_created")
        for case in excess
    ) and all(case["status"] == "PASS" for case in legacy) else "FAIL"
    report = {
        "schema": SCHEMA,
        "status": status,
        "repetitions": repetitions,
        "workloads": workload_reports,
        "budgets": {
            "source_bytes": 16 * 1024 * 1024,
            "portable_manifest_bytes": 1024 * 1024,
            "portable_member_bytes": 1024**3,
            "portable_total_bytes": 4 * 1024**3,
            "elf_image_bytes": 64 * 1024 * 1024,
            "capsule_members": 4096,
            "contract_function_bytes": 4096,
            "contract_instructions": 512,
            "contract_states": 512,
            "contract_steps": 2048,
        },
        "excess_cases": excess,
        "legacy_suites": legacy,
        "notes": [
            "timings are observations, not targets",
            "max_rss_kib is the child high-water mark from wait4",
            "optional costs are separate from ordinary assembly",
            "no payload is executed by the profiler",
        ],
        "payload_execution": False,
    }
    (output / "resource-profile.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--basm", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--repetitions", type=int, default=3)
    args = parser.parse_args(argv)
    report = run_profile(args.output.resolve(), args.basm.resolve(),
                         args.repetitions)
    print(json.dumps({
        "schema": report["schema"],
        "status": report["status"],
        "workloads": len(report["workloads"]),
        "excess": len(report["excess_cases"]),
        "legacy": len(report["legacy_suites"]),
    }, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())