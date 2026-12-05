#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W32: integrated hostile-input and read-boundary campaign."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from capsule_contract import CapsuleError, build_capsule, verify_capsule  # noqa: E402
from elf_image import ELFImageError, read_image  # noqa: E402
from link_closure import LinkClosureError, link  # noqa: E402
from portable_closure import canonical_json_bytes  # noqa: E402
from portable_policy import AnchorError, load_policy  # noqa: E402
from portable_transport import TransportError, unpack_package  # noqa: E402
from portable_verify import verify_package  # noqa: E402

SCHEMA = "basm-hostile-boundaries-v1"


class _ExpectedRefusal(Exception):
    pass


def _hash(path: Path) -> str | None:
    if not path.exists() or not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _command_case(output: Path, name: str, category: str,
                  argv: list[str], env: dict[str, str],
                  watch: Path | None = None) -> dict[str, Any]:
    before = _hash(watch) if watch else None
    started = time.monotonic()
    timed_out = False
    try:
        result = subprocess.run(argv, cwd=ROOT, env=env,
                                capture_output=True, timeout=5)
        returncode = result.returncode
        stdout = result.stdout
        stderr = result.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        returncode = None
        stdout = exc.stdout or b""
        stderr = exc.stderr or b""
    elapsed = round((time.monotonic() - started) * 1000, 3)
    signal = -returncode if isinstance(returncode, int) and returncode < 0 else None
    after = _hash(watch) if watch else None
    refused = returncode in (1, 2) and not timed_out and signal is None \
        and b"Traceback" not in stderr
    record = {
        "case": name,
        "category": category,
        "mechanism": "subprocess",
        "argv": [str(item) for item in argv],
        "expected": "reject",
        "outcome": "reject" if refused else "accept",
        "returncode": returncode,
        "signal": signal,
        "timed_out": timed_out,
        "duration_ms": elapsed,
        "stdout_bytes": len(stdout),
        "stderr_bytes": len(stderr),
        "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
        "traceback": b"Traceback" in stderr,
        "watched_path": str(watch) if watch else None,
        "output_preserved": before == after,
        "generated_code_executed": False,
    }
    (output / (name + ".stdout")).write_bytes(stdout)
    (output / (name + ".stderr")).write_bytes(stderr)
    return record


def _exception_case(name: str, category: str, callback: Callable[[], Any],
                    expected: tuple[type[BaseException], ...]) -> dict[str, Any]:
    started = time.monotonic()
    outcome = "accept"
    detail = ""
    crashed = False
    try:
        callback()
    except expected as exc:
        outcome = "reject"
        detail = type(exc).__name__
    except BaseException as exc:
        outcome = "crash"
        detail = type(exc).__name__
        crashed = True
    return {
        "case": name,
        "category": category,
        "mechanism": "python-api",
        "expected": "reject",
        "outcome": outcome,
        "returncode": None,
        "signal": None,
        "timed_out": False,
        "duration_ms": round((time.monotonic() - started) * 1000, 3),
        "traceback": crashed,
        "detail": detail,
        "generated_code_executed": False,
    }


def _tar_with_member(path: Path, member: tarfile.TarInfo,
                     data: bytes = b"") -> None:
    with tarfile.open(path, "w:gz") as bundle:
        bundle.addfile(member, io.BytesIO(data) if data else None)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    path.with_name(path.name + ".sha256").write_text(
        digest + "  " + path.name + "\n")


def run_campaign(output: Path, basm: Path) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    work = output / "work"
    work.mkdir()
    env = dict(os.environ, LC_ALL="C", SOURCE_DATE_EPOCH="0")
    cases: list[dict[str, Any]] = []

    def source_case(name: str, data: bytes | None = None, path: Path | None = None,
                    category: str = "input") -> None:
        if path is None:
            path = work / (name + ".basm")
            path.write_bytes(data or b"")
        out = work / (name + ".o")
        cases.append(_command_case(
            output, name, category,
            [str(basm), "--target-profile", "public", "-f", "elf64",
             "-o", str(out), str(path)], env, out))

    source_case("source-nul", b"bits 64\n\x00\n")
    source_case("source-invalid-utf8", b"\xff\xfe\x00")
    source_case("source-truncated", b"bits 64\nsection .text\nmov eax\n")
    source_case("source-trailing-comma", b"bits 64\nsection .text\nmov eax,\n")
    source_case("source-directory", path=work)
    source_case("source-char-device", path=Path("/dev/zero"))

    fifo = work / "source.fifo"
    os.mkfifo(fifo)
    source_case("source-fifo", path=fifo)

    sock_path = work / "source.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(sock_path))
        source_case("source-unix-socket", path=sock_path)
    finally:
        server.close()

    sparse = work / "sparse.basm"
    with sparse.open("wb") as stream:
        stream.truncate(16 * 1024 * 1024 + 1)
    source_case("source-oversized-sparse", path=sparse)

    # Tar hardlink, character-device and FIFO entries.
    archive = work / "hardlink.tar.gz"
    member = tarfile.TarInfo("basm-evidence/manifest.json")
    member.type = tarfile.LNKTYPE
    member.linkname = "/etc/passwd"
    _tar_with_member(archive, member)
    cases.append(_exception_case(
        "transport-hardlink", "archive",
        lambda: unpack_package(archive, work / "hardlink-out"),
        (TransportError,)))

    archive = work / "chardev.tar.gz"
    member = tarfile.TarInfo("basm-evidence/manifest.json")
    member.type = tarfile.CHRTYPE
    member.devmajor = 1
    member.devminor = 3
    _tar_with_member(archive, member)
    cases.append(_exception_case(
        "transport-char-device", "archive",
        lambda: unpack_package(archive, work / "chardev-out"),
        (TransportError,)))

    archive = work / "fifo.tar.gz"
    member = tarfile.TarInfo("basm-evidence/manifest.json")
    member.type = tarfile.FIFOTYPE
    _tar_with_member(archive, member)
    cases.append(_exception_case(
        "transport-fifo", "archive",
        lambda: unpack_package(archive, work / "fifo-out"),
        (TransportError,)))

    # Malformed portable manifest and policy.
    bad_package = work / "bad-package"
    bad_package.mkdir()
    (bad_package / "manifest.json").write_bytes(b'{"schema":')
    def reject_package():
        result = verify_package(bad_package)
        if result["decision"] != "reject":
            raise AssertionError("malformed package admitted")
        raise _ExpectedRefusal()

    cases.append(_exception_case(
        "portable-truncated-manifest", "portable",
        reject_package, (_ExpectedRefusal,)))

    policy = work / "deep-policy.json"
    policy.write_text("[" * 40 + "]" * 40)
    cases.append(_exception_case(
        "policy-deep-json", "policy",
        lambda: load_policy(policy), (AnchorError,)))
    policy.write_text("{}")
    cases.append(_exception_case(
        "policy-empty", "policy",
        lambda: load_policy(policy), (AnchorError,)))

    # Malformed final image and linker.
    bad_elf = work / "bad.elf"
    bad_elf.write_bytes(b"\x7fELF" + b"\x00" * 32)
    cases.append(_exception_case(
        "elf-truncated", "elf",
        lambda: read_image(bad_elf), (ELFImageError,)))
    linker_fifo = work / "linker.fifo"
    os.mkfifo(linker_fifo)
    cases.append(_exception_case(
        "linker-fifo", "link",
        lambda: link(linker_fifo, work, work / "x", work / "x.json",
                     work / "x.map", ["x.o"]), (LinkClosureError,)))

    # Capsule special files and aliases.
    capsule = work / "capsule"
    executable = work / "executable"
    executable.write_bytes(b"not-an-elf-but-declared")
    build_capsule(capsule, executable)
    shutil.rmtree(capsule)
    resource = work / "resource"
    resource.write_text("resource")
    build_capsule(capsule, executable, resources=[("resource", resource)])
    manifest = json.loads((capsule / "manifest.json").read_text())
    resource_member = next(item for item in manifest["members"]
                           if item["id"] == "resource")
    blob = capsule / resource_member["path"]
    saved = blob.read_bytes()
    blob.unlink()
    blob.symlink_to(executable)
    cases.append(_exception_case(
        "capsule-symlink", "capsule",
        lambda: verify_capsule(capsule), (CapsuleError,)))
    blob.unlink()
    os.link(executable, blob)
    cases.append(_exception_case(
        "capsule-hardlink", "capsule",
        lambda: verify_capsule(capsule), (CapsuleError,)))
    blob.unlink()
    blob.write_bytes(saved)
    sock_path = capsule / "intruder.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(sock_path))
        cases.append(_exception_case(
            "capsule-unix-socket", "capsule",
            lambda: verify_capsule(capsule), (CapsuleError,)))
    finally:
        server.close()

    # Existing corpora remain part of the integrated boundary evidence.
    legacy = []
    commands = [
        ("portable-negative", [sys.executable,
                               "tests/campaign/test_portable_negative.py"],
         dict(env, PORTABLE_NEGATIVE_REPORT=str(output / "portable-negative.json"))),
        ("portable-paths", [sys.executable,
                            "tests/campaign/test_portable_paths.py"], env),
        ("inputs", [sys.executable, "tests/campaign/test_inputs.py",
                    "--basm", str(basm), "--json-out",
                    str(output / "inputs.json")], env),
        ("elf", [sys.executable, "tests/campaign/test_elf.py"], env),
        ("review-regressions", [sys.executable,
                                "tests/campaign/test_review_regressions.py",
                                "--basm", str(basm), "--json",
                                str(output / "review.json")], env),
    ]
    for name, argv, child_env in commands:
        started = time.monotonic()
        try:
            result = subprocess.run(argv, cwd=ROOT, env=child_env,
                                    capture_output=True, timeout=120)
            status = "PASS" if result.returncode == 0 else "FAIL"
            record = {
                "case": name,
                "status": status,
                "returncode": result.returncode,
                "duration_ms": round((time.monotonic() - started) * 1000, 3),
                "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
                "stderr_sha256": hashlib.sha256(result.stderr).hexdigest(),
            }
            (output / (name + ".stdout")).write_bytes(result.stdout)
            (output / (name + ".stderr")).write_bytes(result.stderr)
        except subprocess.TimeoutExpired:
            record = {"case": name, "status": "FAIL", "timeout": True}
        legacy.append(record)

    status = "PASS" if all(
        case["outcome"] == "reject" and not case.get("traceback")
        and not case.get("timed_out")
        and case.get("signal") is None
        and case.get("output_preserved", True)
        for case in cases
    ) and all(item["status"] == "PASS" for item in legacy) else "FAIL"
    report = {
        "schema": SCHEMA,
        "status": status,
        "cases": cases,
        "legacy_suites": legacy,
        "generated_code_executed": False,
        "payload_execution": False,
    }
    (output / "hostile-corpus.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--basm", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    report = run_campaign(args.output.resolve(), args.basm.resolve())
    print(json.dumps({
        "schema": report["schema"],
        "status": report["status"],
        "cases": len(report["cases"]),
        "legacy_suites": len(report["legacy_suites"]),
    }, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())