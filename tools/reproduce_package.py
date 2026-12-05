#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W37: isolated source/binary package reproduction and install checks."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "basm-package-reproduction-v1"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _package(kind: str, out: Path, build_dir: Path | None = None) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    argv = [sys.executable, "tools/package.py", "--kind", kind,
            "--out-dir", str(out)]
    if build_dir is not None:
        argv += ["--build-dir", str(build_dir)]
    env = dict(os.environ, SOURCE_DATE_EPOCH="0", LC_ALL="C")
    subprocess.run(argv, cwd=ROOT, env=env, check=True,
                   capture_output=True, timeout=180)
    if kind == "source":
        return out / "bear-basm-0.1.0-dev.1-source.tar.gz"
    return out / "bear-basm-0.1.0-dev.1-linux-x86_64-host-diagnostic.tar.gz"


def _extract(archive: Path, destination: Path) -> Path:
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as bundle:
        bundle.extractall(destination, filter="data")
    entries = list(destination.iterdir())
    if len(entries) != 1 or not entries[0].is_dir():
        raise ValueError("package archive must have one top-level directory")
    return entries[0]


def _manifest_checks(root: Path) -> dict[str, Any]:
    manifest_path = root / "MANIFEST.json"
    sums_path = root / "SHA256SUMS"
    if not manifest_path.is_file() or not sums_path.is_file():
        raise ValueError("package metadata is missing")
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("schema") != "bear-basm-package-v1":
        raise ValueError("unsupported package manifest")
    files = {item["path"]: item for item in manifest["files"]}
    if len(files) != len(manifest["files"]):
        raise ValueError("duplicate package manifest path")
    for name, item in files.items():
        if name.startswith("/") or ".." in Path(name).parts:
            raise ValueError("unsafe package manifest path")
        path = root / name
        if not path.is_file() or path.is_symlink():
            raise ValueError("package member is not a regular file")
        data = path.read_bytes()
        if _sha256(data) != item["sha256"] or len(data) != item["bytes"]:
            raise ValueError("package member identity mismatch")
        if (path.stat().st_mode & 0o777) != item["mode"]:
            raise ValueError("package member mode mismatch")
    sums = {}
    for line in sums_path.read_text().splitlines():
        digest, name = line.split("  ", 1)
        sums[name] = digest
    for name, item in files.items():
        if sums.get(name) != item["sha256"]:
            raise ValueError("SHA256SUMS member mismatch")
    if sums.get("MANIFEST.json") != _sha256(manifest_path.read_bytes()):
        raise ValueError("SHA256SUMS manifest mismatch")
    if any("/evidence/" in name for name in files):
        raise ValueError("raw wave evidence entered the source package")
    if any(name.endswith(".seed") for name in files):
        raise ValueError("seed material entered the package")
    return {
        "files": len(files),
        "manifest_sha256": _sha256(manifest_path.read_bytes()),
        "sums_sha256": _sha256(sums_path.read_bytes()),
    }


def _run_extracted_gate(source_root: Path, output: Path) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    build = output / "build" / "host"
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(output / "home"),
        "LC_ALL": "C",
        "SOURCE_DATE_EPOCH": "0",
        "BASM_PACKAGE_REPRO": "1",
    }
    (output / "home").mkdir()
    subprocess.run([
        "/usr/bin/python3.11", "tools/build.py", "--lane", "host",
        "--cc", "/usr/bin/gcc", "--compat",
    ], cwd=source_root, env=env, check=True, capture_output=True, timeout=180)
    build = source_root / "build" / "host"
    receipt = json.loads((build / "build-receipt.json").read_text())
    manifest = json.loads((source_root / "MANIFEST.json").read_text())
    packaged = {item["path"]: item for item in manifest["files"]}
    for name, item in receipt.get("source_inputs", {}).items():
        if name not in packaged:
            raise ValueError("build input missing from source package: " + name)
        if packaged[name]["sha256"] != item["sha256"] \
                or packaged[name]["bytes"] != item["bytes"]:
            raise ValueError("build input differs from source package: " + name)
    checks = output / "checks.json"
    result = subprocess.run([
        "/usr/bin/python3.11", "tools/check_standalone.py",
        "--basm", str(build / "basm"),
        "--compat", str(build / "basm-compat"),
        "--elftool", str(build / "elftool"),
        "--output", str(checks),
    ], cwd=source_root, env=env, capture_output=True, text=True, timeout=600)
    (output / "extracted-gate.stdout").write_text(result.stdout)
    (output / "extracted-gate.stderr").write_text(result.stderr)
    if result.returncode != 0:
        raise ValueError("extracted gate failed: " + result.stdout[-2000:] + result.stderr[-1000:])
    report = json.loads(checks.read_text())
    return {
        "status": report["status"],
        "passed": report["passed"],
        "failed": report["failed"],
        "source_inputs": len(receipt.get("source_inputs", {})),
        "build_receipt_sha256": _sha256(
            (build / "build-receipt.json").read_bytes()),
    }


def run_reproduction(output: Path) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    source1 = _package("source", output / "source-1")
    source2 = _package("source", output / "source-2")
    binary1 = _package("binary", output / "binary-1", ROOT / "build/host")
    binary2 = _package("binary", output / "binary-2", ROOT / "build/host")
    for first, second in ((source1, source2), (binary1, binary2)):
        if first.read_bytes() != second.read_bytes():
            raise ValueError("package bytes are not reproducible")
        if first.with_name(first.name + ".sha256").read_bytes() \
                != second.with_name(second.name + ".sha256").read_bytes():
            raise ValueError("checksum bytes are not reproducible")

    source_root = _extract(source1, output / "source [λ]")
    source_checks = _manifest_checks(source_root)
    gate = _run_extracted_gate(source_root, output / "isolated")

    binary_root = _extract(binary1, output / "binary [λ]")
    binary_checks = _manifest_checks(binary_root)
    result = subprocess.run([
        str(binary_root / "bin/basm"), "-f", "bin", "-o",
        str(output / "bytes.bin"), "examples/bytes.basm",
    ], cwd=binary_root, capture_output=True, timeout=30)
    if result.returncode != 0:
        raise ValueError("extracted binary failed: " + result.stderr.decode())
    if (output / "bytes.bin").read_bytes() != b"BASM\x01\0\0\0":
        raise ValueError("extracted binary produced wrong bytes")

    packaging_test = subprocess.run([
        sys.executable, "tests/standalone/test_packaging.py",
    ], cwd=ROOT, capture_output=True, text=True, timeout=300)
    (output / "packaging-test.stdout").write_text(packaging_test.stdout)
    (output / "packaging-test.stderr").write_text(packaging_test.stderr)
    if packaging_test.returncode != 0:
        raise ValueError("packaging/install tests failed")

    report = {
        "schema": SCHEMA,
        "status": "PASS",
        "source": {
            "sha256": _sha256(source1.read_bytes()),
            "bytes": source1.stat().st_size,
            **source_checks,
        },
        "binary": {
            "sha256": _sha256(binary1.read_bytes()),
            "bytes": binary1.stat().st_size,
            **binary_checks,
            "bytes_verified": True,
        },
        "isolated_gate": gate,
        "install_tests": "PASS",
        "platform": "linux-x86_64",
        "sovereign_install": "UNAVAILABLE",
        "remote_publication": False,
    }
    report_path = os.environ.get("BASM_W37_REPORT")
    if report_path:
        Path(report_path).parent.mkdir(parents=True, exist_ok=True)
        Path(report_path).write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    report = run_reproduction(args.output.resolve())
    print(json.dumps({
        "schema": report["schema"],
        "status": report["status"],
        "source_files": report["source"]["files"],
        "binary_files": report["binary"]["files"],
        "isolated_gate": report["isolated_gate"]["status"],
    }, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())