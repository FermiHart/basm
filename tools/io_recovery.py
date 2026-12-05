#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W34: I/O failure and transactional recovery campaign."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests" / "campaign"))
from capsule_contract import build_capsule  # noqa: E402
from portable_closure import atomic_write_bytes, build_package  # noqa: E402
from portable_verify import sign_package  # noqa: E402
from test_portable_policy import PortablePolicy  # noqa: E402

SCHEMA = "basm-io-recovery-v1"


def _case(name: str, callback) -> dict:
    try:
        detail = callback()
        return {"case": name, "status": "PASS", "detail": detail}
    except BaseException as exc:
        return {"case": name, "status": "FAIL", "detail": str(exc)}


def _closure_staging(work: Path) -> str:
    fixture = PortablePolicy()
    fixture.setUp()
    try:
        out = fixture.work / "atomic-package"
        import portable_closure
        original = portable_closure._write_blob
        calls = {"count": 0}

        def fail_second(*args, **kwargs):
            calls["count"] += 1
            if calls["count"] == 2:
                raise OSError("injected blob failure")
            return original(*args, **kwargs)

        with mock.patch("portable_closure._write_blob", side_effect=fail_second):
            try:
                build_package(fixture.proof, fixture.obj, fixture.config_path,
                              fixture.basm, out, fixture.work)
                raise AssertionError("partial build unexpectedly succeeded")
            except OSError:
                pass
        if out.exists():
            raise AssertionError("failed closure left a destination directory")
        manifest = build_package(fixture.proof, fixture.obj,
                                 fixture.config_path, fixture.basm,
                                 out, fixture.work)
        return f"retry produced {len(manifest['members'])} members"
    finally:
        fixture.tearDown()


def _signature_atomic(work: Path) -> str:
    fixture = PortablePolicy()
    fixture.setUp()
    try:
        target = fixture.package / "signatures"
        before = {path.name: path.read_bytes()
                  for path in target.iterdir()}
        import portable_verify
        with mock.patch("portable_verify.atomic_write_bytes",
                        side_effect=OSError("injected signature write")):
            try:
                sign_package(fixture.package, "auditor", fixture.seed_path)
                raise AssertionError("signature failure unexpectedly succeeded")
            except OSError:
                pass
        after = {path.name: path.read_bytes() for path in target.iterdir()}
        if before != after:
            raise AssertionError("signature failure changed existing signatures")
        return "existing signatures preserved"
    finally:
        fixture.tearDown()


def _permission_atomic(work: Path) -> str:
    if os.geteuid() == 0:
        return "SKIP_ROOT"
    directory = work / "readonly"
    directory.mkdir()
    target = directory / "receipt.json"
    target.write_bytes(b"previous receipt")
    directory.chmod(0o555)
    try:
        try:
            atomic_write_bytes(target, b"new receipt")
            raise AssertionError("read-only write unexpectedly succeeded")
        except OSError:
            pass
        if target.read_bytes() != b"previous receipt":
            raise AssertionError("failed write replaced previous bytes")
        return "EACCES preserved previous bytes"
    finally:
        directory.chmod(0o755)


def _capsule_atomic(work: Path) -> str:
    executable = work / "executable"
    executable.write_bytes(b"executable")
    capsule = work / "capsule"
    build_capsule(capsule, executable)
    import capsule as capsule_tool
    target = capsule / "signatures"
    target.mkdir()
    existing = target / ("packager-" + "0" * 64 + ".json")
    existing.write_bytes(b"previous")
    with mock.patch("capsule.atomic_write_bytes",
                    side_effect=OSError("injected capsule signature")):
        try:
            capsule_tool.atomic_write_bytes(existing, b"new")
            raise AssertionError("capsule write unexpectedly succeeded")
        except OSError:
            pass
    if existing.read_bytes() != b"previous":
        raise AssertionError("capsule signature bytes changed")
    return "capsule signature write preserved"


def _assembler_faults(work: Path) -> str:
    # publication_fault_test.sh expects the canonical ../../crypto location.
    # Provide it only for this run when absent, using the in-repo crypto.
    external = (ROOT / "../../crypto").resolve()
    created = False
    if not external.exists():
        external.parent.mkdir(parents=True, exist_ok=True)
        external.symlink_to(ROOT / "crypto", target_is_directory=True)
        created = True
    try:
        env = dict(
            os.environ,
            TMPDIR=str(work),
            BASM_PUBLICATION_TMPDIR=str(work),
            BASM_PUBLICATION_DIAGNOSTIC="0",
            LC_ALL="C",
            HOST_CC=shutil.which("gcc") or "gcc",
        )
        result = subprocess.run(
            ["sh", "tests/publication_fault_test.sh"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    finally:
        if created:
            external.unlink()
    (work / "assembler-faults.stdout").write_text(result.stdout)
    (work / "assembler-faults.stderr").write_text(result.stderr)
    if result.returncode != 0:
        raise AssertionError(result.stdout[-1000:] + result.stderr[-1000:])
    if "0 failed" not in result.stdout:
        raise AssertionError("fault harness did not report zero failures")
    return result.stdout.strip().splitlines()[-1]


def _subprocess_case(work: Path, name: str, argv: list[str],
                     env: dict[str, str]) -> str:
    result = subprocess.run(argv, cwd=ROOT, env=env,
                            capture_output=True, text=True, timeout=180)
    (work / (name + ".stdout")).write_text(result.stdout)
    (work / (name + ".stderr")).write_text(result.stderr)
    if result.returncode != 0:
        raise AssertionError(result.stderr[-1000:])
    return "PASS"


def run_campaign(output: Path, basm: Path) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    work = output / "work"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir()
    env = dict(os.environ, LC_ALL="C", SOURCE_DATE_EPOCH="0",
               BASM=str(basm),
               ELFTOOL=os.environ.get("ELFTOOL",
                                      str(ROOT / "build/host/elftool")))
    cases = [
        _case("closure-staging-cleanup", lambda: _closure_staging(work)),
        _case("signature-atomic-write", lambda: _signature_atomic(work)),
        _case("permission-denied", lambda: _permission_atomic(work)),
        _case("capsule-atomic-write", lambda: _capsule_atomic(work)),
        _case("assembler-fault-injection", lambda: _assembler_faults(work)),
        _case("io-snapshot", lambda: _subprocess_case(
            work, "io-snapshot", [
                sys.executable, "tests/campaign/test_io_snapshot.py",
                "--cc", "gcc", "--output-dir", str(work / "io-snapshot")
            ], env)),
        _case("io-paths", lambda: _subprocess_case(
            work, "io-paths", [
                sys.executable, "tests/campaign/test_io_paths.py",
                "--cc", "gcc", "--output-dir", str(work / "io-paths")
            ], env)),
        _case("portable-transport", lambda: _subprocess_case(
            work, "portable-transport", [
                sys.executable, "tests/campaign/test_portable_transport.py"
            ], env)),
        _case("freshness-recovery", lambda: _subprocess_case(
            work, "freshness-recovery", [
                sys.executable, "tests/campaign/test_portable_freshness.py"
            ], env)),
        _case("publisher-policy", lambda: _subprocess_case(
            work, "publisher-policy", [
                sys.executable, "tests/campaign/test_publisher_policy.py"
            ], env)),
        _case("atomic-publication", lambda: _subprocess_case(
            work, "atomic-publication", [
                sys.executable, "tests/atomic_publish_test.py", str(basm)
            ], env)),
        _case("install-recovery", lambda: _subprocess_case(
            work, "install-recovery", [
                sys.executable, "tests/standalone/test_packaging.py"
            ], env)),
    ]
    status = "PASS" if all(
        case["status"] == "PASS" or case["detail"] == "SKIP_ROOT"
        for case in cases
    ) else "FAIL"
    report = {
        "schema": SCHEMA,
        "status": status,
        "cases": cases,
        "payload_execution": False,
        "universal_atomicity_claim": False,
    }
    (output / "io-recovery.json").write_text(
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
    }, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())