#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W36: UX, inspection and automation smoke checks."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

from product_flow import run_flow

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "basm-ux-check-v1"


def _case(name: str, argv: list[str], *, cwd: Path | None = None,
          env: dict[str, str] | None = None, expected: int = 0,
          json_stdout: bool = False, contains: tuple[str, ...] = (),
          absent: tuple[str, ...] = ()) -> dict[str, Any]:
    result = subprocess.run(argv, cwd=cwd or ROOT, env=env,
                            capture_output=True, text=True, timeout=60)
    ok = result.returncode == expected and "Traceback" not in result.stderr
    payload = None
    if json_stdout and result.stdout:
        try:
            payload = json.loads(result.stdout)
        except ValueError:
            ok = False
    if json_stdout and expected != 0 and result.stderr:
        try:
            json.loads(result.stderr)
        except ValueError:
            ok = False
    for text in contains:
        if text not in result.stdout:
            ok = False
    for text in absent:
        if text in result.stdout:
            ok = False
    return {
        "case": name,
        "status": "PASS" if ok else "FAIL",
        "returncode": result.returncode,
        "expected": expected,
        "stdout_sha256": __import__("hashlib").sha256(
            result.stdout.encode()).hexdigest(),
        "stderr_sha256": __import__("hashlib").sha256(
            result.stderr.encode()).hexdigest(),
        "payload": payload,
    }


def run_checks(output: Path, basm: Path, elftool: Path) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, LC_ALL="C", SOURCE_DATE_EPOCH="0",
               BASM=str(basm), ELFTOOL=str(elftool))
    cases = [
        _case("basm-help", [str(basm), "--help"], env=env,
              contains=("Usage:", "--emit-attestation-v4")),
        _case("basm-version", [str(basm), "--version"], env=env,
              contains=("BearBasm",)),
        _case("basm-capabilities", [str(basm), "--capabilities"], env=env,
              json_stdout=True),
    ]

    source = output / "explain.basm"
    source.write_text("bits 64\nsection .text\nglobal _start\n_start: ret\n")
    explained = _case("basm-explain", [
        str(basm), "--target-profile", "public", "--explain",
        "-f", "elf64", "-o", str(output / "explain.o"), str(source),
    ], env=env, json_stdout=True)
    cases.append(explained)
    if explained["payload"]:
        cases.append({
            "case": "explain-unimplemented",
            "status": "PASS" if explained["payload"].get(
                "semantic_verification") == "unimplemented" else "FAIL",
            "returncode": 0,
            "expected": 0,
        })

    flow = run_flow(output / "product", basm)
    consumer = output / "product" / "consumer"
    package = consumer / "evidence [offline]"
    policy = consumer / "policy.json"
    anchors = consumer / "anchors.json"
    receipt = consumer / "receipt.json"
    evaluate = _case("policy-json", [
        sys.executable, "tools/portable_policy.py", "evaluate",
        "--package", str(package), "--policy", str(policy),
        "--anchors", str(anchors),
    ], env=env, json_stdout=True)
    cases.append(evaluate)
    if evaluate["payload"]:
        checks = {item["requirement"] for item in evaluate["payload"]["checks"]}
        cases.append({
            "case": "decision-separates-integrity-signer-policy",
            "status": "PASS" if {"integrity", "signature:producer",
                                  "tool:basm"} <= checks else "FAIL",
            "returncode": 0,
            "expected": 0,
        })
    cases.append(_case("policy-text", [
        sys.executable, "tools/portable_policy.py", "evaluate",
        "--package", str(package), "--policy", str(policy),
        "--anchors", str(anchors), "--format", "text",
    ], env=env, contains=("decision: admit", "PASS integrity",
                          "PASS signature:producer", "PASS tool:basm")))
    receipt_result = _case("receipt-json", [
        sys.executable, "tools/portable_policy.py", "receipt-verify",
        "--receipt", str(receipt), "--anchors", str(anchors),
        "--role", "admission",
    ], env=env, json_stdout=True)
    cases.append(receipt_result)
    if receipt_result["payload"]:
        payload = receipt_result["payload"]
        cases.append({
            "case": "receipt-scope-is-explicit",
            "status": "PASS" if payload.get("admission_revalidated") is False
            and "execution" in payload.get("unverified", []) else "FAIL",
            "returncode": 0,
            "expected": 0,
        })
    cases.append({
        "case": "product-flow-execution-boundary",
        "status": "PASS" if flow["payload_execution"] is False else "FAIL",
        "returncode": 0,
        "expected": 0,
    })

    max_obj = output / "max.o"
    cases.append(_case("contract-object", [
        str(basm), "--target-profile", "public", "-f", "elf64",
        "-o", str(max_obj), "contracts/examples/max_u64.basm",
    ], env=env))
    contract = _case("contract-json", [
        sys.executable, "tools/contract_check.py", "--object", str(max_obj),
        "--contract", "contracts/max_u64.json",
        "--source", "contracts/examples/max_u64.basm",
    ], env=env, json_stdout=True)
    cases.append(contract)
    if contract["payload"]:
        cases.append({
            "case": "contract-functional-not-checked",
            "status": "PASS" if contract["payload"].get(
                "properties", {}).get("functional_result") == "NOT_CHECKED"
            else "FAIL",
            "returncode": 0,
            "expected": 0,
        })
    cases.append(_case("contract-describe", [
        sys.executable, "tools/contract_check.py", "--describe",
    ], env=env, json_stdout=True))

    hello_obj = output / "hello.o"
    hello = output / "hello"
    cases.append(_case("hello-assemble", [
        str(basm), "--target-profile", "public", "-f", "elf64",
        "-o", str(hello_obj), "examples/hello_linux_x86_64.basm",
    ], env=env))
    cases.append(_case("hello-link", [
        "ld", "-o", str(hello), str(hello_obj),
    ], env=env))
    post = _case("post-link-json", [
        sys.executable, "tools/post_link.py", "verify", "--image", str(hello),
    ], env=env, json_stdout=True)
    cases.append(post)
    if post["payload"]:
        cases.append({
            "case": "post-link-execution-boundary",
            "status": "PASS" if post["payload"].get("execution_verified") is False
            and post["payload"].get("functional_result") == "NOT_CHECKED"
            else "FAIL",
            "returncode": 0,
            "expected": 0,
        })

    hyphen = output / "hyphen"
    hyphen.mkdir()
    hyphen_source = hyphen / "-leading.basm"
    hyphen_source.write_text("bits 64\nsection .text\nret\n")
    cases.append(_case("hyphen-source", [
        str(basm), "--target-profile", "public", "-f", "elf64",
        "-o", "./-leading.o", "./-leading.basm",
    ], cwd=hyphen, env=env))
    hyphen_policy = hyphen / "-policy.json"
    hyphen_anchors = hyphen / "-anchors.json"
    shutil.copy2(policy, hyphen_policy)
    shutil.copy2(anchors, hyphen_anchors)
    cases.append(_case("hyphen-policy-paths", [
        sys.executable, "tools/portable_policy.py", "evaluate",
        "--package", str(package), "--policy", str(hyphen_policy),
        "--anchors", str(hyphen_anchors),
    ], env=env, json_stdout=True))

    bad = output / "bad.elf"
    bad.write_bytes(b"not an elf")
    cases.append(_case("bad-elf-error", [
        sys.executable, "tools/post_link.py", "verify", "--image", str(bad),
    ], env=env, expected=1, json_stdout=True))
    cases.append(_case("missing-policy-error", [
        sys.executable, "tools/portable_policy.py", "evaluate",
        "--package", str(package), "--policy", str(output / "missing.json"),
        "--anchors", str(anchors),
    ], env=env, expected=2))
    cases.append(_case("missing-receipt-error", [
        sys.executable, "tools/portable_policy.py", "receipt-verify",
        "--receipt", str(output / "missing-receipt.json"),
        "--anchors", str(anchors),
    ], env=env, expected=2))

    status = "PASS" if all(case["status"] == "PASS" for case in cases) else "FAIL"
    report = {
        "schema": SCHEMA,
        "status": status,
        "cases": cases,
        "payload_execution": False,
    }
    (output / "ux-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--basm", required=True, type=Path)
    parser.add_argument("--elftool", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    report = run_checks(args.output.resolve(), args.basm.resolve(),
                        args.elftool.resolve())
    print(json.dumps({
        "schema": report["schema"],
        "status": report["status"],
        "cases": len(report["cases"]),
    }, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())