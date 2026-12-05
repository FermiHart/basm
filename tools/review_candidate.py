#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W39: independent candidate review and operational readiness."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

from qualify_candidate import _run, _source_identity, _sha256

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "basm-independent-review-v1"


def run_review(output: Path, basm: Path, compat: Path, elftool: Path,
               include_gate: bool = True) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    source = _source_identity()
    env = dict(os.environ, LC_ALL="C", SOURCE_DATE_EPOCH="0",
               BASM=str(compat), PUBLIC=str(basm), ELFTOOL=str(elftool))
    py = sys.executable
    specs = [
        ("product-flow", [py, "tests/campaign/test_product_flow.py"], env),
        ("trust-negative", [py, "tests/campaign/test_trust_negative.py"], env),
        ("portable-negative", [py, "tests/campaign/test_portable_negative.py"], env),
        ("portable-migration", [py, "tests/campaign/test_portable_migration.py"], env),
        ("chain-checkpoint", [py, "tests/campaign/test_chain_checkpoint.py"], env),
        ("capsule-consume", [py, "tests/campaign/test_capsule_consume.py"], env),
        ("io-recovery", [py, "tests/campaign/test_io_recovery.py"], env),
        ("review-regressions", [py, "tests/campaign/test_review_regressions.py",
                                "--basm", str(basm),
                                "--json", str(output / "review-regressions.json")], env),
        ("contracts", [py, "tests/campaign/test_contracts.py"],
         dict(env, BASM_CANDIDATE=str(basm))),
        ("relocation-nasm", [py, "tests/campaign/relocation_nasm_test.py",
                             "--basm", str(basm), "--nasm",
                             __import__("shutil").which("nasm") or "/usr/bin/nasm",
                             "--wave", "4", "--output-dir",
                             str(output / "relocations")], env),
        ("cli", [py, "tests/standalone/test_cli.py", "--basm", str(basm),
                 "--compat", str(compat)], env),
        ("batch", [py, "tests/campaign/test_batch.py", "--basm", str(compat)], env),
        ("generation-version", [py, "tests/campaign/test_generation_version.py",
                                "--basm", str(compat)], env),
        ("packaging", [py, "tests/standalone/test_packaging.py"], env),
        ("package-reproduction", [py, "tests/campaign/test_reproduce_package.py"], env),
    ]
    cases = []
    if include_gate:
        gate = _run(output, "review-standalone-gate", [
            py, "tools/check_standalone.py", "--basm", str(basm),
            "--compat", str(compat), "--elftool", str(elftool),
            "--output", str(output / "checks.json"),
        ], env, timeout=900)
        gate["command"] = "check_standalone.py"
        cases.append(gate)
    for name, argv, child_env in specs:
        record = _run(output, "review-" + name, argv, child_env, timeout=900)
        record["command"] = " ".join(str(item) for item in argv)
        cases.append(record)

    blocking = [case["case"] for case in cases if case["status"] != "PASS"]
    nonblocking = [
        "N05/N07 legacy parity divergences (12 cases) remain optional and documented in W38",
        "W01 optional diagnostics: newfunctionsize, notype-extent and related parity gates",
        "diff_test.sh has a hardcoded /Users/admin path and is not qualified here",
        "sovereign, BearLinker, Beyond/guest and AP/lab lanes are UNAVAILABLE",
        "LeakSanitizer was not run (detect_leaks=0)",
        "host memfd execution is a reviewed fixture only; sandbox:none",
        "source packages exclude raw wave evidence; wave contracts remain included",
    ]
    w38_report = ROOT / "docs/waves/w38/evidence/qualification.json"
    w38_status = None
    if w38_report.is_file():
        w38_status = json.loads(w38_report.read_text()).get("status")
    status = "PASS" if not blocking else "FAIL"
    report = {
        "schema": SCHEMA,
        "status": status,
        "verdict": "READY_WITH_LIMITATIONS" if status == "PASS" else "BLOCKED",
        "source": source,
        "binaries": {
            "basm": _sha256(basm),
            "basm_compat": _sha256(compat),
            "elftool": _sha256(elftool),
        },
        "w38_report_status": w38_status,
        "cases": cases,
        "blocking_defects": blocking,
        "nonblocking_limitations": nonblocking,
        "payload_execution": "reviewed-host-fixtures-only",
        "remote_publication": False,
    }
    (output / "review.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    (output / "REVIEW.md").write_text(_markdown(report))
    return report


def _markdown(report: dict[str, Any]) -> str:
    lines = [
        "# W39 — Revisão independente do candidato",
        "",
        f"**Resultado:** {report['status']} — {report['verdict']}",
        f"**Commit:** `{report['source']['commit']}`",
        f"**Digest da fonte:** `{report['source']['source_digest']}`",
        "",
        "## Identidades",
        "",
        "| Item | SHA-256 |",
        "|---|---|",
    ]
    for name, digest in sorted(report["binaries"].items()):
        lines.append(f"| `{name}` | `{digest}` |")
    lines += [
        "",
        "## Resultados reproduzidos",
        "",
        "| Caso | Resultado | Comando |",
        "|---|---|---|",
    ]
    for case in report["cases"]:
        lines.append(
            f"| `{case['case']}` | {case['status']} | "
            f"`{case.get('command', 'check_standalone.py')}` |")
    lines += [
        "",
        "## Bloqueios",
        "",
    ]
    if report["blocking_defects"]:
        lines.extend(f"- {item}" for item in report["blocking_defects"])
    else:
        lines.append("Nenhum bloqueio de código incorreto aceito, admissão "
                     "forjada, perda de dados ou quebra de compatibilidade "
                     "foi observado nos casos reproduzidos.")
    lines += [
        "",
        "## Limitações não bloqueantes",
        "",
    ]
    lines.extend(f"- {item}" for item in report["nonblocking_limitations"])
    lines += [
        "",
        "## Decisão",
        "",
        "O candidato está pronto para o checkpoint local W40 com as limitações "
        "acima. Nenhuma aprovação de release ou execução segura é inferida.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--basm", required=True, type=Path)
    parser.add_argument("--compat", required=True, type=Path)
    parser.add_argument("--elftool", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--skip-gate", action="store_true")
    args = parser.parse_args(argv)
    report = run_review(args.output.resolve(), args.basm.resolve(),
                        args.compat.resolve(), args.elftool.resolve(),
                        include_gate=not args.skip_gate)
    print(json.dumps({
        "schema": report["schema"],
        "status": report["status"],
        "verdict": report["verdict"],
        "cases": len(report["cases"]),
        "blocking": len(report["blocking_defects"]),
    }, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())