#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W25: re-run the closed leaf-function model on final linked bytes."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any

from contract_check import (
    FORMS,
    LIMITS,
    MODEL,
    Refusal,
    analyze,
    canonical,
    decode,
    instruction_json,
    load_json,
    parse_contract,
    parse_target,
    read_bounded,
    refuse,
    sha,
)
from elf_image import ELFImageError, read_image

RESULT_SCHEMA = "bearbasm-final-image-contract-result-v1"
OBJECT_RESULT_SCHEMA = "bearbasm-contract-result-v1"
POST_LINK_SCHEMA = "basm-post-link-verification-v1"


def _model(checker_hash: str, final_checker_hash: str) -> dict[str, Any]:
    return {
        "id": MODEL,
        "checker_sha256": checker_hash,
        "forms_sha256": sha(canonical(FORMS)),
        "final_checker_sha256": final_checker_hash,
    }


def _load_post_link(path: Path, image_sha256: str) -> tuple[dict[str, Any], str]:
    raw = read_bounded(path, LIMITS["receipt_bytes"])
    result = load_json(raw)
    if not isinstance(result, dict) \
            or result.get("schema") != POST_LINK_SCHEMA \
            or result.get("decision") != "admit" \
            or result.get("mode") != "evidence-bound" \
            or result.get("derivation_verified") is not True:
        refuse("POST_LINK_EVIDENCE",
               "Final-image analysis requires evidence-bound post-link verification",
               status="UNPROVEN")
    if not isinstance(result.get("image"), dict) \
            or result["image"].get("sha256") != image_sha256:
        refuse("POST_LINK_IMAGE", "Post-link result names a different image")
    return result, sha(raw)


def _preservation(expected: dict[str, Any] | None, model: dict[str, Any],
                  contract_bytes: bytes, target_bytes: bytes,
                  source_bytes: bytes | None, function: dict[str, Any],
                  code_sha256: str) -> dict[str, Any]:
    if expected is None:
        return {"required": False, "verified": None}
    if not isinstance(expected, dict) \
            or expected.get("schema") != OBJECT_RESULT_SCHEMA \
            or expected.get("status") != "VERIFIED_WITHIN_MODEL":
        refuse("OBJECT_RECEIPT", "Expected object receipt is not an accepted result")
    expected_model = expected.get("model")
    if not isinstance(expected_model, dict) \
            or expected_model.get("id") != model["id"] \
            or expected_model.get("checker_sha256") != model["checker_sha256"] \
            or expected_model.get("forms_sha256") != model["forms_sha256"]:
        refuse("OBJECT_RECEIPT_MODEL", "Object receipt uses another checker or model")
    inputs = expected.get("inputs")
    if not isinstance(inputs, dict) \
            or inputs.get("contract_sha256") != sha(contract_bytes) \
            or inputs.get("target_sha256") != sha(target_bytes) \
            or inputs.get("source_sha256") != (sha(source_bytes) if source_bytes is not None else None):
        refuse("OBJECT_RECEIPT_INPUTS", "Object receipt uses different contract, target or source")
    expected_function = expected.get("function")
    if not isinstance(expected_function, dict) \
            or expected_function.get("name") != function["name"] \
            or expected_function.get("size") != function["size"]:
        refuse("OBJECT_RECEIPT_FUNCTION", "Object receipt names a different function")
    preserved = expected_function.get("code_sha256") == code_sha256
    return {
        "required": True,
        "verified": preserved,
        "object_receipt_sha256": sha(canonical(expected)),
        "object_code_sha256": expected_function.get("code_sha256"),
        "final_code_sha256": code_sha256,
    }


def check_final_image(image_path: Path, post_link_result: Path,
                      contract_path: Path, target_path: Path | None = None,
                      source_path: Path | None = None,
                      object_receipt_path: Path | None = None,
                      expected_path: Path | None = None) -> dict[str, Any]:
    image_path = Path(image_path)
    post_link_result = Path(post_link_result)
    contract_path = Path(contract_path)
    target_path = Path(target_path) if target_path else None
    source_path = Path(source_path) if source_path else None
    object_receipt_path = Path(object_receipt_path) if object_receipt_path else None
    expected_path = Path(expected_path) if expected_path else None
    checker_hash = sha(read_bounded(Path(__file__).with_name("contract_check.py"),
                                    LIMITS["object_bytes"]))
    final_checker_hash = sha(read_bounded(Path(__file__),
                                          LIMITS["object_bytes"]))
    model = _model(checker_hash, final_checker_hash)
    result: dict[str, Any] = {
        "schema": RESULT_SCHEMA,
        "model": model,
        "status": "REJECTED",
        "diagnostics": [],
        "functional_result": "NOT_CHECKED",
        "execution": "NOT_PERFORMED",
    }
    try:
        image = read_image(image_path)
        if image.size > LIMITS["object_bytes"]:
            refuse("IMAGE_LIMIT", "Final image exceeds the fixed byte limit")
        if image.elf_type != 2 or image.dynamic:
            refuse("IMAGE_PROFILE",
                   "Final-image contract requires a static ET_EXEC image",
                   status="UNPROVEN")
        post_link, post_link_sha256 = _load_post_link(post_link_result,
                                                      image.sha256)
        contract_bytes = read_bounded(contract_path, LIMITS["contract_bytes"])
        target_bytes = read_bounded(target_path, LIMITS["target_bytes"]) \
            if target_path else canonical({
                "schema": "bearbasm-contract-target-v1",
                "domain": "hosted-user",
                "features": ["base"],
                "os_state": {},
            })
        source_bytes = read_bounded(source_path, LIMITS["source_bytes"]) \
            if source_path else None
        contract = parse_contract(contract_bytes)
        target = parse_target(target_bytes)
        locations = {}
        source_label = None
        if "source" in contract:
            if source_bytes is None \
                    or sha(source_bytes) != contract["source"]["sha256"]:
                refuse("SOURCE_BINDING",
                       "The declared source identity requires the matching --source input")
            source_label = contract["source"]["label"]
            locations = {item["offset"]: item["line"]
                         for item in contract["source"]["locations"]}
            line_count = source_bytes.count(b"\n") + 1
            if any(line > line_count for line in locations.values()):
                refuse("SOURCE_MAP_LINE",
                       "Source map names a line beyond the supplied source")

        symbol = image.function(contract["function"])
        if symbol["binding"] != 1:
            refuse("FUNCTION_KIND", "A defined global STT_FUNC is required")
        section = image.sections[symbol["section"]]
        if section["type"] != 1 or section["flags"] & 7 != 6:
            refuse("FUNCTION_SECTION",
                   "Function must be in allocated, executable, non-writable PROGBITS")
        code = image.data[symbol["file_offset"]:symbol["file_offset"] + symbol["size"]]
        if len(code) != symbol["size"]:
            refuse("FUNCTION_RANGE", "Function bytes are outside the image")
        code_hash = sha(code)
        function = {
            "name": contract["function"],
            "section": section["name"],
            "section_offset": symbol["value"] - section["addr"],
            "virtual_address": symbol["value"],
            "file_offset": symbol["file_offset"],
            "size": len(code),
            "code_sha256": code_hash,
        }
        result["inputs"] = {
            "image_sha256": image.sha256,
            "post_link_sha256": post_link_sha256,
            "contract_sha256": sha(contract_bytes),
            "target_sha256": sha(target_bytes),
            "source_sha256": sha(source_bytes) if source_bytes is not None else None,
        }
        result["post_link"] = {
            "schema": post_link["schema"],
            "mode": post_link["mode"],
            "derivation_verified": True,
            "evidence": post_link.get("evidence"),
        }
        result["function"] = function
        expected_object = None
        if object_receipt_path:
            expected_object = load_json(read_bounded(
                object_receipt_path, LIMITS["receipt_bytes"]))
        preservation = _preservation(expected_object, model, contract_bytes,
                                     target_bytes, source_bytes, function,
                                     code_hash)
        result["preservation"] = preservation
        if preservation["required"] and not preservation["verified"]:
            refuse("OBJECT_BYTES_NOT_PRESERVED",
                   "Final function bytes differ from the object receipt")
        if expected_path:
            expected = load_json(read_bounded(expected_path,
                                              LIMITS["receipt_bytes"]))
            if not isinstance(expected, dict) \
                    or expected.get("schema") != RESULT_SCHEMA \
                    or expected.get("status") != "VERIFIED_WITHIN_MODEL":
                refuse("RECEIPT_FORMAT",
                       "Expected final-image receipt is not accepted")
            different = [key for key in
                         ("model", "inputs", "function", "post_link", "preservation")
                         if expected.get(key) != result[key]]
            if different:
                refuse("RECEIPT_IDENTITY",
                       "Final image, contract, target, source, checker or post-link identity differs",
                       details={"changed_groups": different})
        instructions = decode(code)
        if any(offset not in instructions for offset in locations):
            refuse("SOURCE_MAP_OFFSET",
                   "Declared source offset is not an independently decoded instruction start")
        adapter = SimpleNamespace(selected={"value": symbol["value"]},
                                  start=symbol["file_offset"], code=code)
        result["instructions"] = [
            instruction_json(instruction, adapter, locations)
            for instruction in instructions.values()
        ]
        analysis = analyze(instructions, contract, target)
        result.update(
            status="VERIFIED_WITHIN_MODEL",
            analysis=analysis,
            properties={
                "stack_balance": "VERIFIED_WITHIN_MODEL",
                "callee_saved": "VERIFIED_WITHIN_MODEL",
                "declared_clobbers": "VERIFIED_WITHIN_MODEL",
                "direction_flag_at_return": "VERIFIED_WITHIN_MODEL",
                "cpu_requirements": "VERIFIED_AGAINST_DECLARED_TARGET",
                "functional_result": "NOT_CHECKED",
                "final_image_bytes": "REANALYZED",
            },
            preconditions=[
                "Entry is exactly the selected global STT_FUNC in the final static ET_EXEC image",
                "The symbol table and final-image evidence bind the analyzed bytes",
                "Entry RSP is 8 modulo 16, points to a valid trusted return address, and DF is clear",
                f"At least {analysis['max_stack_bytes']} bytes below entry RSP are private readable/writable stack",
                "Declared target CPU/OS configuration is established by the consumer",
                "No asynchronous modification of code, stack, saved registers, or execution environment",
            ],
            limits={
                "checked_region": "one relocation-free acyclic leaf function in a static final image",
                "branch_analysis": "both successors, including infeasible paths; conservative refusal is possible",
                "source_mapping": "declared diagnostic hint; source hash checked, source-to-byte correspondence NOT proved",
                "outside_scope": [
                    "functional correctness", "general memory safety",
                    "constant time", "privilege confinement", "signature trust",
                    "fault freedom", "arbitrary x86", "loop invariants",
                    "dynamic linking", "runtime relocation",
                ],
            },
            source_label=source_label,
        )
    except (Refusal, ELFImageError) as error:
        if isinstance(error, Refusal):
            result["status"] = error.status
            diagnostic = {"code": error.code, "message": error.message}
            if error.details:
                diagnostic["details"] = error.details
            result["diagnostics"].append(diagnostic)
        else:
            result["status"] = "UNPROVEN"
            result["diagnostics"].append({
                "code": "ELF_IMAGE", "message": str(error),
            })
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--post-link-result", required=True, type=Path)
    parser.add_argument("--contract", required=True, type=Path)
    parser.add_argument("--target", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--expect-object-receipt", type=Path)
    parser.add_argument("--expect", type=Path)
    args = parser.parse_args(argv)
    result = check_final_image(
        args.image, args.post_link_result, args.contract, args.target,
        args.source, args.expect_object_receipt, args.expect)
    sys.stdout.write(json.dumps(result, sort_keys=True, indent=2,
                                ensure_ascii=True) + "\n")
    return 0 if result.get("status") == "VERIFIED_WITHIN_MODEL" else 1


if __name__ == "__main__":
    import json
    raise SystemExit(main())