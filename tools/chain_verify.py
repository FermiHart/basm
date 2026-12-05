#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W28: verify object -> link -> executable -> capsule derivation.

This is the artifact chain.  It is intentionally separate from elftool's
toolchain-custody relation (previous output == next tool).
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Any

from capsule_contract import CapsuleError, load_manifest, verify_capsule
from capsule import verify_signature
from executable_evidence import (
    _ar_members,
    load_evidence,
    verify_evidence,
)
from final_contract import RESULT_SCHEMA as FINAL_CONTRACT_SCHEMA
from link_closure import load_closure, verify_closure
from portable_closure import ClosureError, canonical_json_bytes, parse_json_bytes
from portable_policy import authorize_package, load_anchors
from portable_verify import verify_package
from post_link import verify_post_link

POLICY_SCHEMA = "basm-chain-policy-v1"
RESULT_SCHEMA = "basm-artifact-chain-verification-v1"
_HEX64 = __import__("re").compile(r"[0-9a-f]{64}\Z")
_POLICY_FIELDS = {
    "schema", "version", "name", "lane", "require_explicit_script",
    "require_final_contract", "preserve_object_bytes", "roles",
    "disjoint_role_keys", "require_nx_stack",
    "reject_writable_executable", "expected",
}
_ROLE_FIELDS = {"object", "executable", "capsule"}
_EXPECTED_FIELDS = {"object_packages", "executable_sha256", "capsule_digest"}


class ChainError(ValueError):
    def __init__(self, requirement: str, detail: str = "", checks=None):
        super().__init__(requirement + (": " + detail if detail else ""))
        self.requirement = requirement
        self.detail = detail
        self.checks = checks or []


def _hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def _policy_digest(policy: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(policy)).hexdigest()


def load_policy(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        policy = parse_json_bytes(raw)
    except (OSError, ClosureError) as exc:
        raise ChainError("policy-read", "cannot read chain policy") from exc
    if canonical_json_bytes(policy) != raw:
        raise ChainError("policy-canonical", "chain policy is not canonical")
    if not isinstance(policy, dict) or set(policy) - _POLICY_FIELDS \
            or not {"schema", "version", "name", "lane", "roles"} <= set(policy):
        raise ChainError("policy-fields", "invalid chain policy fields")
    if policy["schema"] != POLICY_SCHEMA or policy["version"] != 1:
        raise ChainError("policy-version", "unsupported chain policy")
    if policy["lane"] != "host-ld":
        raise ChainError("policy-lane", "unsupported chain lane")
    if not isinstance(policy["name"], str) \
            or not 1 <= len(policy["name"].encode()) <= 128:
        raise ChainError("policy-name", "invalid chain policy name")
    if not isinstance(policy["roles"], dict) \
            or set(policy["roles"]) != _ROLE_FIELDS \
            or any(not isinstance(value, str) or not value
                   for value in policy["roles"].values()):
        raise ChainError("policy-roles", "invalid chain roles")
    for field in ("require_explicit_script", "require_final_contract",
                  "preserve_object_bytes", "disjoint_role_keys",
                  "require_nx_stack", "reject_writable_executable"):
        if field in policy and not isinstance(policy[field], bool):
            raise ChainError("policy-flag", "invalid policy flag " + field)
    expected = policy.get("expected", {})
    if not isinstance(expected, dict) or set(expected) - _EXPECTED_FIELDS:
        raise ChainError("policy-expected", "invalid expected identities")
    packages = expected.get("object_packages", [])
    if not isinstance(packages, list) or len(packages) > 64 \
            or any(not _hex64(item) for item in packages):
        raise ChainError("policy-expected", "invalid expected object packages")
    for field in ("executable_sha256", "capsule_digest"):
        if field in expected and expected[field] is not None \
                and not _hex64(expected[field]):
            raise ChainError("policy-expected", "invalid expected digest")
    return policy


def validate_graph(nodes: list[str], edges: list[tuple[str, str, str]]) -> None:
    """Reject duplicate identities, broken links and cycles."""
    if len(nodes) != len(set(nodes)):
        raise ChainError("graph-duplicate", "duplicate artifact identity")
    known = set(nodes)
    adjacency = {node: [] for node in nodes}
    indegree = {node: 0 for node in nodes}
    for source, target, kind in edges:
        if source not in known or target not in known:
            raise ChainError("graph-link", "edge references unknown artifact")
        if not isinstance(kind, str) or not kind:
            raise ChainError("graph-link", "invalid edge kind")
        adjacency[source].append(target)
        indegree[target] += 1
    queue = [node for node in nodes if indegree[node] == 0]
    visited = 0
    while queue:
        node = queue.pop()
        visited += 1
        for child in adjacency[node]:
            indegree[child] -= 1
            if indegree[child] == 0:
                queue.append(child)
    if visited != len(nodes):
        raise ChainError("graph-cycle", "artifact derivation graph contains a cycle")


def _member(manifest: dict[str, Any], member_id: str) -> dict[str, Any]:
    for member in manifest["members"]:
        if member["id"] == member_id:
            return member
    raise ChainError("capsule-member", "missing member " + member_id)


def _write_member(capsule: Path, member: dict[str, Any],
                  destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes((capsule / member["path"]).read_bytes())


def _reconstruct(capsule: Path, manifest: dict[str, Any],
                 closure: dict[str, Any], work: Path) -> dict[str, Path]:
    base = work / "base"
    base.mkdir()
    for index, item in enumerate(closure["inputs"]):
        member = _member(manifest, f"link-input-{index:04d}")
        if member["sha256"] != item["sha256"] \
                or member["size"] != item["size"]:
            raise ChainError("link-input", "capsule input differs from closure")
        relative = Path(item["path"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ChainError("link-input", "closure input is not relocatable")
        _write_member(capsule, member, base / relative)
    map_member = _member(manifest, "link-map")
    if map_member["sha256"] != closure["map"]["sha256"] \
            or map_member["size"] != closure["map"]["size"]:
        raise ChainError("link-map", "capsule map differs from closure")
    map_path = Path(closure["map"]["path"])
    if map_path.is_absolute() or ".." in map_path.parts:
        raise ChainError("link-map", "map path is not relocatable")
    _write_member(capsule, map_member, base / map_path)
    linker_path = Path(closure["linker"]["path"])
    if not linker_path.is_absolute():
        if ".." in linker_path.parts:
            raise ChainError("link-tool", "linker path is not relocatable")
        tool_member = _member(manifest, "link-tool")
        if tool_member["sha256"] != closure["linker"]["sha256"] \
                or tool_member["size"] != closure["linker"]["size"]:
            raise ChainError("link-tool", "capsule linker differs from closure")
        _write_member(capsule, tool_member, base / linker_path)
    executable_member = next(member for member in manifest["members"]
                             if member["role"] == "executable")
    output = Path(closure["output"]["path"])
    if output.is_absolute() or ".." in output.parts:
        raise ChainError("link-output", "output path is not relocatable")
    if executable_member["sha256"] != closure["output"]["sha256"] \
            or executable_member["size"] != closure["output"]["size"]:
        raise ChainError("link-output", "capsule executable differs from closure")
    _write_member(capsule, executable_member, base / output)
    closure_path = work / "closure.json"
    _write_member(capsule, _member(manifest, "link-closure"), closure_path)
    evidence_path = work / "executable-evidence.json"
    _write_member(capsule, _member(manifest, "executable-evidence"),
                  evidence_path)
    post_path = work / "post-link-result.json"
    _write_member(capsule, _member(manifest, "post-link-result"), post_path)
    return {
        "base": base,
        "closure": closure_path,
        "evidence": evidence_path,
        "post_link": post_path,
        "image": base / output,
    }


def _object_packages(packages: list[Path], anchors: dict[str, Any],
                     role: str, now: int | None) -> dict[str, dict[str, Any]]:
    result = {}
    for package in packages:
        base = verify_package(package)
        if base["decision"] != "admit":
            raise ChainError("object-integrity",
                             "; ".join(base.get("reasons", [])))
        authorized = authorize_package(package, anchors, role, now)
        if authorized["decision"] != "admit":
            raise ChainError("object-authority",
                             "; ".join(authorized.get("reasons", [])))
        if authorized["package_digest"] != base["package_digest"]:
            raise ChainError("object-identity", "package digest mismatch")
        digest = base["object_sha256"]
        if digest in result:
            raise ChainError("object-duplicate", "two packages name one object")
        result[digest] = {
            "package_digest": base["package_digest"],
            "object_sha256": digest,
            "signer_key_id": authorized["authorized_anchor"]["key_id"],
        }
    return result


def _match_objects(evidence: dict[str, Any], closure: dict[str, Any],
                   base: Path, packages: dict[str, dict[str, Any]]) -> None:
    expected = []
    for item in closure["inputs"]:
        if item["kind"] != "object":
            continue
        package = packages.get(item["sha256"])
        if not package:
            raise ChainError("object-link", "object has no package: " + item["path"])
        expected.append(("input", item["path"], item["sha256"],
                         item["size"], package["package_digest"]))
    for member in closure["archive_members"]:
        archive = Path(member["archive"])
        if not archive.is_absolute():
            archive = base / archive
        contents = _ar_members(archive)
        if member["member"] not in contents:
            raise ChainError("object-link", "archive member is missing")
        data = contents[member["member"]]
        digest = hashlib.sha256(data).hexdigest()
        package = packages.get(digest)
        if not package:
            raise ChainError("object-link",
                             "archive member has no package: " + member["member"])
        expected.append(("archive-member",
                         member["archive"] + "(" + member["member"] + ")",
                         digest, len(data), package["package_digest"]))
    actual = sorted(
        (item["source"], item["path"], item["sha256"],
         item["size"], item["package_digest"])
        for item in evidence["objects"])
    expected.sort()
    if actual != expected:
        raise ChainError("object-link", "evidence objects differ from closure packages")
    used = {item["package_digest"] for item in evidence["objects"]}
    supplied = {item["package_digest"] for item in packages.values()}
    if used != supplied:
        raise ChainError("object-link", "unused or substituted object package")
    evidence_packages = {
        item["package_digest"]: item["signer_key_id"]
        for item in evidence["packages"]
    }
    actual_packages = {
        item["package_digest"]: item["signer_key_id"]
        for item in packages.values()
    }
    if evidence_packages != actual_packages:
        raise ChainError("object-link", "package signer identities differ")


def _disjoint_roles(anchors: dict[str, Any], roles: dict[str, str],
                    signer_ids: dict[str, set[str]]) -> None:
    seen = {}
    for role in roles.values():
        for key in anchors["keys"]:
            if key["role"] != role:
                continue
            if key["key_id"] in seen and seen[key["key_id"]] != role:
                raise ChainError("role-disjoint",
                                 "one key is authorized for multiple roles")
            seen[key["key_id"]] = role
    stages = {}
    for stage, identities in signer_ids.items():
        for key_id in identities:
            if key_id in stages and stages[key_id] != stage:
                raise ChainError("role-disjoint",
                                 "one key signed multiple chain stages")
            stages[key_id] = stage


def verify_chain(capsule: Path, packages: list[Path],
                 anchors: dict[str, Any], policy: dict[str, Any],
                 now: int | None = None,
                 contract: Path | None = None,
                 target: Path | None = None,
                 source: Path | None = None,
                 object_receipt: Path | None = None) -> dict[str, Any]:
    checks: list[dict[str, str]] = []

    def check(name: str, detail: str = "") -> None:
        checks.append({"requirement": name, "status": "PASS", "detail": detail})

    try:
        capsule_info = verify_capsule(capsule)
        check("capsule-closure")
        manifest = load_manifest(capsule / "manifest.json")
        closure_member = _member(manifest, "link-closure")
        closure = load_closure_from_member(capsule, closure_member)
        if policy.get("require_explicit_script", False) \
                and not closure["scripts"]:
            raise ChainError("explicit-script", "chain policy requires a script")
        check("explicit-script")

        signature = verify_signature(
            capsule, anchors, role=policy["roles"]["capsule"], now=now)
        check("capsule-signature")

        with tempfile.TemporaryDirectory(prefix="basm-chain-") as temporary:
            work = Path(temporary)
            paths = _reconstruct(capsule, manifest, closure, work)
            verify_closure(paths["closure"], paths["base"])
            check("link-closure")
            if paths["closure"].read_bytes() != canonical_json_bytes(closure):
                raise ChainError("closure-identity", "closure encoding differs")
            closure_digest = hashlib.sha256(
                canonical_json_bytes(closure)).hexdigest()

            evidence = load_evidence(paths["evidence"])
            if evidence["closure_sha256"] != closure_digest:
                raise ChainError("executable-closure", "evidence names another closure")
            evidence_result = verify_evidence(
                evidence, paths["base"], anchors,
                role=policy["roles"]["executable"], now=now,
                executable=paths["image"])
            check("executable-evidence")

            package_map = _object_packages(
                packages, anchors, policy["roles"]["object"], now)
            _match_objects(evidence, closure, paths["base"], package_map)
            check("object-derivation")

            stored_post = load_json(paths["post_link"])
            computed_post = verify_post_link(
                paths["image"], paths["evidence"], paths["base"], anchors,
                role=policy["roles"]["executable"], now=now,
                closure=paths["closure"])
            if stored_post != computed_post:
                raise ChainError("post-link", "stored post-link result differs")
            check("post-link")

            image_digest = evidence_result["executable_sha256"]
            if computed_post["image"]["sha256"] != image_digest:
                raise ChainError("image-identity", "post-link image differs")
            if policy.get("reject_writable_executable", True):
                for segment in computed_post["segments"]:
                    if segment["type"] == 1 and segment["flags"] & 3 == 3:
                        raise ChainError("wx-segment", "writable executable segment")
            if policy.get("require_nx_stack", True):
                for segment in computed_post["segments"]:
                    if segment["type"] == 0x6474E551 and segment["flags"] & 1:
                        raise ChainError("exec-stack", "executable stack")
            check("image-policy")

            final_result = None
            if policy.get("require_final_contract", False):
                final_member = _member(manifest, "final-contract-result")
                final_path = work / "final-contract-result.json"
                _write_member(capsule, final_member, final_path)
                stored_final = load_json(final_path)
                if not isinstance(stored_final, dict) \
                        or stored_final.get("schema") != FINAL_CONTRACT_SCHEMA \
                        or stored_final.get("status") != "VERIFIED_WITHIN_MODEL":
                    raise ChainError("final-contract", "invalid final contract result")
                if contract is None:
                    raise ChainError("final-contract", "contract is required")
                from final_contract import check_final_image
                computed_final = check_final_image(
                    paths["image"], paths["post_link"], contract,
                    target, source, object_receipt)
                if stored_final != computed_final:
                    raise ChainError("final-contract",
                                     "stored final contract differs")
                if computed_final.get("status") != "VERIFIED_WITHIN_MODEL":
                    raise ChainError("final-contract",
                                     "final contract is not verified")
                if policy.get("preserve_object_bytes", False):
                    if object_receipt is None:
                        raise ChainError("preserve-object",
                                         "object receipt is required")
                    preservation = computed_final.get("preservation")
                    if not isinstance(preservation, dict) \
                            or preservation.get("verified") is not True:
                        raise ChainError("preserve-object",
                                         "final bytes are not preserved")
                    receipt = load_json(object_receipt)
                    if not isinstance(receipt, dict) \
                            or receipt.get("inputs", {}).get("object_sha256") \
                            not in package_map:
                        raise ChainError("preserve-object",
                                         "object receipt names another object")
                final_result = computed_final
                check("final-contract")

            expected = policy.get("expected", {})
            supplied_packages = sorted(
                item["package_digest"] for item in package_map.values())
            if expected.get("object_packages") and sorted(
                    expected["object_packages"]) != supplied_packages:
                raise ChainError("expected-objects", "object packages differ")
            if expected.get("executable_sha256") \
                    and expected["executable_sha256"] != image_digest:
                raise ChainError("expected-image", "executable differs")
            if expected.get("capsule_digest") \
                    and expected["capsule_digest"] != capsule_info["capsule_digest"]:
                raise ChainError("expected-capsule", "capsule differs")
            check("expected-identities")

            if policy.get("disjoint_role_keys", False):
                signer_ids = {
                    "object": {item["signer_key_id"]
                               for item in package_map.values()},
                    "executable": {evidence_result["signer_key_id"]},
                    "capsule": {signature["signature"]["key_id"]},
                }
                _disjoint_roles(anchors, policy["roles"], signer_ids)
                check("role-disjoint")

            nodes = [
                "capsule:" + capsule_info["capsule_digest"],
                "image:" + image_digest,
                "link:" + closure_digest,
            ]
            edges = [
                ("link:" + closure_digest, "image:" + image_digest,
                 "derives-from"),
                ("image:" + image_digest,
                 "capsule:" + capsule_info["capsule_digest"], "contains"),
            ]
            for digest in sorted(package_map):
                nodes.append("object:" + digest)
                edges.append(("object:" + digest,
                              "link:" + closure_digest, "derives-from"))
            if final_result is not None:
                analysis_id = "analysis:" + hashlib.sha256(
                    canonical_json_bytes(final_result)).hexdigest()
                nodes.append(analysis_id)
                edges.append((analysis_id, "image:" + image_digest,
                              "checked-by"))
            validate_graph(nodes, edges)
            check("graph")

            result = {
                "schema": RESULT_SCHEMA,
                "decision": "admit",
                "policy": {
                    "name": policy["name"],
                    "digest": _policy_digest(policy),
                },
                "anchors_digest": hashlib.sha256(
                    canonical_json_bytes(anchors)).hexdigest(),
                "stages": {
                    "objects": [package_map[key] for key in sorted(package_map)],
                    "link": {
                        "closure_sha256": closure_digest,
                        "executable_sha256": image_digest,
                        "signer_key_id": evidence_result["signer_key_id"],
                    },
                    "image": {
                        "sha256": image_digest,
                        "entry": computed_post["image"]["entry"],
                        "segments": computed_post["image"]["segments"],
                    },
                    "capsule": {
                        "digest": capsule_info["capsule_digest"],
                        "signer_key_id": signature["signature"]["key_id"],
                    },
                    "analysis": {
                        "verified": final_result is not None,
                        "code_sha256": final_result["function"]["code_sha256"]
                        if final_result else None,
                    },
                },
                "links": [
                    {"from": source, "to": target, "kind": kind}
                    for source, target, kind in edges
                ],
                "toolchain_custody": "not-used-as-artifact-derivation",
                "execution": "NOT_PERFORMED",
                "checks": checks,
                "reasons": [],
            }
            result["decision_digest"] = hashlib.sha256(
                canonical_json_bytes(result)).hexdigest()
            return result
    except ChainError as exc:
        exc.checks = checks
        raise
    except (CapsuleError, ClosureError, OSError, ValueError, KeyError,
            TypeError) as exc:
        raise ChainError("chain", str(exc), checks) from exc


def load_closure_from_member(capsule: Path,
                             member: dict[str, Any]) -> dict[str, Any]:
    try:
        raw = (capsule / member["path"]).read_bytes()
        closure = parse_json_bytes(raw)
    except (OSError, ClosureError) as exc:
        raise ChainError("closure-read", "cannot read closure") from exc
    if canonical_json_bytes(closure) != raw:
        raise ChainError("closure-canonical", "closure is not canonical")
    return closure


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ChainError("json", "cannot read JSON") from exc


def evaluate_chain(capsule: Path, packages: list[Path],
                   anchors: dict[str, Any], policy: dict[str, Any],
                   **kwargs) -> dict[str, Any]:
    try:
        return verify_chain(capsule, packages, anchors, policy, **kwargs)
    except ChainError as exc:
        return {
            "schema": RESULT_SCHEMA,
            "decision": "reject",
            "checks": exc.checks,
            "reasons": [str(exc)],
            "execution": "NOT_PERFORMED",
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="verify a complete artifact chain")
    verify.add_argument("--capsule", required=True, type=Path)
    verify.add_argument("--object-package", action="append", default=[],
                        type=Path)
    verify.add_argument("--anchors", required=True, type=Path)
    verify.add_argument("--policy", required=True, type=Path)
    verify.add_argument("--now", type=int)
    verify.add_argument("--contract", type=Path)
    verify.add_argument("--target", type=Path)
    verify.add_argument("--source", type=Path)
    verify.add_argument("--object-receipt", type=Path)
    args = parser.parse_args(argv)
    try:
        policy = load_policy(args.policy)
        anchors = load_anchors(args.anchors)
        result = verify_chain(
            args.capsule, args.object_package, anchors, policy,
            now=args.now, contract=args.contract, target=args.target,
            source=args.source, object_receipt=args.object_receipt)
        print(json.dumps(result, sort_keys=True))
        return 0
    except ChainError as exc:
        print(json.dumps({
            "schema": RESULT_SCHEMA,
            "decision": "reject",
            "reasons": [str(exc)],
            "checks": exc.checks,
            "execution": "NOT_PERFORMED",
        }), file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({
            "schema": RESULT_SCHEMA,
            "decision": "reject",
            "reasons": [str(exc)],
            "execution": "NOT_PERFORMED",
        }), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())