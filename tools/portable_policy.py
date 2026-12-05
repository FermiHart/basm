#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W12: external trust anchors and authorized identities.

The anchor store is supplied by the consumer.  Package-embedded keys and
metadata are never promoted to trust anchors.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from portable_closure import (
    ClosureError,
    atomic_write_bytes,
    canonical_json_bytes,
    parse_json_bytes,
)
from portable_verify import (
    VerifyError,
    _load_key,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    verify_package,
)
from portable_evidence import EvidencePathError, PackagePaths

ANCHOR_SCHEMA = "basm-trust-anchors-v1"
_HEX64 = __import__("re").compile(r"[0-9a-f]{64}\Z")
_ID = __import__("re").compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_ROLE = __import__("re").compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_KEY_FIELDS = {"role", "key_id", "public_key", "status", "not_before", "not_after", "revoked"}
_ARTIFACT_FIELDS = {"id", "sha256", "version", "status", "not_before", "not_after", "revoked"}


class AnchorError(ValueError):
    """The external anchor store is invalid."""


def _entry_time_active(entry: dict, now: int | None) -> bool:
    if "not_before" not in entry and "not_after" not in entry:
        return True
    if now is None:
        return False
    if "not_before" in entry and now < entry["not_before"]:
        return False
    if "not_after" in entry and now > entry["not_after"]:
        return False
    return True


def _entry_active(entry: dict, now: int | None = None) -> bool:
    return (entry.get("status") == "active"
            and not entry.get("revoked", False)
            and _entry_time_active(entry, now))


def _validate_common(entry: dict, fields: set, require_role: bool) -> None:
    if not isinstance(entry, dict) or set(entry) - fields:
        raise AnchorError("invalid anchor fields")
    if require_role:
        if "role" not in entry or "key_id" not in entry or "public_key" not in entry:
            raise AnchorError("incomplete key anchor")
        if not isinstance(entry["role"], str) or not _ROLE.fullmatch(entry["role"]):
            raise AnchorError("invalid anchor role")
        if not isinstance(entry["key_id"], str) or not _HEX64.fullmatch(entry["key_id"]):
            raise AnchorError("invalid anchor key id")
        if not isinstance(entry["public_key"], str) or not _HEX64.fullmatch(entry["public_key"]):
            raise AnchorError("invalid anchor public key")
        if __import__("hashlib").sha256(bytes.fromhex(entry["public_key"])).hexdigest() != entry["key_id"]:
            raise AnchorError("anchor key id does not match public key")
    else:
        if "id" not in entry or "sha256" not in entry:
            raise AnchorError("incomplete artifact anchor")
        if not isinstance(entry["id"], str) or not _ID.fullmatch(entry["id"]):
            raise AnchorError("invalid artifact anchor id")
        if not isinstance(entry["sha256"], str) or not _HEX64.fullmatch(entry["sha256"]):
            raise AnchorError("invalid artifact anchor digest")
        if "version" in entry and (not isinstance(entry["version"], str)
                                  or not 1 <= len(entry["version"].encode()) <= 64):
            raise AnchorError("invalid artifact anchor version")
    if "status" not in entry or entry["status"] not in ("active", "revoked"):
        raise AnchorError("invalid anchor status")
    for field in ("not_before", "not_after"):
        if field in entry and (not isinstance(entry[field], int)
                              or isinstance(entry[field], bool)
                              or entry[field] < 0):
            raise AnchorError("invalid anchor time bound")
    if "revoked" in entry and not isinstance(entry["revoked"], bool):
        raise AnchorError("invalid anchor revoked flag")


def load_anchors(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        data = parse_json_bytes(raw)
    except (OSError, ClosureError) as exc:
        raise AnchorError("cannot read anchor store") from exc
    if canonical_json_bytes(data) != raw:
        raise AnchorError("anchor store is not canonical")
    if not isinstance(data, dict) or set(data) != {"schema", "version", "keys", "tools", "contracts", "targets", "checkers"}:
        raise AnchorError("invalid anchor store fields")
    if data["schema"] != ANCHOR_SCHEMA or data["version"] != 1:
        raise AnchorError("unsupported anchor store")
    if not isinstance(data["keys"], list) or not data["keys"]:
        raise AnchorError("anchor store needs at least one key")
    seen = set()
    for key in data["keys"]:
        _validate_common(key, _KEY_FIELDS, True)
        identity = (key["role"], key["key_id"])
        if identity in seen:
            raise AnchorError("duplicate key anchor")
        seen.add(identity)
    for field in ("tools", "contracts", "targets", "checkers"):
        values = data[field]
        if not isinstance(values, list):
            raise AnchorError("invalid anchor list")
        identities = set()
        for entry in values:
            _validate_common(entry, _ARTIFACT_FIELDS, False)
            if entry["id"] in identities:
                raise AnchorError("duplicate artifact anchor")
            identities.add(entry["id"])
    return data


def active_keys(anchors: dict[str, Any], role: str, now: int | None = None) -> list[dict]:
    return sorted(
        [key for key in anchors["keys"]
         if key["role"] == role and _entry_active(key, now)],
        key=lambda key: (key["role"], key["key_id"]),
    )


def find_artifact(anchors: dict[str, Any], kind: str, artifact_id: str,
                  sha256: str | None = None, now: int | None = None) -> dict:
    if kind not in ("tools", "contracts", "targets", "checkers"):
        raise AnchorError("unknown artifact kind")
    matches = [entry for entry in anchors[kind]
               if entry["id"] == artifact_id and _entry_active(entry, now)
               and (sha256 is None or entry["sha256"] == sha256)]
    if len(matches) != 1:
        raise AnchorError("artifact is not uniquely authorized")
    return matches[0]


def authorize_package(package: Path, anchors: dict[str, Any],
                       role: str = "producer", now: int | None = None) -> dict[str, Any]:
    keys = active_keys(anchors, role, now)
    if not keys:
        return {"decision": "reject", "reasons": ["no active anchor for role"],
                "authorized_anchor": None}
    last = None
    for key in keys:
        public = bytes.fromhex(key["public_key"])
        result = verify_package(package, public, role)
        result["authorized_anchor"] = {
            "role": key["role"], "key_id": key["key_id"],
        }
        if result["decision"] == "admit":
            return result
        last = result
    if last is not None:
        last["authorized_anchor"] = None
    return last or {"decision": "reject", "reasons": ["no usable anchor"],
                    "authorized_anchor": None}


POLICY_SCHEMA = "basm-admission-policy-v1"
RECEIPT_SCHEMA = "basm-admission-receipt-v1"
DECISION_SCHEMA = "basm-admission-decision-v1"
_DECISION_FIELDS = {
    "schema", "decision", "policy", "anchors_digest", "now",
    "package_digest", "object_sha256", "proof_sha256", "tool_sha256",
    "checks", "reasons", "decision_digest",
}
_RECEIPT_FIELDS = {
    "schema", "version", "decision", "package", "policy", "anchors_digest",
    "tool_sha256", "analysis", "scope", "unverified", "now", "signature",
}
_RECEIPT_SIGNATURE_FIELDS = {"role", "key_id", "public_key", "signature"}
_ANALYSIS_BINDING_FIELDS = {"contract", "target", "checker", "receipt"}
_RECEIPT_SCOPE = ["integrity", "signature", "admission-policy"]
_RECEIPT_UNVERIFIED = [
    "execution",
    "runtime-confinement",
    "expanded_source_rederivation",
]
_POLICY_FIELDS = {"schema", "version", "name", "composition", "requirements", "validity"}
_REQUIREMENT_FIELDS = {
    "portable_version", "attestation_version", "signatures", "tools",
    "contracts", "targets", "checkers", "analyses",
    "allow_unlisted_members", "expected_digest",
}
_ANALYSIS_PROPERTIES = {"contract", "expanded_source", "execution", "capsule"}


def load_policy(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        policy = parse_json_bytes(raw)
    except (OSError, ClosureError) as exc:
        raise AnchorError("cannot read policy") from exc
    if canonical_json_bytes(policy) != raw:
        raise AnchorError("policy is not canonical")
    if not isinstance(policy, dict) or set(policy) - _POLICY_FIELDS:
        raise AnchorError("invalid policy fields")
    if not {"schema", "version", "name", "composition", "requirements"} <= set(policy):
        raise AnchorError("incomplete policy")
    if policy["schema"] != POLICY_SCHEMA or policy["version"] != 1:
        raise AnchorError("unsupported policy")
    if not isinstance(policy["name"], str) or not 1 <= len(policy["name"].encode()) <= 128:
        raise AnchorError("invalid policy name")
    if policy["composition"] != "all":
        raise AnchorError("unsupported policy composition")
    requirements = policy["requirements"]
    if not isinstance(requirements, dict) or set(requirements) - _REQUIREMENT_FIELDS:
        raise AnchorError("invalid policy requirements")
    if "portable_version" not in requirements or requirements["portable_version"] != 1:
        raise AnchorError("policy requires portable version 1")
    if "attestation_version" in requirements and requirements["attestation_version"] != 4:
        raise AnchorError("unsupported attestation version requirement")
    signatures = requirements.get("signatures", [])
    if not isinstance(signatures, list) or len(signatures) > 64:
        raise AnchorError("invalid signature requirements")
    for requirement in signatures:
        if not isinstance(requirement, dict) or set(requirement) != {"role"}:
            raise AnchorError("invalid signature requirement")
        if not isinstance(requirement["role"], str) or not _ROLE.fullmatch(requirement["role"]):
            raise AnchorError("invalid required role")
    for field in ("tools", "contracts", "targets", "checkers"):
        values = requirements.get(field, [])
        if not isinstance(values, list) or len(values) > 64:
            raise AnchorError("invalid artifact requirements")
        for value in values:
            if not isinstance(value, str) or not _ID.fullmatch(value):
                raise AnchorError("invalid artifact requirement id")
    analyses = requirements.get("analyses", [])
    if not isinstance(analyses, list) or len(analyses) > 64:
        raise AnchorError("invalid analysis requirements")
    for value in analyses:
        if value not in _ANALYSIS_PROPERTIES:
            raise AnchorError("unknown analysis property")
    if "allow_unlisted_members" in requirements \
            and not isinstance(requirements["allow_unlisted_members"], bool):
        raise AnchorError("invalid allow_unlisted_members")
    if "expected_digest" in requirements and (
            not isinstance(requirements["expected_digest"], str)
            or not _HEX64.fullmatch(requirements["expected_digest"])):
        raise AnchorError("invalid expected digest")
    if "validity" in policy:
        validity = policy["validity"]
        if not isinstance(validity, dict) or set(validity) - {"not_before", "not_after"} \
                or not validity:
            raise AnchorError("invalid policy validity")
        for field in ("not_before", "not_after"):
            if field in validity and (not isinstance(validity[field], int)
                                      or isinstance(validity[field], bool)
                                      or validity[field] < 0):
                raise AnchorError("invalid policy validity bound")
        if "not_before" in validity and "not_after" in validity \
                and validity["not_before"] > validity["not_after"]:
            raise AnchorError("invalid policy validity interval")
    return policy


def _package_manifest(package: Path) -> dict[str, Any]:
    paths = PackagePaths(package)
    raw = (paths.root / "manifest.json").read_bytes()
    manifest = parse_json_bytes(raw)
    if canonical_json_bytes(manifest) != raw:
        raise VerifyError("manifest is not canonical")
    return manifest


def _finalize_decision(result: dict[str, Any]) -> dict[str, Any]:
    payload = {key: value for key, value in result.items() if key != "decision_digest"}
    result["decision_digest"] = hashlib.sha256(
        canonical_json_bytes(payload)).hexdigest()
    return result


def evaluate_policy(policy: dict[str, Any], anchors: dict[str, Any],
                    package: Path, now: int | None = None,
                    expected_policy_digest: str | None = None,
                    expected_anchor_digest: str | None = None) -> dict[str, Any]:
    requirements = policy["requirements"]
    reasons: list[str] = []
    checks: list[dict[str, str]] = []
    policy_digest = hashlib.sha256(canonical_json_bytes(policy)).hexdigest()
    anchor_digest = hashlib.sha256(canonical_json_bytes(anchors)).hexdigest()

    def check(name: str, ok: bool, detail: str = ""):
        checks.append({"requirement": name, "status": "PASS" if ok else "FAIL",
                       "detail": detail})
        if not ok:
            reasons.append(name + (": " + detail if detail else ""))

    if expected_policy_digest is not None:
        check("policy-digest", policy_digest == expected_policy_digest)
    if expected_anchor_digest is not None:
        check("anchor-digest", anchor_digest == expected_anchor_digest)
    validity = policy.get("validity")
    if validity:
        if now is None:
            check("policy-validity", False, "explicit time is required")
        else:
            valid = True
            if "not_before" in validity and now < validity["not_before"]:
                valid = False
            if "not_after" in validity and now > validity["not_after"]:
                valid = False
            check("policy-validity", valid)

    base = verify_package(package)
    check("integrity", base["decision"] == "admit",
          "; ".join(base.get("reasons", [])))
    if base["decision"] != "admit":
        return _finalize_decision({
            "schema": "basm-admission-decision-v1",
            "decision": "reject",
            "policy": {"name": policy["name"], "version": policy["version"],
                       "digest": policy_digest},
            "anchors_digest": anchor_digest,
            "now": now,
            "package_digest": base.get("package_digest"),
            "object_sha256": base.get("object_sha256"),
            "proof_sha256": base.get("proof_sha256"),
            "tool_sha256": base.get("tool_sha256"),
            "checks": checks,
            "reasons": reasons,
        })
    manifest = _package_manifest(package)
    members = {item["id"]: item for item in manifest["members"]}
    analysis = manifest.get("analysis")

    for requirement in requirements.get("signatures", []):
        role = requirement["role"]
        result = authorize_package(package, anchors, role, now)
        check(f"signature:{role}", result["decision"] == "admit",
              "; ".join(result.get("reasons", [])))

    tool_hash = base.get("tool_sha256", "")
    for artifact_id in requirements.get("tools", []):
        try:
            anchor = find_artifact(anchors, "tools", artifact_id, now=now)
            ok = anchor["sha256"] == tool_hash
        except AnchorError as exc:
            ok = False
            anchor = None
            reasons.append(str(exc))
        check(f"tool:{artifact_id}", ok)

    for kind, singular in (("contracts", "contract"), ("targets", "target"),
                           ("checkers", "checker")):
        for artifact_id in requirements.get(kind, []):
            try:
                anchor = find_artifact(anchors, kind, artifact_id, now=now)
            except AnchorError as exc:
                check(f"{singular}:{artifact_id}", False, str(exc))
                continue
            ok = bool(analysis) and analysis.get(singular) in members and \
                members[analysis[singular]]["sha256"] == anchor["sha256"]
            check(f"{singular}:{artifact_id}", ok)

    for prop in requirements.get("analyses", []):
        if prop == "contract":
            ok = bool(analysis) and "contract" in analysis
            check("analysis:contract", ok,
                  "" if ok else "contract analysis is declared but not executed")
        else:
            check(f"analysis:{prop}", False, "property is not implemented")

    if not requirements.get("allow_unlisted_members", False):
        allowed = {"object", "proof", "source", "configuration", "tool"}
        allowed.update(member_id for member_id in members
                       if member_id.startswith("include-") or member_id.startswith("incbin-"))
        if analysis:
            allowed.update(value for value in analysis.values() if isinstance(value, str))
        extras = sorted(set(members) - allowed)
        check("unlisted-members", not extras, ", ".join(extras))

    expected = requirements.get("expected_digest")
    if expected:
        check("expected-digest", base["package_digest"] == expected)

    return _finalize_decision({
        "schema": "basm-admission-decision-v1",
        "decision": "admit" if not reasons else "reject",
        "policy": {
            "name": policy["name"],
            "version": policy["version"],
            "digest": policy_digest,
        },
        "anchors_digest": anchor_digest,
        "now": now,
        "package_digest": base.get("package_digest"),
        "object_sha256": base.get("object_sha256"),
        "proof_sha256": base.get("proof_sha256"),
        "tool_sha256": base.get("tool_sha256"),
        "checks": checks,
        "reasons": reasons,
    })


def _valid_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def _validate_policy_identity(policy: Any) -> None:
    if not isinstance(policy, dict) or set(policy) != {"name", "version", "digest"}:
        raise VerifyError("invalid policy identity")
    if not isinstance(policy["name"], str) \
            or not 1 <= len(policy["name"].encode()) <= 128:
        raise VerifyError("invalid policy name")
    if not isinstance(policy["version"], int) or isinstance(policy["version"], bool) \
            or policy["version"] < 1:
        raise VerifyError("invalid policy version")
    if not _valid_hex64(policy["digest"]):
        raise VerifyError("invalid policy digest")


def _validate_decision(decision: Any) -> None:
    if not isinstance(decision, dict) or set(decision) != _DECISION_FIELDS:
        raise VerifyError("invalid decision fields")
    if decision["schema"] != DECISION_SCHEMA \
            or decision["decision"] not in {"admit", "reject"}:
        raise VerifyError("unsupported decision")
    _validate_policy_identity(decision["policy"])
    if not _valid_hex64(decision["anchors_digest"]):
        raise VerifyError("invalid decision anchors digest")
    if decision["now"] is not None and (
            not isinstance(decision["now"], int)
            or isinstance(decision["now"], bool)
            or decision["now"] < 0):
        raise VerifyError("invalid decision time")
    for field in ("package_digest", "object_sha256", "proof_sha256"):
        if not _valid_hex64(decision[field]):
            raise VerifyError("invalid decision artifact identity")
    if decision["tool_sha256"] is not None \
            and not _valid_hex64(decision["tool_sha256"]):
        raise VerifyError("invalid decision tool digest")
    checks = decision["checks"]
    if not isinstance(checks, list) or len(checks) > 4096:
        raise VerifyError("invalid decision checks")
    for check in checks:
        if not isinstance(check, dict) \
                or set(check) != {"requirement", "status", "detail"}:
            raise VerifyError("invalid decision check")
        if not isinstance(check["requirement"], str) \
                or not check["requirement"] \
                or not isinstance(check["detail"], str) \
                or check["status"] not in {"PASS", "FAIL"}:
            raise VerifyError("invalid decision check content")
    if not isinstance(decision["reasons"], list) \
            or len(decision["reasons"]) > 4096 \
            or any(not isinstance(reason, str) for reason in decision["reasons"]):
        raise VerifyError("invalid decision reasons")
    if not _valid_hex64(decision["decision_digest"]):
        raise VerifyError("invalid decision digest")
    payload = {key: value for key, value in decision.items()
               if key != "decision_digest"}
    digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
    if digest != decision["decision_digest"]:
        raise VerifyError("decision digest does not match content")
    if decision["decision"] == "admit":
        if decision["reasons"] or any(check["status"] != "PASS" for check in checks):
            raise VerifyError("admitted decision contains a failed check")


def _validate_analysis_bindings(analysis: Any) -> None:
    if analysis is None:
        return
    if not isinstance(analysis, dict) or not analysis \
            or set(analysis) - _ANALYSIS_BINDING_FIELDS \
            or not {"contract", "target", "checker"} <= set(analysis):
        raise VerifyError("invalid receipt analysis binding")
    for binding in analysis.values():
        if not isinstance(binding, dict) or set(binding) != {"id", "sha256"}:
            raise VerifyError("invalid receipt analysis member")
        if not isinstance(binding["id"], str) or not _ID.fullmatch(binding["id"]) \
                or not _valid_hex64(binding["sha256"]):
            raise VerifyError("invalid receipt analysis identity")


def _receipt_digest(receipt: dict[str, Any]) -> bytes:
    payload = {key: value for key, value in receipt.items() if key != "signature"}
    return hashlib.sha256(
        b"basm-admission-receipt-v1\x00" + canonical_json_bytes(payload)).digest()


def create_receipt(decision: dict[str, Any], package: Path,
                   anchors: dict[str, Any], policy: dict[str, Any],
                   seed: bytes, role: str = "admission") -> dict[str, Any]:
    """Re-evaluate and sign an admission decision for the evaluated package."""
    if not isinstance(decision, dict) or decision.get("decision") != "admit":
        raise VerifyError("only an admitted decision can receive a receipt")
    if not isinstance(role, str) or not _ROLE.fullmatch(role):
        raise VerifyError("invalid receipt role")
    _validate_decision(decision)

    policy_digest = hashlib.sha256(canonical_json_bytes(policy)).hexdigest()
    anchor_digest = hashlib.sha256(canonical_json_bytes(anchors)).hexdigest()
    if decision["policy"]["digest"] != policy_digest:
        raise VerifyError("decision policy does not match supplied policy")
    if decision["anchors_digest"] != anchor_digest:
        raise VerifyError("decision anchors do not match supplied anchors")
    current = evaluate_policy(policy, anchors, package, decision["now"])
    if current["decision"] != "admit" \
            or current["decision_digest"] != decision["decision_digest"]:
        raise VerifyError("decision cannot be reproduced for package")

    manifest = _package_manifest(package)
    raw_manifest = (PackagePaths(package).root / "manifest.json").read_bytes()
    package_digest = hashlib.sha256(
        b"basm-portable-evidence-v1\x00" + raw_manifest).hexdigest()
    if decision["package_digest"] != package_digest:
        raise VerifyError("decision does not match package")
    members = {item["id"]: item for item in manifest["members"]}
    analysis = manifest.get("analysis")
    bindings = None
    if analysis:
        bindings = {}
        for field in ("contract", "target", "checker", "receipt"):
            if field in analysis:
                member = members.get(analysis[field])
                if not member:
                    raise VerifyError("analysis member is missing")
                bindings[field] = {"id": member["id"], "sha256": member["sha256"]}
    _validate_analysis_bindings(bindings)

    public = ed25519_public_key(seed)
    key_id = hashlib.sha256(public).hexdigest()
    matching = [key for key in active_keys(anchors, role, decision["now"])
                if key["key_id"] == key_id]
    if len(matching) != 1:
        raise VerifyError("receipt signer is not authorized")

    receipt = {
        "schema": RECEIPT_SCHEMA,
        "version": 1,
        "decision": decision,
        "package": {
            "digest": package_digest,
            "object_sha256": decision["object_sha256"],
            "proof_sha256": decision["proof_sha256"],
        },
        "policy": decision["policy"],
        "anchors_digest": decision["anchors_digest"],
        "tool_sha256": decision["tool_sha256"],
        "analysis": bindings,
        "scope": list(_RECEIPT_SCOPE),
        "unverified": list(_RECEIPT_UNVERIFIED),
        "now": decision["now"],
        "signature": None,
    }
    signature = ed25519_sign(seed, _receipt_digest(receipt))
    receipt["signature"] = {
        "role": role,
        "key_id": key_id,
        "public_key": public.hex(),
        "signature": signature.hex(),
    }
    return receipt


def verify_receipt(receipt: dict[str, Any], anchors: dict[str, Any],
                   expected_policy_digest: str | None = None,
                   expected_anchor_digest: str | None = None,
                   now: int | None = None,
                   expected_package_digest: str | None = None,
                   expected_role: str | None = None) -> dict[str, Any]:
    """Verify a receipt's integrity and authority, not re-run admission."""
    if not isinstance(receipt, dict) or set(receipt) != _RECEIPT_FIELDS:
        raise VerifyError("invalid receipt fields")
    if receipt["schema"] != RECEIPT_SCHEMA or receipt["version"] != 1:
        raise VerifyError("unsupported receipt")
    if now is not None and (not isinstance(now, int)
                            or isinstance(now, bool) or now < 0):
        raise VerifyError("invalid verification time")
    if receipt["scope"] != _RECEIPT_SCOPE \
            or receipt["unverified"] != _RECEIPT_UNVERIFIED:
        raise VerifyError("invalid receipt scope")
    if not isinstance(receipt["package"], dict) \
            or set(receipt["package"]) != {"digest", "object_sha256", "proof_sha256"}:
        raise VerifyError("invalid receipt package")
    for field in ("digest", "object_sha256", "proof_sha256"):
        if not _valid_hex64(receipt["package"][field]):
            raise VerifyError("invalid receipt package identity")
    _validate_policy_identity(receipt["policy"])
    if not _valid_hex64(receipt["anchors_digest"]):
        raise VerifyError("invalid receipt anchors digest")
    if receipt["tool_sha256"] is not None \
            and not _valid_hex64(receipt["tool_sha256"]):
        raise VerifyError("invalid receipt tool digest")
    _validate_analysis_bindings(receipt["analysis"])
    if receipt["now"] is not None and (
            not isinstance(receipt["now"], int)
            or isinstance(receipt["now"], bool)
            or receipt["now"] < 0):
        raise VerifyError("invalid receipt time")

    admission = receipt["decision"]
    _validate_decision(admission)
    if admission["decision"] != "admit":
        raise VerifyError("receipt does not admit")
    if receipt["policy"] != admission["policy"] \
            or receipt["anchors_digest"] != admission["anchors_digest"] \
            or receipt["tool_sha256"] != admission["tool_sha256"] \
            or receipt["now"] != admission["now"]:
        raise VerifyError("receipt identities do not match decision")
    if receipt["package"] != {
            "digest": admission["package_digest"],
            "object_sha256": admission["object_sha256"],
            "proof_sha256": admission["proof_sha256"]}:
        raise VerifyError("receipt package does not match decision")
    if expected_policy_digest is not None \
            and receipt["policy"]["digest"] != expected_policy_digest:
        raise VerifyError("receipt policy differs from expected policy")
    if expected_anchor_digest is not None \
            and receipt["anchors_digest"] != expected_anchor_digest:
        raise VerifyError("receipt anchors differ from expected anchors")
    if expected_package_digest is not None \
            and receipt["package"]["digest"] != expected_package_digest:
        raise VerifyError("receipt package differs from expected package")

    signature = receipt["signature"]
    if not isinstance(signature, dict) or set(signature) != _RECEIPT_SIGNATURE_FIELDS:
        raise VerifyError("invalid receipt signature")
    if not isinstance(signature["role"], str) \
            or not _ROLE.fullmatch(signature["role"]):
        raise VerifyError("invalid receipt signer role")
    if expected_role is not None and signature["role"] != expected_role:
        raise VerifyError("receipt signer role differs from expected role")
    if not _valid_hex64(signature["key_id"]) \
            or not _valid_hex64(signature["public_key"]) \
            or not isinstance(signature["signature"], str) \
            or not re.fullmatch(r"[0-9a-f]{128}", signature["signature"]):
        raise VerifyError("invalid receipt signature encoding")
    public = bytes.fromhex(signature["public_key"])
    if hashlib.sha256(public).hexdigest() != signature["key_id"]:
        raise VerifyError("receipt key id mismatch")
    if not ed25519_verify(public, _receipt_digest(receipt),
                           bytes.fromhex(signature["signature"])):
        raise VerifyError("receipt signature is invalid")
    matching = [key for key in active_keys(anchors, signature["role"], now)
                if key["key_id"] == signature["key_id"]]
    if len(matching) != 1:
        raise VerifyError("receipt signer is not currently authorized")
    return {
        "schema": "basm-admission-receipt-verification-v1",
        "receipt_valid": True,
        "signature_valid": True,
        "authorized": True,
        "admission_revalidated": False,
        "package_digest": receipt["package"]["digest"],
        "object_sha256": receipt["package"]["object_sha256"],
        "proof_sha256": receipt["package"]["proof_sha256"],
        "policy_digest": receipt["policy"]["digest"],
        "anchors_digest": receipt["anchors_digest"],
        "decision_digest": admission["decision_digest"],
        "scope": list(_RECEIPT_SCOPE),
        "unverified": list(_RECEIPT_UNVERIFIED),
    }


def load_receipt(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        receipt = parse_json_bytes(raw)
    except (OSError, ClosureError) as exc:
        raise VerifyError("cannot read receipt") from exc
    if canonical_json_bytes(receipt) != raw:
        raise VerifyError("receipt is not canonical")
    return receipt


def format_decision(result: dict[str, Any]) -> str:
    lines = [
        f"decision: {result['decision']}",
        f"policy: {result['policy']['name']} v{result['policy']['version']} "
        f"sha256={result['policy']['digest']}",
        f"anchors: sha256={result['anchors_digest']}",
        f"decision_digest: {result['decision_digest']}",
    ]
    for check in result["checks"]:
        detail = f" ({check['detail']})" if check.get("detail") else ""
        lines.append(f"{check['status']} {check['requirement']}{detail}")
    for reason in result["reasons"]:
        lines.append("reason: " + reason)
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    validate = sub.add_parser("validate", help="validate an anchor store")
    validate.add_argument("--anchors", required=True, type=Path)
    authorize = sub.add_parser("authorize", help="authorize a package by anchors")
    authorize.add_argument("--package", required=True, type=Path)
    authorize.add_argument("--anchors", required=True, type=Path)
    authorize.add_argument("--role", default="producer")
    validate_policy = sub.add_parser("validate-policy", help="validate an admission policy")
    validate_policy.add_argument("--policy", required=True, type=Path)
    evaluate = sub.add_parser("evaluate", help="evaluate a package against a policy")
    evaluate.add_argument("--package", required=True, type=Path)
    evaluate.add_argument("--policy", required=True, type=Path)
    evaluate.add_argument("--anchors", required=True, type=Path)
    evaluate.add_argument("--now", type=int)
    evaluate.add_argument("--expected-policy-digest")
    evaluate.add_argument("--expected-anchor-digest")
    evaluate.add_argument("--format", choices=("json", "text"), default="json")
    receipt_create = sub.add_parser("receipt-create", help="sign an admission receipt")
    receipt_create.add_argument("--package", required=True, type=Path)
    receipt_create.add_argument("--policy", required=True, type=Path)
    receipt_create.add_argument("--anchors", required=True, type=Path)
    receipt_create.add_argument("--seed", required=True, type=Path)
    receipt_create.add_argument("--role", default="admission")
    receipt_create.add_argument("--now", type=int)
    receipt_create.add_argument("--expected-policy-digest")
    receipt_create.add_argument("--expected-anchor-digest")
    receipt_create.add_argument("--out", required=True, type=Path)
    receipt_verify = sub.add_parser("receipt-verify", help="verify a signed admission receipt")
    receipt_verify.add_argument("--receipt", required=True, type=Path)
    receipt_verify.add_argument("--anchors", required=True, type=Path)
    receipt_verify.add_argument("--expected-policy-digest")
    receipt_verify.add_argument("--expected-anchor-digest")
    receipt_verify.add_argument("--expected-package-digest")
    receipt_verify.add_argument("--now", type=int)
    receipt_verify.add_argument("--role")
    args = parser.parse_args(argv)
    try:
        if args.command == "validate-policy":
            policy = load_policy(args.policy)
            print(json.dumps({
                "schema": policy["schema"],
                "name": policy["name"],
                "digest": hashlib.sha256(canonical_json_bytes(policy)).hexdigest(),
            }, sort_keys=True))
            return 0
        if args.command == "evaluate":
            policy = load_policy(args.policy)
            anchors = load_anchors(args.anchors)
            result = evaluate_policy(policy, anchors, args.package, args.now,
                                     args.expected_policy_digest,
                                     args.expected_anchor_digest)
            if args.format == "text":
                sys.stdout.write(format_decision(result))
            else:
                print(json.dumps(result, sort_keys=True))
            return 0 if result["decision"] == "admit" else 1
        if args.command == "receipt-create":
            policy = load_policy(args.policy)
            anchors = load_anchors(args.anchors)
            decision = evaluate_policy(policy, anchors, args.package, args.now,
                                       args.expected_policy_digest,
                                       args.expected_anchor_digest)
            if decision["decision"] != "admit":
                print(json.dumps(decision, sort_keys=True))
                return 1
            seed = _load_key(args.seed, "receipt signing key")
            receipt = create_receipt(decision, args.package, anchors, policy,
                                     seed, args.role)
            atomic_write_bytes(args.out, canonical_json_bytes(receipt))
            print(json.dumps(receipt, sort_keys=True))
            return 0
        if args.command == "receipt-verify":
            anchors = load_anchors(args.anchors)
            receipt = load_receipt(args.receipt)
            try:
                result = verify_receipt(
                    receipt, anchors,
                    expected_policy_digest=args.expected_policy_digest,
                    expected_anchor_digest=args.expected_anchor_digest,
                    now=args.now,
                    expected_package_digest=args.expected_package_digest,
                    expected_role=args.role,
                )
            except (VerifyError, ClosureError, EvidencePathError,
                    KeyError, TypeError, ValueError) as exc:
                print(json.dumps({
                    "schema": "basm-admission-receipt-verification-v1",
                    "decision": "reject",
                    "reasons": [str(exc)],
                }, sort_keys=True))
                return 1
            print(json.dumps(result, sort_keys=True))
            return 0
        anchors = load_anchors(args.anchors)
        if args.command == "validate":
            print(json.dumps({
                "schema": anchors["schema"],
                "keys": len(anchors["keys"]),
                "tools": len(anchors["tools"]),
                "contracts": len(anchors["contracts"]),
                "targets": len(anchors["targets"]),
                "checkers": len(anchors["checkers"]),
            }, sort_keys=True))
            return 0
        result = authorize_package(args.package, anchors, args.role)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["decision"] == "admit" else 1
    except (AnchorError, VerifyError, ClosureError, EvidencePathError, OSError) as exc:
        print(f"portable anchors: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
