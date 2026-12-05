#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W06: independent offline verifier for basm-portable-evidence-v1.

Verification never executes package payloads.  Integrity, signer authorization,
analysis, and admission are separate results.  The only external trust anchor is
the public key explicitly supplied by the consumer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any

from portable_closure import (
    ClosureError,
    atomic_write_bytes,
    canonical_json_bytes,
    configuration_digest,
    parse_json_bytes,
    parse_v4_proof,
)
from portable_evidence import EvidencePathError, Member, PackagePaths

SCHEMA = "basm-portable-evidence-v1"
SIGNATURE_SCHEMA = "basm-signature-v1"
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_ROLE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_MEMBER_FIELDS = {"id", "role", "path", "sha256", "size", "required", "format", "version"}
_REQUIRED_MEMBER_FIELDS = {"id", "role", "path", "sha256", "size", "required"}
_ROLES = {
    "artifact", "attestation", "source", "include", "incbin", "configuration",
    "tool-identity", "contract", "target", "checker", "receipt", "executable",
    "capsule",
}
_FORMAT_REQUIRED = {"attestation", "artifact", "contract", "target", "checker",
                    "configuration", "tool-identity"}
_RELATION_FIELDS = {"from", "to", "kind"}
_RELATION_KINDS = {
    "attests", "consumes", "configured-by", "produced-by", "checked-by",
    "derived-from", "links", "contains",
}
_RELATION_ROLES = {
    "attests": ({"attestation"}, {"artifact"}),
    "consumes": ({"artifact"}, {"source", "include", "incbin"}),
    "configured-by": ({"artifact"}, {"configuration"}),
    "produced-by": ({"artifact"}, {"tool-identity"}),
    "checked-by": ({"artifact"}, {"receipt"}),
    "derived-from": ({"executable", "capsule"}, {"artifact", "executable"}),
    "links": ({"executable"}, {"artifact"}),
    "contains": ({"capsule"}, {"executable", "artifact"}),
}
_TOP_FIELDS = {"schema", "version", "members", "relations", "producer", "analysis"}
_SIGNATURE_FIELDS = {"schema", "version", "algorithm", "role", "key_id",
                     "public_key", "signature"}


class VerifyError(ValueError):
    """The package is invalid or does not satisfy the requested policy."""


# ---- Ed25519 (RFC 8032), independent of Basm's crypto provider ----

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int, sign: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - xx) % _P:
        raise VerifyError("invalid Ed25519 point")
    if x == 0 and sign:
        raise VerifyError("invalid Ed25519 point")
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = _xrecover(_BY, 0)
_BASE = (_BX, _BY, 1, _BX * _BY % _P)


def _point_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = 2 * _D * t1 * t2 % _P
    d = 2 * z1 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _point_double(p1):
    x1, y1, z1, _ = p1
    a = x1 * x1 % _P
    b = y1 * y1 % _P
    c = 2 * z1 * z1 % _P
    d = -a % _P
    e = (x1 + y1) * (x1 + y1) % _P - a - b
    g = d + b
    f = g - c
    h = d - b
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _point_mul(scalar: int, point):
    result = (0, 1, 1, 0)
    for bit in range(255, -1, -1):
        result = _point_double(result)
        if (scalar >> bit) & 1:
            result = _point_add(result, point)
    return result


def _point_compress(point) -> bytes:
    x, y, z, _ = point
    inverse = pow(z, _P - 2, _P)
    x, y = x * inverse % _P, y * inverse % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _point_decompress(data: bytes):
    if len(data) != 32:
        raise VerifyError("invalid Ed25519 point length")
    value = int.from_bytes(data, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    if y >= _P:
        raise VerifyError("invalid Ed25519 point")
    x = _xrecover(y, sign)
    return (x, y, 1, x * y % _P)


def ed25519_public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise VerifyError("invalid Ed25519 seed")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return _point_compress(_point_mul(scalar, _BASE))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise VerifyError("invalid Ed25519 seed")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    public = _point_compress(_point_mul(scalar, _BASE))
    nonce = int.from_bytes(hashlib.sha512(digest[32:] + message).digest(), "little") % _L
    encoded_r = _point_compress(_point_mul(nonce, _BASE))
    challenge = int.from_bytes(
        hashlib.sha512(encoded_r + public + message).digest(), "little") % _L
    s = (nonce + challenge * scalar) % _L
    return encoded_r + s.to_bytes(32, "little")


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    try:
        if len(public) != 32 or len(signature) != 64:
            return False
        a = _point_decompress(public)
        r = _point_decompress(signature[:32])
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        challenge = int.from_bytes(
            hashlib.sha512(signature[:32] + public + message).digest(), "little") % _L
        left = _point_mul(s, _BASE)
        right = _point_add(r, _point_mul(challenge, a))
        return _point_compress(left) == _point_compress(right)
    except (VerifyError, ValueError):
        return False


# ---- Package parsing and verification ----


def _read_regular(path: Path, label: str, limit: int | None = None) -> bytes:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise VerifyError(f"{label} is missing") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise VerifyError(f"{label} must be a regular file")
    if info.st_nlink != 1:
        raise VerifyError(f"{label} has an ambiguous hardlink alias")
    if limit is not None and info.st_size > limit:
        raise VerifyError(f"{label} is too large")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise VerifyError(f"cannot read {label}") from exc


def _manifest_bytes(root: Path) -> bytes:
    raw = _read_regular(root / "manifest.json", "manifest", 1024 * 1024)
    try:
        manifest = parse_json_bytes(raw)
    except ClosureError as exc:
        raise VerifyError(str(exc)) from exc
    if canonical_json_bytes(manifest) != raw:
        raise VerifyError("manifest is not canonical")
    return raw, manifest


def _validate_manifest(manifest: Any) -> tuple[dict[str, dict], list[dict]]:
    if not isinstance(manifest, dict) or set(manifest) - _TOP_FIELDS:
        raise VerifyError("invalid manifest fields")
    if not {"schema", "version", "members", "relations"} <= set(manifest):
        raise VerifyError("incomplete manifest")
    if manifest["schema"] != SCHEMA or manifest["version"] != 1:
        raise VerifyError("unsupported portable evidence version")
    if "producer" in manifest:
        producer = manifest["producer"]
        if not isinstance(producer, dict) or set(producer) - {"name", "version", "build"}:
            raise VerifyError("invalid producer")
        if not {"name", "version"} <= set(producer):
            raise VerifyError("incomplete producer")
        if not isinstance(producer["name"], str) or not 1 <= len(producer["name"].encode()) <= 64:
            raise VerifyError("invalid producer name")
        if not isinstance(producer["version"], str) or not 1 <= len(producer["version"].encode()) <= 64:
            raise VerifyError("invalid producer version")
        if "build" in producer and (not isinstance(producer["build"], str)
                                   or not _HEX64.fullmatch(producer["build"])):
            raise VerifyError("invalid producer build")
    members_list = manifest["members"]
    if not isinstance(members_list, list) or not 1 <= len(members_list) <= 4096:
        raise VerifyError("invalid members")
    members: dict[str, dict] = {}
    previous = None
    for item in members_list:
        if not isinstance(item, dict) or not _REQUIRED_MEMBER_FIELDS <= set(item) \
                or set(item) - _MEMBER_FIELDS:
            raise VerifyError("invalid member fields")
        member_id = item["id"]
        if not isinstance(member_id, str) or not _ID.fullmatch(member_id):
            raise VerifyError("invalid member id")
        if previous is not None and member_id <= previous:
            raise VerifyError("members are not strictly ordered")
        previous = member_id
        if member_id in members:
            raise VerifyError("duplicate member id")
        if not isinstance(item["role"], str) or item["role"] not in _ROLES:
            raise VerifyError("unknown member role")
        if not isinstance(item["path"], str) or not isinstance(item["sha256"], str) \
                or not _HEX64.fullmatch(item["sha256"]):
            raise VerifyError("invalid member identity")
        if item["path"] != "blobs/sha256/" + item["sha256"]:
            raise VerifyError("member path does not match digest")
        if not isinstance(item["size"], int) or isinstance(item["size"], bool) \
                or not 0 <= item["size"] <= 1073741824:
            raise VerifyError("invalid member size")
        if not isinstance(item["required"], bool):
            raise VerifyError("invalid member required flag")
        if item["role"] in _FORMAT_REQUIRED and "format" not in item:
            raise VerifyError("member format is required")
        if "format" in item and (not isinstance(item["format"], str)
                                or not 1 <= len(item["format"].encode()) <= 255):
            raise VerifyError("invalid member format")
        if "version" in item and (not isinstance(item["version"], int)
                                 or isinstance(item["version"], bool)
                                 or not 1 <= item["version"] < 1 << 31):
            raise VerifyError("invalid member version")
        if item["role"] == "attestation" and ("version" not in item or "format" not in item):
            raise VerifyError("attestation version/format is required")
        members[member_id] = item
    if sum(item["size"] for item in members.values()) > 4 * 1024**3:
        raise VerifyError("package member budget exceeded")

    relations_list = manifest["relations"]
    if not isinstance(relations_list, list) or len(relations_list) > 16384:
        raise VerifyError("invalid relations")
    relations = []
    previous_relation = None
    seen_relations = set()
    for relation in relations_list:
        if not isinstance(relation, dict) or set(relation) != _RELATION_FIELDS:
            raise VerifyError("invalid relation fields")
        source, target, kind = relation["from"], relation["to"], relation["kind"]
        if not all(isinstance(value, str) for value in (source, target, kind)):
            raise VerifyError("invalid relation fields")
        key = (source, target, kind)
        if key in seen_relations:
            raise VerifyError("duplicate relation")
        seen_relations.add(key)
        if previous_relation is not None and key <= previous_relation:
            raise VerifyError("relations are not strictly ordered")
        previous_relation = key
        if source not in members or target not in members or source == target:
            raise VerifyError("relation references an invalid member")
        if kind not in _RELATION_KINDS:
            raise VerifyError("unknown relation kind")
        from_roles, to_roles = _RELATION_ROLES[kind]
        if members[source]["role"] not in from_roles or members[target]["role"] not in to_roles:
            raise VerifyError("relation role mismatch")
        relations.append(relation)

    # The derivation graph must be acyclic. Use an iterative topological
    # sort so a hostile 4096-member chain cannot exhaust the Python stack.
    graph: dict[str, list[str]] = {member_id: [] for member_id in members}
    indegree = {member_id: 0 for member_id in members}
    for relation in relations:
        if relation["kind"] in {"consumes", "derived-from", "links", "contains"}:
            graph[relation["from"]].append(relation["to"])
            indegree[relation["to"]] += 1
    from collections import deque
    queue = deque(node for node, degree in indegree.items() if degree == 0)
    visited = 0
    while queue:
        node = queue.popleft()
        visited += 1
        for child in graph[node]:
            indegree[child] -= 1
            if indegree[child] == 0:
                queue.append(child)
    if visited != len(members):
        raise VerifyError("relation graph contains a cycle")

    analysis = manifest.get("analysis")
    if analysis is not None:
        if not isinstance(analysis, dict) or set(analysis) - {"contract", "target", "checker", "receipt"}:
            raise VerifyError("invalid analysis")
        if not {"contract", "target", "checker"} <= set(analysis):
            raise VerifyError("incomplete analysis")
        for field in ("contract", "target", "checker"):
            if not isinstance(analysis[field], str) or analysis[field] not in members:
                raise VerifyError("analysis references a missing member")
        if members[analysis["contract"]]["role"] != "contract" \
                or members[analysis["target"]]["role"] != "target" \
                or members[analysis["checker"]]["role"] != "checker":
            raise VerifyError("analysis role mismatch")
        if "receipt" in analysis:
            if not isinstance(analysis["receipt"], str) or analysis["receipt"] not in members \
                    or members[analysis["receipt"]]["role"] != "receipt":
                raise VerifyError("analysis receipt role mismatch")
    return members, relations


def _load_key(path: Path, label: str) -> bytes:
    raw = _read_regular(path, label, 128)
    stripped = raw.strip()
    if len(raw) == 32:
        return raw
    if len(stripped) == 64:
        try:
            return bytes.fromhex(stripped.decode("ascii"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise VerifyError(f"invalid {label}") from exc
    raise VerifyError(f"invalid {label} length")


def _signature_digest(package_digest: str, role: str) -> bytes:
    return hashlib.sha256(
        b"basm-portable-signature-v1\x00" + bytes.fromhex(package_digest)
        + role.encode("utf-8") + b"\x00"
    ).digest()


def _signature_files(root: Path) -> list[Path]:
    directory = root / "signatures"
    if not directory.exists():
        return []
    info = directory.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise VerifyError("signatures must be a real directory")
    result = []
    for entry in sorted(directory.iterdir(), key=lambda p: p.name):
        if len(result) >= 64:
            raise VerifyError("too many signatures")
        result.append(entry)
    return result


def _verify_signatures(root: Path, package_digest: str, trusted_key: bytes | None,
                       required_role: str) -> list[dict]:
    results = []
    seen = set()
    trusted_key_id = hashlib.sha256(trusted_key).hexdigest() if trusted_key else None
    for path in _signature_files(root):
        if not path.name.endswith(".json"):
            raise VerifyError("unexpected file in signatures directory")
        raw = _read_regular(path, "signature", 1024 * 1024)
        try:
            envelope = parse_json_bytes(raw)
        except ClosureError as exc:
            raise VerifyError("invalid signature JSON") from exc
        if canonical_json_bytes(envelope) != raw:
            raise VerifyError("signature envelope is not canonical")
        if not isinstance(envelope, dict) or set(envelope) != _SIGNATURE_FIELDS:
            raise VerifyError("invalid signature fields")
        if envelope["schema"] != SIGNATURE_SCHEMA or envelope["version"] != 1:
            raise VerifyError("unsupported signature version")
        if envelope["algorithm"] != "ed25519-over-sha256":
            raise VerifyError("unsupported signature algorithm")
        role = envelope["role"]
        if not isinstance(role, str) or not _ROLE.fullmatch(role):
            raise VerifyError("invalid signature role")
        key_id = envelope["key_id"]
        public_hex = envelope["public_key"]
        signature_hex = envelope["signature"]
        if not isinstance(key_id, str) or not _HEX64.fullmatch(key_id) \
                or not isinstance(public_hex, str) or not _HEX64.fullmatch(public_hex) \
                or not isinstance(signature_hex, str) or not re.fullmatch(r"[0-9a-f]{128}", signature_hex):
            raise VerifyError("invalid signature encoding")
        if (role, key_id) in seen:
            raise VerifyError("duplicate signature")
        seen.add((role, key_id))
        public = bytes.fromhex(public_hex)
        if hashlib.sha256(public).hexdigest() != key_id:
            raise VerifyError("signature key id mismatch")
        if path.name != f"{role}-{key_id}.json":
            raise VerifyError("signature filename does not match its role/key")
        valid = ed25519_verify(public, _signature_digest(package_digest, role),
                               bytes.fromhex(signature_hex))
        if not valid:
            raise VerifyError("invalid package signature")
        results.append({
            "role": role,
            "key_id": key_id,
            "cryptographically_valid": valid,
            "authorized": bool(trusted_key and key_id == trusted_key_id),
        })
    if trusted_key is not None:
        matching = [item for item in results
                    if item["authorized"] and item["role"] == required_role]
        if len(matching) != 1 or not matching[0]["cryptographically_valid"]:
            raise VerifyError("required trusted signature is missing or invalid")
    return results


def verify_package(root: Path, trusted_key: bytes | None = None,
                   required_role: str = "producer") -> dict[str, Any]:
    """Verify one package and return a structured admission result."""
    try:
        paths = PackagePaths(root)
        raw_manifest, manifest = _manifest_bytes(paths.root)
        package_digest = hashlib.sha256(
            b"basm-portable-evidence-v1\x00" + raw_manifest).hexdigest()
        members, relations = _validate_manifest(manifest)
        resolved = paths.resolve_all([
            Member(item["id"], item["role"], item["path"], item["sha256"],
                   item["size"], item["required"])
            for item in members.values()
        ])
        for required_id, role in (("object", "artifact"), ("proof", "attestation"),
                                  ("source", "source")):
            if required_id not in members or members[required_id]["role"] != role \
                    or not members[required_id]["required"]:
                raise VerifyError(f"missing required member: {required_id}")
        if members["proof"]["format"] != "basm-attestation-v4" \
                or members["proof"].get("version") != 4:
            raise VerifyError("portable closure requires attestation v4")
        relation_set = {(r["from"], r["to"], r["kind"]) for r in relations}
        for required_relation in (
            ("proof", "object", "attests"),
            ("object", "source", "consumes"),
        ):
            if required_relation not in relation_set:
                raise VerifyError("missing required relation")

        proof = parse_v4_proof(resolved["proof"])
        fields = proof["fields"]
        if hashlib.sha256(resolved["object"].read_bytes()).hexdigest() != fields["output_sha256"]:
            raise VerifyError("object differs from proof")
        if "configuration" not in members or "tool" not in members:
            raise VerifyError("closure is missing configuration/tool")
        if ("object", "configuration", "configured-by") not in relation_set \
                or ("object", "tool", "produced-by") not in relation_set:
            raise VerifyError("closure is missing configuration/tool relations")
        config_raw = resolved["configuration"].read_bytes()
        try:
            config = parse_json_bytes(config_raw)
        except ClosureError as exc:
            raise VerifyError("invalid configuration member") from exc
        if canonical_json_bytes(config) != config_raw:
            raise VerifyError("configuration member is not canonical")
        if configuration_digest(config) != fields["configuration_sha256"]:
            raise VerifyError("configuration differs from proof")
        if hashlib.sha256(resolved["tool"].read_bytes()).hexdigest() != fields["tool_sha256"]:
            raise VerifyError("tool differs from proof")

        expected_dependencies = {"source"}
        include_index = 0
        incbin_index = 0
        for index, dep in enumerate(proof["dependencies"]):
            if index == 0:
                member_id, role = "source", "source"
            elif dep["kind"] == 2:
                member_id, role = f"include-{include_index:04d}", "include"
                include_index += 1
            else:
                member_id, role = f"incbin-{incbin_index:04d}", "incbin"
                incbin_index += 1
            expected_dependencies.add(member_id)
            if member_id not in members or members[member_id]["role"] != role:
                raise VerifyError(f"missing dependency member: {member_id}")
            data = resolved[member_id].read_bytes()
            if len(data) != dep["size"] or hashlib.sha256(data).hexdigest() != dep["sha256"]:
                raise VerifyError(f"dependency differs from proof: {member_id}")
            if ("object", member_id, "consumes") not in relation_set:
                raise VerifyError(f"missing consumes relation: {member_id}")
        actual_dependencies = {
            member_id for member_id, item in members.items()
            if item["role"] in {"source", "include", "incbin"}
        }
        if actual_dependencies != expected_dependencies:
            raise VerifyError("package contains unrecorded dependencies")

        signatures = _verify_signatures(paths.root, package_digest,
                                        trusted_key, required_role)
        analysis = {"status": "not_checked", "reason": "analysis is not executed by W06"}
        if "analysis" in manifest:
            analysis["declared"] = manifest["analysis"]
        return {
            "schema": "basm-portable-verification-v1",
            "decision": "admit",
            "integrity": "valid",
            "package_digest": package_digest,
            "tool_sha256": fields["tool_sha256"],
            "object_sha256": fields["output_sha256"],
            "proof_sha256": hashlib.sha256(resolved["proof"].read_bytes()).hexdigest(),
            "expanded_sha256": {
                "value": fields["expanded_sha256"],
                "status": "recorded_not_rederived",
            },
            "signatures": signatures,
            "analysis": analysis,
            "reasons": [],
        }
    except (VerifyError, ClosureError, EvidencePathError, OSError, KeyError,
            TypeError, ValueError, UnicodeError) as exc:
        return {
            "schema": "basm-portable-verification-v1",
            "decision": "reject",
            "integrity": "invalid",
            "reasons": [str(exc)],
        }


def sign_package(root: Path, role: str, key_path: Path) -> dict[str, str]:
    paths = PackagePaths(root)
    raw_manifest, _ = _manifest_bytes(paths.root)
    package_digest = hashlib.sha256(
        b"basm-portable-evidence-v1\x00" + raw_manifest).hexdigest()
    if not _ROLE.fullmatch(role):
        raise VerifyError("invalid signature role")
    seed = _load_key(key_path, "signing key")
    public = ed25519_public_key(seed)
    key_id = hashlib.sha256(public).hexdigest()
    signature = ed25519_sign(seed, _signature_digest(package_digest, role))
    envelope = {
        "schema": SIGNATURE_SCHEMA,
        "version": 1,
        "algorithm": "ed25519-over-sha256",
        "role": role,
        "key_id": key_id,
        "public_key": public.hex(),
        "signature": signature.hex(),
    }
    directory = paths.root / "signatures"
    directory.mkdir(exist_ok=True)
    target = directory / f"{role}-{key_id}.json"
    if target.exists():
        raise VerifyError("signature already exists")
    atomic_write_bytes(target, canonical_json_bytes(envelope))
    return {"key_id": key_id, "signature": str(target),
            "package_digest": package_digest}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="verify a portable package")
    verify.add_argument("--package", required=True, type=Path)
    verify.add_argument("--trusted-key", type=Path)
    verify.add_argument("--role", default="producer")
    sign = sub.add_parser("sign", help="sign a portable package")
    sign.add_argument("--package", required=True, type=Path)
    sign.add_argument("--role", default="producer")
    sign.add_argument("--key", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            trusted = _load_key(args.trusted_key, "trusted key") if args.trusted_key else None
            result = verify_package(args.package, trusted, args.role)
            print(json.dumps(result, sort_keys=True))
            return 0 if result["decision"] == "admit" else 1
        result = sign_package(args.package, args.role, args.key)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (VerifyError, ClosureError, EvidencePathError) as exc:
        print(f"portable verify: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
