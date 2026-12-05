#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W23: signed final-executable evidence over a host-link closure.

The evidence binds the link closure, admitted object packages and final image
bytes.  It does not execute or re-link the image and does not claim runtime
confinement or functional correctness.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

from link_closure import LinkClosureError, _validate_closure
from portable_closure import ClosureError, canonical_json_bytes, parse_json_bytes
from portable_policy import active_keys, authorize_package, load_anchors
from portable_verify import (
    VerifyError,
    _load_key,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    verify_package,
)

SCHEMA = "basm-executable-evidence-v1"
VERIFICATION_SCHEMA = "basm-executable-evidence-verification-v1"
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_EVIDENCE_FIELDS = {
    "schema", "version", "lane", "closure", "closure_sha256", "objects",
    "packages", "executable", "scope", "unverified", "signature",
}
_SIGNATURE_FIELDS = {"role", "key_id", "public_key", "signature"}
_SCOPE = ["link-input-closure", "object-admission", "final-image-identity"]
_UNVERIFIED = [
    "execution",
    "runtime-confinement",
    "re-link",
    "functional-correctness",
]
_MAX = 1024**3


class ExecutableEvidenceError(ValueError):
    """The final-image evidence is invalid or cannot be produced."""


def _hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def _sha256(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("rb") as stream:
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    break
                size += len(block)
                if size > _MAX:
                    raise ExecutableEvidenceError("file exceeds size limit")
                digest.update(block)
    except OSError as exc:
        raise ExecutableEvidenceError("cannot read file") from exc
    return digest.hexdigest(), size


def _payload(evidence: dict[str, Any]) -> bytes:
    body = {key: value for key, value in evidence.items() if key != "signature"}
    signature = evidence.get("signature")
    if isinstance(signature, dict):
        body["signed_signer"] = {
            key: signature.get(key) for key in ("role", "key_id", "public_key")
        }
    return b"basm-executable-evidence-v1\x00" + canonical_json_bytes(body)


def _ar_members(path: Path) -> dict[str, bytes]:
    """Read regular GNU/BSD ar members; thin archives are not expanded."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ExecutableEvidenceError("cannot read archive") from exc
    if len(data) > _MAX:
        raise ExecutableEvidenceError("archive exceeds size limit")
    if data.startswith(b"!<thin>\n"):
        raise ExecutableEvidenceError("thin archives are not expanded")
    if not data.startswith(b"!<arch>\n"):
        raise ExecutableEvidenceError("invalid archive")
    position = 8
    long_names = b""
    members: dict[str, bytes] = {}
    while position < len(data):
        if position + 60 > len(data):
            raise ExecutableEvidenceError("truncated archive header")
        header = data[position:position + 60]
        position += 60
        if header[58:60] != b"`\n":
            raise ExecutableEvidenceError("invalid archive header")
        try:
            size = int(header[48:58].strip() or b"0")
        except ValueError as exc:
            raise ExecutableEvidenceError("invalid archive member size") from exc
        if size < 0 or position + size > len(data):
            raise ExecutableEvidenceError("truncated archive member")
        body = data[position:position + size]
        position += size + (size & 1)
        name = header[:16].decode("ascii", "replace").strip()
        if name == "//":
            long_names = body
            continue
        if name in ("/", "/SYM64/", "__.SYMDEF", "__.SYMDEF SORTED"):
            continue
        if name.startswith("#1/"):
            try:
                length = int(name[3:])
            except ValueError as exc:
                raise ExecutableEvidenceError("invalid BSD archive name") from exc
            if length > len(body):
                raise ExecutableEvidenceError("invalid BSD archive name")
            name = body[:length].decode("utf-8", "replace").rstrip("\x00")
            body = body[length:]
        elif name.startswith("/") and name[1:].isdigit():
            offset = int(name[1:])
            end = long_names.find(b"/", offset)
            if end < 0:
                end = long_names.find(b"\n", offset)
            if end < 0:
                end = len(long_names)
            name = long_names[offset:end].decode("utf-8", "replace")
        else:
            name = name.rstrip("/")
        if name:
            members[name] = body
    return members


def _validate_signature(signature: Any) -> None:
    if not isinstance(signature, dict) or set(signature) != _SIGNATURE_FIELDS:
        raise ExecutableEvidenceError("invalid evidence signature")
    if not isinstance(signature["role"], str) \
            or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", signature["role"]):
        raise ExecutableEvidenceError("invalid evidence signer role")
    if not _hex64(signature["key_id"]) or not _hex64(signature["public_key"]) \
            or not isinstance(signature["signature"], str) \
            or not re.fullmatch(r"[0-9a-f]{128}", signature["signature"]):
        raise ExecutableEvidenceError("invalid evidence signature encoding")


def _validate_evidence(evidence: Any) -> None:
    if not isinstance(evidence, dict) or set(evidence) != _EVIDENCE_FIELDS:
        raise ExecutableEvidenceError("invalid executable evidence fields")
    if evidence["schema"] != SCHEMA or evidence["version"] != 1:
        raise ExecutableEvidenceError("unsupported executable evidence")
    if evidence["lane"] != "host-ld":
        raise ExecutableEvidenceError("unsupported executable evidence lane")
    _validate_closure(evidence["closure"])
    if not _hex64(evidence["closure_sha256"]):
        raise ExecutableEvidenceError("invalid closure digest")
    if evidence["closure_sha256"] != hashlib.sha256(
            canonical_json_bytes(evidence["closure"])).hexdigest():
        raise ExecutableEvidenceError("closure digest does not match content")
    if not isinstance(evidence["objects"], list) \
            or len(evidence["objects"]) > 65536:
        raise ExecutableEvidenceError("invalid evidence objects")
    for item in evidence["objects"]:
        if not isinstance(item, dict) \
                or set(item) != {"source", "path", "sha256", "size", "package_digest"}:
            raise ExecutableEvidenceError("invalid evidence object")
        if item["source"] not in {"input", "archive-member"} \
                or not isinstance(item["path"], str) \
                or not _hex64(item["sha256"]) \
                or not isinstance(item["size"], int) \
                or isinstance(item["size"], bool) or item["size"] < 0 \
                or not _hex64(item["package_digest"]):
            raise ExecutableEvidenceError("invalid evidence object identity")
    if not isinstance(evidence["packages"], list) \
            or len(evidence["packages"]) > 4096:
        raise ExecutableEvidenceError("invalid evidence packages")
    for item in evidence["packages"]:
        if not isinstance(item, dict) \
                or set(item) != {"package_digest", "signer_key_id"} \
                or not _hex64(item["package_digest"]) \
                or not _hex64(item["signer_key_id"]):
            raise ExecutableEvidenceError("invalid evidence package identity")
    if not isinstance(evidence["executable"], dict) \
            or set(evidence["executable"]) != {"sha256", "size"} \
            or not _hex64(evidence["executable"]["sha256"]) \
            or not isinstance(evidence["executable"]["size"], int) \
            or isinstance(evidence["executable"]["size"], bool) \
            or evidence["executable"]["size"] < 0:
        raise ExecutableEvidenceError("invalid executable identity")
    if evidence["scope"] != _SCOPE or evidence["unverified"] != _UNVERIFIED:
        raise ExecutableEvidenceError("invalid evidence scope")
    _validate_signature(evidence["signature"])


def load_evidence(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        evidence = parse_json_bytes(raw)
    except (OSError, ClosureError) as exc:
        raise ExecutableEvidenceError("cannot read executable evidence") from exc
    if canonical_json_bytes(evidence) != raw:
        raise ExecutableEvidenceError("executable evidence is not canonical")
    _validate_evidence(evidence)
    return evidence


def _package_identity(package: Path, anchors: dict[str, Any],
                      role: str, now: int | None) -> dict[str, str]:
    result = authorize_package(package, anchors, role, now)
    if result["decision"] != "admit":
        raise ExecutableEvidenceError(
            "object package is not authorized: " + "; ".join(result.get("reasons", [])))
    base = verify_package(package)
    if base["decision"] != "admit":
        raise ExecutableEvidenceError("object package integrity is invalid")
    anchor = result.get("authorized_anchor")
    if not anchor:
        raise ExecutableEvidenceError("object package has no authorized signer")
    return {
        "package_digest": result["package_digest"],
        "object_sha256": base["object_sha256"],
        "signer_key_id": anchor["key_id"],
    }


def create_evidence(closure_path: Path, base: Path, packages: list[Path],
                    anchors: dict[str, Any], seed: bytes,
                    role: str = "producer", now: int | None = None,
                    object_role: str = "producer") -> dict[str, Any]:
    from link_closure import load_closure, verify_closure
    closure = load_closure(closure_path)
    if closure["lane"] != "host-ld":
        raise ExecutableEvidenceError("unsupported link lane")
    verify_closure(closure_path, base)

    package_identities = {}
    package_records = {}
    for package in packages:
        identity = _package_identity(package, anchors, object_role, now)
        package_identities[identity["object_sha256"]] = identity["package_digest"]
        package_records[identity["package_digest"]] = {
            "package_digest": identity["package_digest"],
            "signer_key_id": identity["signer_key_id"],
        }

    objects: list[dict[str, Any]] = []
    for item in closure["inputs"]:
        if item["kind"] != "object":
            continue
        package_digest = package_identities.get(item["sha256"])
        if not package_digest:
            raise ExecutableEvidenceError(
                "object lacks an admitted package: " + item["path"])
        objects.append({
            "source": "input",
            "path": item["path"],
            "sha256": item["sha256"],
            "size": item["size"],
            "package_digest": package_digest,
        })
    for member in closure["archive_members"]:
        archive = Path(member["archive"])
        if not archive.is_absolute():
            archive = base / archive
        contents = _ar_members(archive)
        if member["member"] not in contents:
            raise ExecutableEvidenceError("archive member is missing")
        data = contents[member["member"]]
        digest = hashlib.sha256(data).hexdigest()
        package_digest = package_identities.get(digest)
        if not package_digest:
            raise ExecutableEvidenceError(
                "archive member lacks an admitted package: " + member["member"])
        objects.append({
            "source": "archive-member",
            "path": member["archive"] + "(" + member["member"] + ")",
            "sha256": digest,
            "size": len(data),
            "package_digest": package_digest,
        })
    objects.sort(key=lambda item: (item["source"], item["path"]))
    if not objects:
        raise ExecutableEvidenceError("link closure has no admitted objects")

    public = ed25519_public_key(seed)
    key_id = hashlib.sha256(public).hexdigest()
    matching = [key for key in active_keys(anchors, role, now)
                if key["key_id"] == key_id]
    if len(matching) != 1:
        raise ExecutableEvidenceError("evidence signer is not authorized")

    closure_bytes = canonical_json_bytes(closure)
    evidence = {
        "schema": SCHEMA,
        "version": 1,
        "lane": "host-ld",
        "closure": closure,
        "closure_sha256": hashlib.sha256(closure_bytes).hexdigest(),
        "objects": objects,
        "packages": [package_records[key] for key in sorted(package_records)],
        "executable": {
            "sha256": closure["output"]["sha256"],
            "size": closure["output"]["size"],
        },
        "scope": list(_SCOPE),
        "unverified": list(_UNVERIFIED),
        "signature": None,
    }
    evidence["signature"] = {
        "role": role,
        "key_id": key_id,
        "public_key": public.hex(),
        "signature": "",
    }
    signature = ed25519_sign(seed, _payload(evidence))
    evidence["signature"]["signature"] = signature.hex()
    _validate_evidence(evidence)
    return evidence


def verify_evidence(evidence: dict[str, Any], base: Path,
                    anchors: dict[str, Any], role: str = "producer",
                    now: int | None = None,
                    executable: Path | None = None,
                    check_inputs: bool = False,
                    expected_executable_digest: str | None = None,
                    expected_closure_digest: str | None = None) -> dict[str, Any]:
    _validate_evidence(evidence)
    if now is not None and (not isinstance(now, int)
                            or isinstance(now, bool) or now < 0):
        raise ExecutableEvidenceError("invalid verification time")
    signature = evidence["signature"]
    if signature["role"] != role:
        raise ExecutableEvidenceError("evidence signer role differs from expected role")
    public = bytes.fromhex(signature["public_key"])
    if hashlib.sha256(public).hexdigest() != signature["key_id"]:
        raise ExecutableEvidenceError("evidence signer key id mismatch")
    if not ed25519_verify(public, _payload(evidence),
                           bytes.fromhex(signature["signature"])):
        raise ExecutableEvidenceError("executable evidence signature is invalid")
    matching = [key for key in active_keys(anchors, role, now)
                if key["key_id"] == signature["key_id"]]
    if len(matching) != 1:
        raise ExecutableEvidenceError("evidence signer is not currently authorized")
    if expected_closure_digest is not None \
            and evidence["closure_sha256"] != expected_closure_digest:
        raise ExecutableEvidenceError("closure differs from expected closure")
    if expected_executable_digest is not None \
            and evidence["executable"]["sha256"] != expected_executable_digest:
        raise ExecutableEvidenceError("executable differs from expected image")

    if check_inputs:
        # Re-check the captured files against the embedded closure.  The
        # closure itself is already authenticated by the evidence signature.
        closure = evidence["closure"]
        for item in closure["inputs"]:
            path = Path(item["path"])
            if not path.is_absolute():
                path = base / path
            digest, size = _sha256(path)
            if digest != item["sha256"] or size != item["size"]:
                raise ExecutableEvidenceError(
                    "closure input differs: " + item["path"])
        for item in closure["archive_members"]:
            archive = Path(item["archive"])
            if not archive.is_absolute():
                archive = base / archive
            digest, size = _sha256(archive)
            if digest != item["archive_sha256"] \
                    or size != item["archive_size"]:
                raise ExecutableEvidenceError("archive differs")
        for field in ("linker", "map"):
            item = closure[field]
            path = Path(item["path"])
            if not path.is_absolute():
                path = base / path
            digest, size = _sha256(path)
            if digest != item["sha256"] or size != item["size"]:
                raise ExecutableEvidenceError(field + " differs")

    if executable is None:
        executable = Path(evidence["closure"]["output"]["path"])
        if not executable.is_absolute():
            executable = base / executable
    digest, size = _sha256(executable)
    if digest != evidence["executable"]["sha256"] \
            or size != evidence["executable"]["size"]:
        raise ExecutableEvidenceError("final executable differs from evidence")
    return {
        "schema": VERIFICATION_SCHEMA,
        "decision": "admit",
        "executable_sha256": digest,
        "closure_sha256": evidence["closure_sha256"],
        "objects": len(evidence["objects"]),
        "packages": len(evidence["packages"]),
        "signer_key_id": signature["key_id"],
        "execution_verified": False,
        "admission_revalidated": False,
    }


def write_evidence(path: Path, evidence: dict[str, Any]) -> None:
    _validate_evidence(evidence)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json_bytes(evidence))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="sign final-executable evidence")
    create.add_argument("--closure", required=True, type=Path)
    create.add_argument("--base-dir", required=True, type=Path)
    create.add_argument("--anchors", required=True, type=Path)
    create.add_argument("--signing-key", required=True, type=Path)
    create.add_argument("--object-package", action="append", default=[], type=Path)
    create.add_argument("--role", default="producer")
    create.add_argument("--object-role", default="producer")
    create.add_argument("--now", type=int)
    create.add_argument("--out", required=True, type=Path)
    verify = sub.add_parser("verify", help="verify final-executable evidence")
    verify.add_argument("--evidence", required=True, type=Path)
    verify.add_argument("--base-dir", required=True, type=Path)
    verify.add_argument("--anchors", required=True, type=Path)
    verify.add_argument("--executable", type=Path)
    verify.add_argument("--check-inputs", action="store_true")
    verify.add_argument("--expected-executable-digest")
    verify.add_argument("--expected-closure-digest")
    verify.add_argument("--role", default="producer")
    verify.add_argument("--now", type=int)
    args = parser.parse_args(argv)
    try:
        anchors = load_anchors(args.anchors)
        if args.command == "create":
            seed = _load_key(args.signing_key, "evidence signing key")
            evidence = create_evidence(
                args.closure, args.base_dir, args.object_package,
                anchors, seed, args.role, args.now, args.object_role)
            write_evidence(args.out, evidence)
            print(json.dumps({
                "schema": SCHEMA,
                "closure_sha256": evidence["closure_sha256"],
                "executable_sha256": evidence["executable"]["sha256"],
                "objects": len(evidence["objects"]),
                "packages": len(evidence["packages"]),
            }, sort_keys=True))
            return 0
        evidence = load_evidence(args.evidence)
        result = verify_evidence(
            evidence, args.base_dir, anchors, role=args.role, now=args.now,
            executable=args.executable, check_inputs=args.check_inputs,
            expected_executable_digest=args.expected_executable_digest,
            expected_closure_digest=args.expected_closure_digest)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (ExecutableEvidenceError, LinkClosureError, VerifyError,
            ClosureError, OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"decision": "reject", "reason": str(exc)}),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())