#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W27: verified capsule construction, signatures and transport.

The capsule is not executed here.  Packaging promotes only a complete,
verified closure and preserves the previous archive on failure.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile
import tempfile
from typing import Any, Iterable

from capsule_contract import (
    CapsuleError,
    build_capsule,
    capsule_digest,
    load_manifest,
    verify_capsule,
)
from executable_evidence import load_evidence, verify_evidence
from final_contract import RESULT_SCHEMA as FINAL_CONTRACT_SCHEMA
from link_closure import load_closure, verify_closure
from package import publish_archive
from portable_closure import (
    atomic_write_bytes,
    canonical_json_bytes,
    parse_json_bytes,
)
from portable_policy import active_keys, load_anchors
from portable_verify import (
    VerifyError,
    _load_key,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
)
from post_link import verify_post_link

SIGNATURE_SCHEMA = "basm-capsule-signature-v1"
_SIGNATURE_FIELDS = {
    "schema", "version", "capsule_digest", "role", "key_id",
    "public_key", "signature",
}
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_PREFIX = "basm-capsule"
_MAX_FILE = 1024**3
_MAX_TOTAL = 4 * 1024**3


class CapsulePackageError(ValueError):
    """The capsule cannot be built, signed, verified or transported."""


def _file_identity(path: Path) -> dict[str, Any]:
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("rb") as stream:
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    break
                size += len(block)
                if size > _MAX_FILE:
                    raise CapsulePackageError("capsule member exceeds size limit")
                digest.update(block)
    except OSError as exc:
        raise CapsulePackageError("cannot read capsule member") from exc
    return {"sha256": digest.hexdigest(), "size": size}


def build_verified_capsule(out: Path, executable: Path, closure: Path,
                           base: Path, evidence_path: Path,
                           post_link_result: Path,
                           anchors: dict[str, Any],
                           evidence_role: str = "producer",
                           now: int | None = None,
                           final_contract_result: Path | None = None,
                           contract: Path | None = None,
                           target: Path | None = None,
                           source: Path | None = None,
                           object_receipt: Path | None = None,
                           resources: Iterable[tuple[str, Path]] = (),
                           configuration: Path | None = None,
                           dependencies: Iterable[str] = (),
                           consumer: dict[str, Any] | None = None,
                           metadata: dict[str, str] | None = None,
                           include_inputs: bool = True) -> dict[str, Any]:
    """Verify W22-W25 first, then build a complete capsule."""
    closure_obj = load_closure(closure)
    verify_closure(closure, base)
    evidence = load_evidence(evidence_path)
    verify_evidence(evidence, base, anchors, role=evidence_role, now=now,
                    executable=executable)
    computed_post = verify_post_link(
        executable, evidence_path, base, anchors, role=evidence_role,
        now=now, closure=closure)
    try:
        supplied_post = json.loads(Path(post_link_result).read_text())
    except (OSError, ValueError) as exc:
        raise CapsulePackageError("cannot read post-link result") from exc
    if supplied_post != computed_post:
        raise CapsulePackageError("post-link result does not match current verification")

    if final_contract_result is not None:
        if contract is None:
            raise CapsulePackageError("final contract result requires a contract")
        from final_contract import check_final_image
        computed_contract = check_final_image(
            executable, post_link_result, contract, target, source,
            object_receipt)
        try:
            supplied_contract = json.loads(Path(final_contract_result).read_text())
        except (OSError, ValueError) as exc:
            raise CapsulePackageError("cannot read final contract result") from exc
        if supplied_contract != computed_contract:
            raise CapsulePackageError(
                "final contract result does not match current verification")
        if supplied_contract.get("schema") != FINAL_CONTRACT_SCHEMA \
                or supplied_contract.get("status") != "VERIFIED_WITHIN_MODEL":
            raise CapsulePackageError("final contract result is not verified")

    chain = [
        ("link-closure", "basm-link-closure-v1", closure),
        ("link-map", "linker-map", base / closure_obj["map"]["path"]),
        ("link-tool", "native-executable", base / closure_obj["linker"]["path"]),
        ("executable-evidence", "basm-executable-evidence-v1", evidence_path),
        ("post-link-result", "basm-post-link-verification-v1", post_link_result),
    ]
    if final_contract_result is not None:
        chain.append(("final-contract-result",
                      "bearbasm-final-image-contract-result-v1",
                      final_contract_result))
    if include_inputs:
        for index, item in enumerate(closure_obj["inputs"]):
            path = Path(item["path"])
            if not path.is_absolute():
                path = base / path
            chain.append((f"link-input-{index:04d}",
                          "link-input-" + item["kind"], path))
    manifest = build_capsule(
        out, executable,
        resources=resources,
        configuration=configuration,
        chain_evidence=chain,
        dependencies=dependencies,
        consumer=consumer,
        metadata=metadata,
    )
    return {
        "schema": "basm-capsule-build-v1",
        "status": "built",
        "capsule_digest": capsule_digest(manifest),
        "members": len(manifest["members"]),
        "executable_sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
    }


def _signature_payload(capsule_digest_value: str,
                       signer: dict[str, str]) -> bytes:
    return (b"basm-capsule-signature-v1\x00" + canonical_json_bytes({
        "capsule_digest": capsule_digest_value,
        "signer": signer,
    }))


def sign_capsule(capsule: Path, anchors: dict[str, Any], seed: bytes,
                 role: str = "packager",
                 now: int | None = None) -> dict[str, Any]:
    verify_capsule(capsule)
    manifest = load_manifest(capsule / "manifest.json")
    digest = capsule_digest(manifest)
    public = ed25519_public_key(seed)
    key_id = hashlib.sha256(public).hexdigest()
    matching = [key for key in active_keys(anchors, role, now)
                if key["key_id"] == key_id]
    if len(matching) != 1:
        raise CapsulePackageError("capsule signer is not authorized")
    signer = {"role": role, "key_id": key_id, "public_key": public.hex()}
    envelope = {
        "schema": SIGNATURE_SCHEMA,
        "version": 1,
        "capsule_digest": digest,
        "role": role,
        "key_id": key_id,
        "public_key": public.hex(),
        "signature": "",
    }
    signature = ed25519_sign(seed, _signature_payload(digest, signer))
    envelope["signature"] = signature.hex()
    directory = capsule / "signatures"
    directory.mkdir(exist_ok=True)
    target = directory / f"{role}-{key_id}.json"
    if target.exists():
        raise CapsulePackageError("capsule signature already exists")
    atomic_write_bytes(target, canonical_json_bytes(envelope))
    return {
        "schema": "basm-capsule-signature-v1",
        "role": role,
        "key_id": key_id,
        "capsule_digest": digest,
    }


def verify_signature(capsule: Path, anchors: dict[str, Any],
                     role: str = "packager",
                     now: int | None = None) -> dict[str, Any]:
    result = verify_capsule(capsule)
    directory = capsule / "signatures"
    if not directory.is_dir() or directory.is_symlink():
        raise CapsulePackageError("capsule signatures are missing")
    matches = []
    for path in sorted(directory.iterdir(), key=lambda item: item.name):
        if not path.is_file() or path.is_symlink() or path.stat().st_nlink != 1:
            raise CapsulePackageError("invalid capsule signature file")
        try:
            raw = path.read_bytes()
            envelope = parse_json_bytes(raw)
        except Exception as exc:
            raise CapsulePackageError("cannot read capsule signature") from exc
        if canonical_json_bytes(envelope) != raw \
                or not isinstance(envelope, dict) \
                or set(envelope) != _SIGNATURE_FIELDS:
            raise CapsulePackageError("invalid capsule signature envelope")
        if envelope["schema"] != SIGNATURE_SCHEMA \
                or envelope["version"] != 1:
            raise CapsulePackageError("unsupported capsule signature")
        if envelope["capsule_digest"] != result["capsule_digest"]:
            raise CapsulePackageError("signature names a different capsule")
        if envelope["role"] != role:
            continue
        if not _HEX64.fullmatch(envelope["key_id"]) \
                or not _HEX64.fullmatch(envelope["public_key"]) \
                or not isinstance(envelope["signature"], str) \
                or not re.fullmatch(r"[0-9a-f]{128}", envelope["signature"]):
            raise CapsulePackageError("invalid capsule signature encoding")
        public = bytes.fromhex(envelope["public_key"])
        if hashlib.sha256(public).hexdigest() != envelope["key_id"]:
            raise CapsulePackageError("capsule signature key id mismatch")
        signer = {
            "role": role,
            "key_id": envelope["key_id"],
            "public_key": envelope["public_key"],
        }
        if not ed25519_verify(
                public, _signature_payload(result["capsule_digest"], signer),
                bytes.fromhex(envelope["signature"])):
            raise CapsulePackageError("capsule signature is invalid")
        matching = [key for key in active_keys(anchors, role, now)
                    if key["key_id"] == envelope["key_id"]]
        if len(matching) != 1:
            raise CapsulePackageError("capsule signer is not currently authorized")
        matches.append({
            "role": role,
            "key_id": envelope["key_id"],
            "capsule_digest": result["capsule_digest"],
        })
    if len(matches) != 1:
        raise CapsulePackageError("expected exactly one authorized capsule signature")
    return {
        "schema": "basm-capsule-signature-verification-v1",
        "valid": True,
        "signature": matches[0],
        "capsule": result,
    }


def _entries(capsule: Path) -> dict[str, tuple[bytes, int]]:
    manifest = load_manifest(capsule / "manifest.json")
    entries = {
        "manifest.json": (canonical_json_bytes(manifest), 0o644),
    }
    for member in manifest["members"]:
        path = capsule / member["path"]
        entries[member["path"]] = (path.read_bytes(), 0o644)
    signatures = capsule / "signatures"
    if signatures.is_dir():
        for path in sorted(signatures.iterdir(), key=lambda item: item.name):
            if not path.is_file() or path.is_symlink():
                raise CapsulePackageError("invalid signature entry")
            entries[f"signatures/{path.name}"] = (path.read_bytes(), 0o644)
    return entries


def pack_capsule(capsule: Path, archive: Path,
                 epoch: int = 0) -> dict[str, Any]:
    try:
        result = verify_capsule(capsule)
        entries = _entries(capsule)
    except CapsuleError as exc:
        raise CapsulePackageError(str(exc)) from exc
    if not any(name.startswith("signatures/") for name in entries):
        raise CapsulePackageError("capsule has no signature")
    checksum = publish_archive(archive, _PREFIX, entries, epoch)
    archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    return {
        "schema": "basm-capsule-archive-v1",
        "archive": str(archive),
        "checksum": str(checksum),
        "sha256": archive_digest,
        "capsule_digest": result["capsule_digest"],
        "executable_sha256": result["executable_sha256"],
    }


def _checksum(archive: Path) -> str:
    sidecar = archive.with_name(archive.name + ".sha256")
    try:
        info = archive.lstat()
        side_info = sidecar.lstat()
    except OSError as exc:
        raise CapsulePackageError("capsule archive or checksum is missing") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) \
            or info.st_nlink != 1 or stat.S_ISLNK(side_info.st_mode) \
            or not stat.S_ISREG(side_info.st_mode) or side_info.st_nlink != 1:
        raise CapsulePackageError("capsule archive must be a regular file")
    lines = sidecar.read_text(encoding="ascii").splitlines()
    if len(lines) != 1:
        raise CapsulePackageError("invalid capsule checksum")
    parts = lines[0].split("  ", 1)
    if len(parts) != 2 or not _HEX64.fullmatch(parts[0]) \
            or parts[1] != archive.name:
        raise CapsulePackageError("invalid capsule checksum")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != parts[0]:
        raise CapsulePackageError("capsule archive checksum mismatch")
    return digest


def _safe_name(name: str) -> str:
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        raise CapsulePackageError("unsafe capsule archive member")
    if name.endswith("/"):
        name = name[:-1]
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts) \
            or parts[0] != _PREFIX:
        raise CapsulePackageError("capsule archive member escapes root")
    relative = "/".join(parts[1:])
    if relative == "manifest.json":
        return relative
    if len(parts) == 4 and parts[1:3] == ["blobs", "sha256"] \
            and _HEX64.fullmatch(parts[3]):
        return relative
    if len(parts) == 3 and parts[1] == "signatures" \
            and re.fullmatch(r"[a-z0-9._-]+-[0-9a-f]{64}\.json", parts[2]):
        return relative
    raise CapsulePackageError("unexpected capsule archive member")


def unpack_capsule(archive: Path, destination: Path,
                   anchors: dict[str, Any] | None = None,
                   role: str = "packager",
                   now: int | None = None) -> dict[str, Any]:
    _checksum(archive)
    destination = destination.resolve()
    if destination.exists() or destination.is_symlink():
        raise CapsulePackageError("capsule destination already exists")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="." + destination.name + ".tmp-",
                                    dir=destination.parent))
    try:
        try:
            bundle = tarfile.open(archive, "r:gz")
        except (OSError, tarfile.TarError) as exc:
            raise CapsulePackageError("cannot open capsule archive") from exc
        seen = set()
        total = 0
        with bundle:
            members = bundle.getmembers()
            if len(members) > _MAX_TOTAL // 4096 + 128:
                raise CapsulePackageError("too many capsule archive members")
            for member in members:
                relative = _safe_name(member.name)
                if relative in seen:
                    raise CapsulePackageError("duplicate capsule archive member")
                seen.add(relative)
                if not member.isreg() or member.linkname:
                    raise CapsulePackageError("capsule archive links are forbidden")
                if member.size < 0 or member.size > _MAX_FILE:
                    raise CapsulePackageError("capsule archive member is too large")
                total += member.size
                if total > _MAX_TOTAL:
                    raise CapsulePackageError("capsule archive expands too far")
            if _PREFIX + "/manifest.json" not in {
                    member.name.rstrip("/") for member in members}:
                raise CapsulePackageError("capsule archive is missing manifest")
            for member in members:
                relative = _safe_name(member.name)
                target = staging / _PREFIX / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                source = bundle.extractfile(member)
                if source is None:
                    raise CapsulePackageError("cannot read capsule archive member")
                with target.open("xb") as output:
                    remaining = member.size
                    while remaining:
                        block = source.read(min(1024 * 1024, remaining))
                        if not block:
                            raise CapsulePackageError("truncated capsule archive")
                        output.write(block)
                        remaining -= len(block)
                    output.flush()
                    os.fsync(output.fileno())
        result = verify_capsule(staging / _PREFIX)
        signature = None
        if anchors is not None:
            signature = verify_signature(staging / _PREFIX, anchors, role, now)
        os.replace(staging / _PREFIX, destination)
        return {
            "schema": "basm-capsule-unpack-v1",
            "status": "unpacked",
            "capsule_digest": result["capsule_digest"],
            "executable_sha256": result["executable_sha256"],
            "signature": signature,
        }
    except (CapsuleError, CapsulePackageError, VerifyError, OSError,
            tarfile.TarError) as exc:
        if isinstance(exc, (CapsuleError, CapsulePackageError, VerifyError)):
            raise
        raise CapsulePackageError(str(exc)) from exc
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="build a verified capsule")
    build.add_argument("--out", required=True, type=Path)
    build.add_argument("--executable", required=True, type=Path)
    build.add_argument("--closure", required=True, type=Path)
    build.add_argument("--base-dir", required=True, type=Path)
    build.add_argument("--evidence", required=True, type=Path)
    build.add_argument("--anchors", required=True, type=Path)
    build.add_argument("--evidence-role", default="producer")
    build.add_argument("--now", type=int)
    build.add_argument("--post-link-result", required=True, type=Path)
    build.add_argument("--final-contract-result", type=Path)
    build.add_argument("--contract", type=Path)
    build.add_argument("--target", type=Path)
    build.add_argument("--source", type=Path)
    build.add_argument("--object-receipt", type=Path)
    build.add_argument("--resource", action="append", default=[],
                       help="logical-id=path")
    build.add_argument("--config", type=Path)
    build.add_argument("--dependency", action="append", default=[])
    build.add_argument("--consumer", type=Path)
    build.add_argument("--metadata", action="append", default=[],
                       help="key=value")
    sign = sub.add_parser("sign", help="sign a capsule")
    sign.add_argument("--capsule", required=True, type=Path)
    sign.add_argument("--anchors", required=True, type=Path)
    sign.add_argument("--key", required=True, type=Path)
    sign.add_argument("--role", default="packager")
    sign.add_argument("--now", type=int)
    verify = sub.add_parser("verify", help="verify a capsule and signature")
    verify.add_argument("--capsule", required=True, type=Path)
    verify.add_argument("--anchors", required=True, type=Path)
    verify.add_argument("--role", default="packager")
    verify.add_argument("--now", type=int)
    pack = sub.add_parser("pack", help="pack a signed capsule")
    pack.add_argument("--capsule", required=True, type=Path)
    pack.add_argument("--out", required=True, type=Path)
    pack.add_argument("--epoch", type=int, default=0)
    unpack = sub.add_parser("unpack", help="unpack and verify a capsule")
    unpack.add_argument("--archive", required=True, type=Path)
    unpack.add_argument("--out", required=True, type=Path)
    unpack.add_argument("--anchors", type=Path)
    unpack.add_argument("--role", default="packager")
    unpack.add_argument("--now", type=int)
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            anchors = load_anchors(args.anchors)
            resources = []
            for item in args.resource:
                member_id, separator, path = item.partition("=")
                if not separator:
                    raise CapsulePackageError("resource must be id=path")
                resources.append((member_id, Path(path)))
            metadata = {}
            for item in args.metadata:
                key, separator, value = item.partition("=")
                if not separator:
                    raise CapsulePackageError("metadata must be key=value")
                metadata[key] = value
            consumer = json.loads(args.consumer.read_text()) if args.consumer else None
            result = build_verified_capsule(
                args.out, args.executable, args.closure, args.base_dir,
                args.evidence, args.post_link_result, anchors,
                evidence_role=args.evidence_role, now=args.now,
                final_contract_result=args.final_contract_result,
                contract=args.contract, target=args.target, source=args.source,
                object_receipt=args.object_receipt,
                resources=resources, configuration=args.config,
                dependencies=args.dependency, consumer=consumer,
                metadata=metadata)
            print(json.dumps(result, sort_keys=True))
            return 0
        if args.command == "sign":
            anchors = load_anchors(args.anchors)
            seed = _load_key(args.key, "capsule signing key")
            print(json.dumps(sign_capsule(args.capsule, anchors, seed,
                                          args.role, args.now), sort_keys=True))
            return 0
        if args.command == "verify":
            anchors = load_anchors(args.anchors)
            print(json.dumps(verify_signature(args.capsule, anchors,
                                              args.role, args.now),
                             sort_keys=True))
            return 0
        if args.command == "pack":
            print(json.dumps(pack_capsule(args.capsule, args.out, args.epoch),
                             sort_keys=True))
            return 0
        anchors = load_anchors(args.anchors) if args.anchors else None
        print(json.dumps(unpack_capsule(args.archive, args.out, anchors,
                                        args.role, args.now), sort_keys=True))
        return 0
    except (CapsuleError, CapsulePackageError, VerifyError, OSError,
            ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"decision": "reject", "reason": str(exc)}),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())