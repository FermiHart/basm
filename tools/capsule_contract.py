#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W26: capsule manifest contract and closure validation.

A capsule is a deterministic content-addressed container.  It is not a loader,
sandbox, or runtime isolation guarantee.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import sys
from typing import Any, Iterable

from portable_closure import (
    ClosureError,
    atomic_write_bytes,
    canonical_json_bytes,
    parse_json_bytes,
)
from portable_evidence import EvidencePathError, Member, PackagePaths

SCHEMA = "basm-capsule-manifest-v1"
VERIFICATION_SCHEMA = "basm-capsule-verification-v1"
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_ROLES = {"executable", "resource", "configuration", "chain-evidence"}
_TOP_FIELDS = {"schema", "version", "executable", "members", "dependencies",
               "consumer", "metadata"}
_REQUIRED_FIELDS = {"schema", "version", "executable", "members", "consumer"}
_MEMBER_FIELDS = {"id", "role", "path", "sha256", "size", "format"}
_CONSUMER_FIELDS = {"runtime", "entry_symbol", "isolation", "network", "filesystem"}
_MAX_MEMBERS = 4096
_MAX_TOTAL = 4 * 1024**3


class CapsuleError(ValueError):
    """The capsule manifest or closure is invalid."""


def capsule_digest(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(
        b"basm-capsule-manifest-v1\x00" + canonical_json_bytes(manifest)
    ).hexdigest()


def _validate_member(member: Any) -> None:
    if not isinstance(member, dict) or set(member) != _MEMBER_FIELDS:
        raise CapsuleError("invalid capsule member fields")
    if not isinstance(member["id"], str) or not _ID.fullmatch(member["id"]):
        raise CapsuleError("invalid capsule member id")
    if member["role"] not in _ROLES:
        raise CapsuleError("unknown capsule member role")
    if not isinstance(member["path"], str) \
            or not _HEX64.fullmatch(member["sha256"]):
        raise CapsuleError("invalid capsule member identity")
    if member["path"] != "blobs/sha256/" + member["sha256"]:
        raise CapsuleError("capsule member path is not content-addressed")
    if not isinstance(member["size"], int) or isinstance(member["size"], bool) \
            or not 0 <= member["size"] <= 1024**3:
        raise CapsuleError("invalid capsule member size")
    if not isinstance(member["format"], str) \
            or not 1 <= len(member["format"].encode()) <= 128:
        raise CapsuleError("invalid capsule member format")


def validate_manifest(manifest: Any) -> None:
    if not isinstance(manifest, dict) \
            or set(manifest) - _TOP_FIELDS \
            or not _REQUIRED_FIELDS <= set(manifest):
        raise CapsuleError("invalid capsule manifest fields")
    if manifest["schema"] != SCHEMA or manifest["version"] != 1:
        raise CapsuleError("unsupported capsule manifest")
    if not isinstance(manifest["members"], list) \
            or not 1 <= len(manifest["members"]) <= _MAX_MEMBERS:
        raise CapsuleError("invalid capsule members")
    previous = None
    seen = set()
    total = 0
    executables = []
    for member in manifest["members"]:
        _validate_member(member)
        if previous is not None and member["id"] <= previous:
            raise CapsuleError("capsule members are not strictly ordered")
        previous = member["id"]
        if member["id"] in seen:
            raise CapsuleError("duplicate capsule member id")
        seen.add(member["id"])
        total += member["size"]
        if member["role"] == "executable":
            executables.append(member["id"])
    if total > _MAX_TOTAL:
        raise CapsuleError("capsule exceeds size budget")
    if len(executables) != 1 or manifest["executable"] != executables[0]:
        raise CapsuleError("capsule must name exactly one executable")
    dependencies = manifest.get("dependencies", [])
    if not isinstance(dependencies, list) \
            or len(dependencies) > _MAX_MEMBERS \
            or any(not isinstance(item, str) or item not in seen
                   for item in dependencies) \
            or len(set(dependencies)) != len(dependencies):
        raise CapsuleError("invalid capsule dependencies")
    if manifest["executable"] in dependencies:
        raise CapsuleError("executable cannot be its own dependency")
    consumer = manifest["consumer"]
    if not isinstance(consumer, dict) or set(consumer) != _CONSUMER_FIELDS:
        raise CapsuleError("invalid capsule consumer contract")
    if consumer["runtime"] != "linux-x86_64-static" \
            or consumer["isolation"] != "none" \
            or consumer["network"] != "none" \
            or consumer["filesystem"] != "none":
        raise CapsuleError("unsupported capsule consumer obligations")
    if not isinstance(consumer["entry_symbol"], str) \
            or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,95}",
                                consumer["entry_symbol"]):
        raise CapsuleError("invalid capsule entry symbol")
    metadata = manifest.get("metadata", {})
    if not isinstance(metadata, dict) or len(metadata) > 64:
        raise CapsuleError("invalid capsule metadata")
    for key, value in metadata.items():
        if not isinstance(key, str) or not _ID.fullmatch(key) \
                or not isinstance(value, str) \
                or len(value.encode()) > 256:
            raise CapsuleError("invalid capsule metadata entry")


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        manifest = parse_json_bytes(raw)
    except (OSError, ClosureError) as exc:
        raise CapsuleError("cannot read capsule manifest") from exc
    if canonical_json_bytes(manifest) != raw:
        raise CapsuleError("capsule manifest is not canonical")
    validate_manifest(manifest)
    return manifest


def _write_blob(root: Path, data: bytes) -> tuple[str, int]:
    digest = hashlib.sha256(data).hexdigest()
    directory = root / "blobs" / "sha256"
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / digest
    if target.exists():
        if target.is_symlink() or not target.is_file() \
                or target.read_bytes() != data:
            raise CapsuleError("blob collision")
    else:
        atomic_write_bytes(target, data)
    return digest, len(data)


def build_capsule(root: Path, executable: Path,
                  resources: Iterable[tuple[str, Path]] = (),
                  configuration: Path | None = None,
                  chain_evidence: Iterable[tuple[str, str, Path]] = (),
                  dependencies: Iterable[str] = (),
                  consumer: dict[str, Any] | None = None,
                  metadata: dict[str, str] | None = None) -> dict[str, Any]:
    """Build a capsule directory from explicitly selected files."""
    root = root.resolve()
    if root.exists() and any(root.iterdir()):
        raise CapsuleError("capsule output directory must be empty")
    root.mkdir(parents=True, exist_ok=True)
    members = []
    sources = [("executable", "executable", "elf64-executable", executable)]
    sources.extend((member_id, "resource", "raw", path)
                   for member_id, path in resources)
    if configuration is not None:
        sources.append(("configuration", "configuration", "json", configuration))
    sources.extend((member_id, "chain-evidence", fmt, path)
                   for member_id, fmt, path in chain_evidence)
    seen = set()
    for member_id, role, fmt, path in sources:
        if member_id in seen:
            raise CapsuleError("duplicate capsule member id")
        seen.add(member_id)
        try:
            data = Path(path).read_bytes()
        except OSError as exc:
            raise CapsuleError("cannot read capsule input") from exc
        digest, size = _write_blob(root, data)
        members.append({
            "id": member_id,
            "role": role,
            "path": f"blobs/sha256/{digest}",
            "sha256": digest,
            "size": size,
            "format": fmt,
        })
    members.sort(key=lambda item: item["id"])
    manifest = {
        "schema": SCHEMA,
        "version": 1,
        "executable": "executable",
        "members": members,
        "dependencies": list(dependencies),
        "consumer": consumer or {
            "runtime": "linux-x86_64-static",
            "entry_symbol": "_start",
            "isolation": "none",
            "network": "none",
            "filesystem": "none",
        },
        "metadata": metadata or {},
    }
    validate_manifest(manifest)
    atomic_write_bytes(root / "manifest.json", canonical_json_bytes(manifest))
    return manifest


def _actual_files(root: Path) -> tuple[set[str], set[str]]:
    blobs = set()
    other = set()
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(directory)
        relative = current.relative_to(root)
        if current.is_symlink():
            raise CapsuleError("capsule directory is a symlink")
        for name in dirnames:
            path = current / name
            if path.is_symlink() or not path.is_dir():
                raise CapsuleError("capsule contains a non-directory entry")
        for name in filenames:
            path = current / name
            rel = (relative / name).as_posix()
            if path.is_symlink() or not path.is_file():
                raise CapsuleError("capsule contains a non-regular entry")
            if rel.startswith("blobs/sha256/") and len(Path(rel).parts) == 3:
                blobs.add(rel)
            elif rel == "manifest.json":
                other.add(rel)
            elif rel.startswith("signatures/") and len(Path(rel).parts) == 2 \
                    and re.fullmatch(r"[a-z0-9._-]+-[0-9a-f]{64}\.json", name):
                other.add(rel)
            else:
                raise CapsuleError("capsule contains an undeclared file: " + rel)
    return blobs, other


def verify_capsule(root: Path) -> dict[str, Any]:
    root = Path(root)
    try:
        info = root.lstat()
    except OSError as exc:
        raise CapsuleError("cannot access capsule root") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise CapsuleError("capsule root must be a real directory")
    manifest_path = root / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file() \
            or manifest_path.stat().st_nlink != 1:
        raise CapsuleError("capsule manifest must be a regular file")
    manifest = load_manifest(manifest_path)
    blobs, _ = _actual_files(root)
    expected = {member["path"] for member in manifest["members"]}
    if blobs != expected:
        raise CapsuleError("capsule blob set differs from manifest")
    paths = PackagePaths(root)
    members = [
        Member(member["id"], member["role"], member["path"],
               member["sha256"], member["size"], True)
        for member in manifest["members"]
    ]
    try:
        paths.resolve_all(members)
    except EvidencePathError as exc:
        raise CapsuleError(str(exc)) from exc
    executable = next(member for member in manifest["members"]
                      if member["role"] == "executable")
    return {
        "schema": VERIFICATION_SCHEMA,
        "decision": "admit",
        "capsule_digest": capsule_digest(manifest),
        "members": len(manifest["members"]),
        "dependencies": len(manifest.get("dependencies", [])),
        "executable_sha256": executable["sha256"],
        "consumer": manifest["consumer"],
        "execution_verified": False,
        "confinement_verified": False,
    }


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="verify a capsule directory closure")
    verify.add_argument("--capsule", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.command == "verify":
        try:
            result = verify_capsule(args.capsule)
        except (CapsuleError, EvidencePathError, ClosureError, OSError,
                ValueError, KeyError, TypeError) as exc:
            print(json.dumps({"decision": "reject", "reason": str(exc)}),
                  file=sys.stderr)
            return 1
        print(json.dumps(result, sort_keys=True))
        return 0
    return 2


if __name__ == "__main__":
    import sys
    raise SystemExit(main())