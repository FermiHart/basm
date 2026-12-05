#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W07: deterministic transport and safe publication of evidence packages.

Packing includes only manifest-declared blobs and valid signature envelopes.
Unpacking verifies the checksum, rejects traversal/link entries, extracts into
a staging directory, verifies the complete package, and only then promotes it.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tarfile
import tempfile
from typing import Any

from package import output_directory_lock, publish_pair, stage_archive, stage_bytes
from portable_evidence import EvidencePathError, Member, PackagePaths
from portable_verify import VerifyError, verify_package

_PREFIX = "basm-evidence"
_ALLOWED_DIRS = {
    _PREFIX,
    _PREFIX + "/blobs",
    _PREFIX + "/blobs/sha256",
    _PREFIX + "/signatures",
}
_MAX_FILE = 1024**3
_MAX_TOTAL = 4 * 1024**3


class TransportError(ValueError):
    """The evidence transport is incomplete or unsafe."""


def _checksum_path(archive: Path) -> Path:
    return archive.with_name(archive.name + ".sha256")


def _archive_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _verify_checksum(archive: Path, checksum: Path) -> str:
    try:
        archive_info = archive.lstat()
        checksum_info = checksum.lstat()
    except FileNotFoundError as exc:
        raise TransportError("archive or checksum is missing") from exc
    if stat.S_ISLNK(archive_info.st_mode) or not stat.S_ISREG(archive_info.st_mode) \
            or archive_info.st_nlink != 1:
        raise TransportError("archive must be a regular file")
    if stat.S_ISLNK(checksum_info.st_mode) or not stat.S_ISREG(checksum_info.st_mode) \
            or checksum_info.st_nlink != 1:
        raise TransportError("checksum must be a regular file")
    raw = checksum.read_text(encoding="ascii").splitlines()
    if len(raw) != 1:
        raise TransportError("invalid checksum record")
    parts = raw[0].split("  ", 1)
    if len(parts) != 2 or len(parts[0]) != 64 or parts[1] != archive.name:
        raise TransportError("invalid checksum record")
    digest = _archive_digest(archive)
    if parts[0] != digest:
        raise TransportError("archive checksum mismatch")
    return digest


def pack_package(package_root: Path, archive: Path,
                 trusted_key: bytes | None = None,
                 required_role: str = "producer") -> dict[str, Any]:
    """Verify and publish a deterministic archive plus its checksum."""
    result = verify_package(package_root, trusted_key, required_role)
    if result["decision"] != "admit":
        raise TransportError("package is not admissible: " + "; ".join(result["reasons"]))
    paths = PackagePaths(package_root)
    raw_manifest = (paths.root / "manifest.json").read_bytes()
    manifest = json.loads(raw_manifest)
    entries: dict[str, tuple[bytes, int]] = {
        "manifest.json": (raw_manifest, 0o644),
    }
    members = [
        Member(item["id"], item["role"], item["path"], item["sha256"],
               item["size"], item["required"])
        for item in manifest["members"]
    ]
    resolved = paths.resolve_all(members)
    for item in manifest["members"]:
        entries[item["path"]] = (resolved[item["id"]].read_bytes(), 0o644)
    for signature in result["signatures"]:
        relative = f"signatures/{signature['role']}-{signature['key_id']}.json"
        path = paths.root / relative
        entries[relative] = (path.read_bytes(), 0o644)
    archive = archive.resolve()
    archive.parent.mkdir(parents=True, exist_ok=True)
    checksum = _checksum_path(archive)
    temporary, digest = stage_archive(archive, _PREFIX, entries, 0)
    checksum_temporary = None
    try:
        checksum_temporary = stage_bytes(
            checksum, (digest + "  " + archive.name + "\n").encode("ascii"))
        with output_directory_lock(archive.parent):
            publish_pair(archive, checksum, temporary, checksum_temporary)
    finally:
        temporary.unlink(missing_ok=True)
        if checksum_temporary is not None:
            checksum_temporary.unlink(missing_ok=True)
    return {"archive": str(archive), "checksum": str(checksum),
            "sha256": digest, "package_digest": result["package_digest"]}


def _safe_member_name(name: str) -> str:
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        raise TransportError("unsafe archive member")
    if name.endswith("/"):
        name = name[:-1]
    if not name or "//" in name:
        raise TransportError("unsafe archive member")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise TransportError("archive member contains traversal")
    if parts[0] != _PREFIX:
        raise TransportError("archive member outside package root")
    return name


def _extract_archive(archive: Path, staging: Path) -> None:
    try:
        bundle = tarfile.open(archive, "r:gz")
    except (OSError, tarfile.TarError) as exc:
        raise TransportError("cannot open evidence archive") from exc
    seen = set()
    total = 0
    with bundle:
        members = []
        for member in bundle:
            if len(members) >= 4096 + 64 + 8:
                raise TransportError("too many archive members")
            members.append(member)
        for member in members:
            name = _safe_member_name(member.name)
            if name in seen:
                raise TransportError("duplicate archive member")
            seen.add(name)
            if member.isdir():
                if name not in _ALLOWED_DIRS:
                    raise TransportError("unexpected archive directory")
                continue
            if not member.isreg() or member.linkname:
                raise TransportError("archive links and special files are forbidden")
            if member.size < 0 or member.size > _MAX_FILE:
                raise TransportError("archive member is too large")
            total += member.size
            if total > _MAX_TOTAL:
                raise TransportError("archive expands beyond budget")
            relative = name[len(_PREFIX) + 1:]
            if relative == "manifest.json":
                if member.size > 1024 * 1024:
                    raise TransportError("manifest is too large")
            elif relative.startswith("blobs/sha256/") and len(relative.split("/")) == 3:
                pass
            elif relative.startswith("signatures/") and relative.endswith(".json") \
                    and len(relative.split("/")) == 2:
                pass
            else:
                raise TransportError("unexpected archive member")
        required = {_PREFIX + "/manifest.json"}
        if not required <= seen:
            raise TransportError("archive is missing required members")
        for member in members:
            name = _safe_member_name(member.name)
            if member.isdir():
                continue
            relative = name[len(_PREFIX) + 1:]
            destination = staging / _PREFIX / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            source = bundle.extractfile(member)
            if source is None:
                raise TransportError("cannot read archive member")
            with destination.open("xb") as output:
                remaining = member.size
                while remaining:
                    block = source.read(min(1024 * 1024, remaining))
                    if not block:
                        raise TransportError("truncated archive member")
                    output.write(block)
                    remaining -= len(block)
                output.flush()
                os.fsync(output.fileno())


def unpack_package(archive: Path, destination: Path,
                   trusted_key: bytes | None = None,
                   required_role: str = "producer") -> dict[str, Any]:
    """Verify, safely extract, and atomically promote a transported package."""
    archive = archive.resolve()
    checksum = _checksum_path(archive)
    _verify_checksum(archive, checksum)
    destination = destination.resolve()
    if destination.exists():
        raise TransportError("destination already exists")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="." + destination.name + ".tmp-",
                                    dir=destination.parent))
    try:
        _extract_archive(archive, staging)
        result = verify_package(staging / _PREFIX, trusted_key, required_role)
        if result["decision"] != "admit":
            raise TransportError("transported package rejected: " +
                                 "; ".join(result["reasons"]))
        os.replace(staging / _PREFIX, destination)
        return result
    except (TransportError, VerifyError, EvidencePathError, OSError,
            tarfile.TarError) as exc:
        if isinstance(exc, TransportError):
            raise
        raise TransportError(str(exc)) from exc
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    pack = sub.add_parser("pack", help="publish a deterministic evidence archive")
    pack.add_argument("--package", required=True, type=Path)
    pack.add_argument("--out", required=True, type=Path)
    pack.add_argument("--trusted-key", type=Path)
    pack.add_argument("--role", default="producer")
    unpack = sub.add_parser("unpack", help="verify and extract an evidence archive")
    unpack.add_argument("--archive", required=True, type=Path)
    unpack.add_argument("--out", required=True, type=Path)
    unpack.add_argument("--trusted-key", type=Path)
    unpack.add_argument("--role", default="producer")
    args = parser.parse_args(argv)
    try:
        if args.command == "pack":
            trusted = None
            if args.trusted_key:
                from portable_verify import _load_key
                trusted = _load_key(args.trusted_key, "trusted key")
            print(json.dumps(pack_package(args.package, args.out, trusted, args.role),
                             sort_keys=True))
            return 0
        trusted = None
        if args.trusted_key:
            from portable_verify import _load_key
            trusted = _load_key(args.trusted_key, "trusted key")
        print(json.dumps(unpack_package(args.archive, args.out, trusted, args.role),
                         sort_keys=True))
        return 0
    except (TransportError, VerifyError, EvidencePathError, OSError) as exc:
        print(f"portable transport: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
