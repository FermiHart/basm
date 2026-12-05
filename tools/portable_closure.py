#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W05: build portable evidence packages from Basm v4 consumed inputs.

The builder uses the v4 dependency records and configuration commitment, copies
only the bytes the assembler actually consumed, and writes a canonical
``basm-portable-evidence-v1`` manifest with content-addressed blobs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import tempfile
import sys
from typing import Any

from portable_evidence import EvidencePathError, Member, PackagePaths, sha256_file

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_CONFIG_FIELDS = {
    "schema", "policy", "profile", "format", "exec_mode", "exec_pubkey",
    "include_paths", "defines",
}
_DEFINE_FIELDS = {"name", "value"}


class ClosureError(ValueError):
    """The consumed-input closure cannot be built or verified."""



def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    """Write a complete file or leave the previous directory entry intact."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        temporary = None
        if hasattr(os, "O_DIRECTORY"):
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _reject_constant(value: str):
    raise ClosureError("non-finite JSON number")


def _object_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ClosureError("duplicate JSON key: " + key)
        result[key] = value
    return result


def parse_json_bytes(data: bytes) -> Any:
    try:
        text = data.decode("utf-8")
    except UnicodeError as exc:
        raise ClosureError("invalid JSON encoding") from exc
    try:
        return json.loads(text, object_pairs_hook=_object_no_duplicates,
                          parse_float=_reject_constant,
                          parse_constant=_reject_constant)
    except (json.JSONDecodeError, ClosureError, RecursionError) as exc:
        raise ClosureError("invalid JSON input") from exc


def load_json(path: Path) -> Any:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ClosureError("cannot read JSON input") from exc
    return parse_json_bytes(data)


def canonical_json_bytes(value: Any) -> bytes:
    try:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False,
                             sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError) as exc:
        raise ClosureError("value is not canonical JSON") from exc
    return encoded.encode("utf-8") + b"\n"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_hex(value: str, label: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise ClosureError(f"invalid {label}")
    return value


def _u64(value: int) -> bytes:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 1 << 64:
        raise ClosureError("invalid u64")
    return struct.pack("<Q", value)


def _path_bytes(text: str) -> bytes:
    if not isinstance(text, str) or "\x00" in text:
        raise ClosureError("invalid path text")
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ClosureError("path is not valid UTF-8") from exc


def configuration_digest(config: Any) -> str:
    """Reconstruct Basm's configuration commitment from a JSON declaration."""
    if not isinstance(config, dict) or set(config) - _CONFIG_FIELDS:
        raise ClosureError("invalid configuration fields")
    required = {"schema", "policy", "profile", "format", "exec_mode",
                "exec_pubkey", "include_paths", "defines"}
    if set(config) != required:
        raise ClosureError("incomplete configuration")
    if config["schema"] != "basm-configuration-v1":
        raise ClosureError("unsupported configuration schema")
    policy = config["policy"]
    profile = config["profile"]
    fmt = config["format"]
    if policy != "basm-profile-v1" or profile not in ("public", "beyond", "compatibility"):
        raise ClosureError("unsupported configuration policy/profile")
    if fmt not in ("elf64", "bin"):
        raise ClosureError("unsupported configuration format")
    mode = config["exec_mode"]
    if not isinstance(mode, int) or isinstance(mode, bool) or mode not in (0, 1, 2):
        raise ClosureError("invalid exec mode")
    pub_hex = _require_hex(config["exec_pubkey"], "exec public key")
    pub = bytes.fromhex(pub_hex)
    if mode != 2 and pub != bytes(32):
        raise ClosureError("unsigned exec mode must use a zero public key")
    include_paths = config["include_paths"]
    defines = config["defines"]
    if not isinstance(include_paths, list) or not isinstance(defines, list):
        raise ClosureError("invalid configuration arrays")
    digest = hashlib.sha256()
    digest.update(b"basm-configuration-v1\x00")
    digest.update(_path_bytes(policy) + b"\x00")
    digest.update(_path_bytes(profile) + b"\x00")
    digest.update(_path_bytes(fmt) + b"\x00")
    digest.update(bytes([mode]))
    digest.update(pub)
    digest.update(_u64(len(include_paths)))
    for path in include_paths:
        digest.update(_path_bytes(path) + b"\x00")
    digest.update(_u64(len(defines)))
    for define in defines:
        if not isinstance(define, dict) or set(define) != _DEFINE_FIELDS:
            raise ClosureError("invalid define")
        digest.update(_path_bytes(define["name"]) + b"\x00")
        digest.update(_path_bytes(define["value"]) + b"\x00")
    return digest.hexdigest()


def parse_v4_proof(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ClosureError("cannot read v4 proof") from exc
    if b"\x00" in raw:
        raise ClosureError("v4 proof contains NUL")
    try:
        text = raw.decode("utf-8")
    except UnicodeError as exc:
        raise ClosureError("cannot read v4 proof") from exc
    if not text.startswith("basm attestation v4\n") or not text.endswith("\n"):
        raise ClosureError("portable closure requires attestation v4")
    if not text.splitlines() or not text.splitlines()[-1].startswith("signature: "):
        raise ClosureError("v4 proof has no final signature trailer")
    fields: dict[str, str] = {}
    dependencies: list[dict[str, Any]] = []
    for line in text.splitlines():
        if line.startswith("dependency: "):
            parts = line[len("dependency: "):].split(" ", 3)
            if len(parts) != 4:
                raise ClosureError("malformed dependency record")
            kind_s, size_s, sha, path_hex = parts
            if kind_s not in ("1", "2", "3") or not size_s.isdigit():
                raise ClosureError("invalid dependency record")
            if (size_s != "0" and size_s.startswith("0")) or not _HEX64.fullmatch(sha):
                raise ClosureError("invalid dependency record")
            try:
                path_bytes = bytes.fromhex(path_hex)
            except ValueError as exc:
                raise ClosureError("invalid dependency path") from exc
            if not path_bytes or b"\x00" in path_bytes:
                raise ClosureError("invalid dependency path")
            dependencies.append({"kind": int(kind_s), "size": int(size_s),
                                 "sha256": sha, "path_bytes": path_bytes})
            continue
        if ": " not in line:
            continue
        key, value = line.split(": ", 1)
        if key in fields:
            raise ClosureError("duplicate proof field: " + key)
        fields[key] = value
    required = {
        "tool_sha256", "source_path", "source_sha256", "output_sha256",
        "output_format", "policy", "target_profile", "dependency_count",
        "dependency_root", "expanded_sha256", "configuration_sha256",
    }
    if not required <= set(fields):
        raise ClosureError("incomplete v4 proof")
    for key in ("tool_sha256", "source_sha256", "output_sha256", "dependency_root",
                "expanded_sha256", "configuration_sha256"):
        _require_hex(fields[key], key)
    if fields["policy"] != "basm-profile-v1":
        raise ClosureError("unsupported proof policy")
    if fields["target_profile"] not in ("public", "beyond", "compatibility"):
        raise ClosureError("unsupported proof profile")
    if fields["output_format"] not in ("elf64", "bin"):
        raise ClosureError("unsupported output format")
    count_s = fields["dependency_count"]
    if not count_s.isdigit() or (count_s != "0" and count_s.startswith("0")):
        raise ClosureError("invalid dependency count")
    if int(count_s) != len(dependencies) or not 1 <= len(dependencies) <= 4096:
        raise ClosureError("dependency count mismatch")
    root = hashlib.sha256()
    root.update(b"basm-input-closure-v1\x00")
    root.update(_u64(len(dependencies)))
    for dep in dependencies:
        root.update(bytes([dep["kind"]]))
        root.update(_u64(dep["size"]))
        root.update(dep["path_bytes"])
        root.update(b"\x00")
        root.update(bytes.fromhex(dep["sha256"]))
    if root.hexdigest() != fields["dependency_root"]:
        raise ClosureError("dependency root mismatch")
    if dependencies[0]["kind"] != 1:
        raise ClosureError("first dependency is not the root source")
    if any(dep["kind"] == 1 for dep in dependencies[1:]):
        raise ClosureError("multiple root sources")
    try:
        source_path = dependencies[0]["path_bytes"].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ClosureError("root source path is not UTF-8") from exc
    if fields["source_path"] != source_path:
        raise ClosureError("root source path differs from proof")
    if fields["source_sha256"] != dependencies[0]["sha256"]:
        raise ClosureError("root source digest differs from proof")
    return {"fields": fields, "dependencies": dependencies}


def _read_regular(path: Path, label: str) -> bytes:
    try:
        info = path.stat()
    except OSError as exc:
        raise ClosureError(f"{label} is missing") from exc
    if not path.is_file():
        raise ClosureError(f"{label} is not a regular file")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise ClosureError(f"cannot read {label}") from exc


def _recorded_path(path_bytes: bytes, base_dir: Path) -> Path:
    try:
        text = path_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ClosureError("dependency path is not UTF-8") from exc
    path = Path(text)
    return path if path.is_absolute() else base_dir / path


def _write_blob(root: Path, data: bytes) -> tuple[str, int]:
    digest = _sha256_bytes(data)
    directory = root / "blobs" / "sha256"
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / digest
    if target.exists():
        if target.is_symlink() or not target.is_file() or target.read_bytes() != data:
            raise ClosureError("existing blob collides with different bytes")
    else:
        temporary = directory / (".tmp-" + digest)
        try:
            with temporary.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
    return digest, len(data)


def _member(member_id: str, role: str, digest: str, size: int, fmt: str,
            version: int | None = None, required: bool = True) -> dict[str, Any]:
    result = {
        "id": member_id,
        "role": role,
        "path": f"blobs/sha256/{digest}",
        "sha256": digest,
        "size": size,
        "required": required,
        "format": fmt,
    }
    if version is not None:
        result["version"] = version
    return result


def build_package(proof_path: Path, object_path: Path, config_path: Path,
                  tool_path: Path, out_root: Path, base_dir: Path,
                  producer_version: str = "0.1.0-dev.1") -> dict[str, Any]:
    parsed = parse_v4_proof(proof_path)
    fields = parsed["fields"]
    config = load_json(config_path)
    config_hash = configuration_digest(config)
    if config_hash != fields["configuration_sha256"]:
        raise ClosureError("configuration does not match proof commitment")

    object_bytes = _read_regular(object_path, "object")
    if _sha256_bytes(object_bytes) != fields["output_sha256"]:
        raise ClosureError("object does not match proof")
    tool_bytes = _read_regular(tool_path, "tool")
    if _sha256_bytes(tool_bytes) != fields["tool_sha256"]:
        raise ClosureError("tool does not match proof")

    destination = out_root.resolve()
    if destination.exists() and any(destination.iterdir()):
        raise ClosureError("output package directory must be empty")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="." + destination.name + ".tmp-",
                                    dir=destination.parent))
    out_root = staging

    try:
        members: list[dict[str, Any]] = []
        relations: list[dict[str, str]] = []

        object_digest, object_size = _write_blob(out_root, object_bytes)
        members.append(_member("object", "artifact", object_digest, object_size,
                               fields["output_format"]))
        proof_bytes = _read_regular(proof_path, "proof")
        proof_digest, proof_size = _write_blob(out_root, proof_bytes)
        members.append(_member("proof", "attestation", proof_digest, proof_size,
                               "basm-attestation-v4", version=4))
        tool_digest, tool_size = _write_blob(out_root, tool_bytes)
        members.append(_member("tool", "tool-identity", tool_digest, tool_size,
                               "native-executable"))
        config_bytes = canonical_json_bytes(config)
        config_digest, config_size = _write_blob(out_root, config_bytes)
        members.append(_member("configuration", "configuration", config_digest,
                               config_size, "basm-configuration-v1-json", version=1))

        relations.append({"from": "proof", "to": "object", "kind": "attests"})
        relations.append({"from": "object", "to": "configuration", "kind": "configured-by"})
        relations.append({"from": "object", "to": "tool", "kind": "produced-by"})

        include_index = 0
        incbin_index = 0
        for index, dep in enumerate(parsed["dependencies"]):
            data = _read_regular(_recorded_path(dep["path_bytes"], base_dir),
                                 f"dependency {index}")
            if len(data) != dep["size"] or _sha256_bytes(data) != dep["sha256"]:
                raise ClosureError(f"dependency {index} differs from its snapshot")
            digest, size = _write_blob(out_root, data)
            if index == 0:
                member_id, role, fmt = "source", "source", "raw"
            elif dep["kind"] == 2:
                member_id, role, fmt = f"include-{include_index:04d}", "include", "raw"
                include_index += 1
            elif dep["kind"] == 3:
                member_id, role, fmt = f"incbin-{incbin_index:04d}", "incbin", "raw"
                incbin_index += 1
            else:
                raise ClosureError("unexpected dependency kind")
            members.append(_member(member_id, role, digest, size, fmt))
            relations.append({"from": "object", "to": member_id, "kind": "consumes"})

        members.sort(key=lambda item: item["id"])
        relations.sort(key=lambda item: (item["from"], item["to"], item["kind"]))
        manifest = {
            "schema": "basm-portable-evidence-v1",
            "version": 1,
            "producer": {
                "name": "basm",
                "version": producer_version,
                "build": fields["tool_sha256"],
            },
            "members": members,
            "relations": relations,
        }
        manifest_bytes = canonical_json_bytes(manifest)
        manifest_path = out_root / "manifest.json"
        if manifest_path.exists():
            raise ClosureError("manifest already exists")
        atomic_write_bytes(manifest_path, manifest_bytes)

        # Verify the package with the W04 resolver before reporting success.
        resolved_members = [
            Member(item["id"], item["role"], item["path"], item["sha256"],
                   item["size"], item["required"])
            for item in members
        ]
        PackagePaths(out_root).resolve_all(resolved_members)
        if destination.exists():
            destination.rmdir()
        os.replace(staging, destination)
        return manifest
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="build a portable package from a v4 proof")
    build.add_argument("--proof", required=True, type=Path)
    build.add_argument("--object", required=True, type=Path)
    build.add_argument("--config", required=True, type=Path)
    build.add_argument("--tool", required=True, type=Path)
    build.add_argument("--out", required=True, type=Path)
    build.add_argument("--base-dir", type=Path, default=Path.cwd())
    build.add_argument("--producer-version", default="0.1.0-dev.1")
    args = parser.parse_args(argv)
    if args.command == "build":
        try:
            manifest = build_package(args.proof, args.object, args.config,
                                     args.tool, args.out, args.base_dir,
                                     args.producer_version)
        except (ClosureError, EvidencePathError) as exc:
            print(f"portable closure: {exc}", file=sys.stderr)
            return 1
        print(json.dumps({"members": len(manifest["members"]),
                          "relations": len(manifest["relations"]),
                          "manifest": str(args.out / "manifest.json")}))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
