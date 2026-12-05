#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W22: host-ld input closure, without BearLinker fallback.

The wrapper captures the files the linker opens, explicit scripts, archive
members selected in the map, the linker identity and the final image.  It does
not execute the linked program and does not claim hermeticity beyond this lane.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from portable_closure import ClosureError, canonical_json_bytes, parse_json_bytes

SCHEMA = "basm-link-closure-v1"
VERIFICATION_SCHEMA = "basm-link-closure-verification-v1"
_FIELDS = {
    "schema", "version", "lane", "linker", "arguments", "inputs",
    "archive_members", "scripts", "trace", "output", "map", "status",
}
_INPUT_FIELDS = {"path", "sha256", "size", "kind", "order"}
_MEMBER_FIELDS = {"archive", "member", "archive_sha256", "archive_size"}
_MAX_FILE = 1024**3
_MAX_TRACE = 16 * 1024 * 1024


class LinkClosureError(ValueError):
    """The host link closure cannot be produced or verified."""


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
                if size > _MAX_FILE:
                    raise LinkClosureError("file exceeds size limit")
                digest.update(block)
    except OSError as exc:
        raise LinkClosureError("cannot read file") from exc
    return digest.hexdigest(), size


def _relative_path(path: Path, base: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(base).as_posix()
    except ValueError:
        return str(resolved)


def _resolve_recorded(base: Path, recorded: str) -> Path:
    path = Path(recorded)
    if not path.is_absolute():
        path = base / path
    return path.resolve()


def _record(path: Path, base: Path, kind: str | None = None,
            order: int = 0) -> dict[str, Any]:
    resolved = path.resolve()
    if not resolved.is_file():
        raise LinkClosureError("input is not a regular file")
    digest, size = _sha256(resolved)
    if kind is None:
        suffix = resolved.name
        if suffix.endswith((".o", ".obj")):
            kind = "object"
        elif suffix.endswith((".a", ".lib")):
            kind = "archive"
        elif ".so" in suffix:
            kind = "shared-library"
        else:
            kind = "other"
    return {
        "path": _relative_path(resolved, base),
        "sha256": digest,
        "size": size,
        "kind": kind,
        "order": order,
    }


def _script_arguments(arguments: list[str]) -> list[tuple[int, Path]]:
    scripts = []
    for index, argument in enumerate(arguments):
        if argument in ("-T", "-dT") and index + 1 < len(arguments):
            scripts.append((index, Path(arguments[index + 1])))
        elif argument.startswith("--script="):
            scripts.append((index, Path(argument.split("=", 1)[1])))
        elif argument.startswith("--default-script="):
            scripts.append((index, Path(argument.split("=", 1)[1])))
    return scripts


def _archive_members(map_text: str, base: Path,
                     inputs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_resolved = {
        _resolve_recorded(base, item["path"]): item
        for item in inputs if item["kind"] == "archive"
    }
    members: dict[tuple[str, str], dict[str, Any]] = {}
    for line in map_text.splitlines():
        if not line or line[0].isspace():
            continue
        archive_text, separator, remainder = line.partition("(")
        if not separator or ")" not in remainder:
            continue
        member = remainder.split(")", 1)[0]
        archive = Path(archive_text)
        if not archive.is_absolute():
            archive = base / archive
        try:
            resolved = archive.resolve()
        except OSError:
            continue
        record = by_resolved.get(resolved)
        if record is None:
            if not resolved.is_file():
                continue
            record = _record(resolved, base, "archive")
            by_resolved[resolved] = record
        if not member:
            continue
        members[(record["path"], member)] = {
            "archive": record["path"],
            "member": member,
            "archive_sha256": record["sha256"],
            "archive_size": record["size"],
        }
    return [members[key] for key in sorted(members)]


def _validate_closure(value: Any) -> None:
    if not isinstance(value, dict) or set(value) != _FIELDS:
        raise LinkClosureError("invalid link closure fields")
    if value["schema"] != SCHEMA or value["version"] != 1:
        raise LinkClosureError("unsupported link closure")
    if value["lane"] != "host-ld" or value["status"] != "linked":
        raise LinkClosureError("unsupported link lane or status")
    for field in ("linker", "output", "map"):
        if not isinstance(value[field], dict) \
                or set(value[field]) != {"path", "sha256", "size"}:
            raise LinkClosureError("invalid file identity")
        if not isinstance(value[field]["path"], str) \
                or not re.fullmatch(r"[0-9a-f]{64}", value[field]["sha256"]) \
                or not isinstance(value[field]["size"], int) \
                or isinstance(value[field]["size"], bool) \
                or value[field]["size"] < 0:
            raise LinkClosureError("invalid file identity")
    if not isinstance(value["arguments"], list) \
            or len(value["arguments"]) > 4096 \
            or any(not isinstance(arg, str) for arg in value["arguments"]):
        raise LinkClosureError("invalid linker arguments")
    if not isinstance(value["trace"], list) \
            or len(value["trace"]) > 65536 \
            or any(not isinstance(line, str) for line in value["trace"]):
        raise LinkClosureError("invalid linker trace")
    for field in ("inputs", "archive_members", "scripts"):
        if not isinstance(value[field], list) or len(value[field]) > 65536:
            raise LinkClosureError("invalid closure list")
    for item in value["inputs"]:
        if not isinstance(item, dict) or set(item) != _INPUT_FIELDS:
            raise LinkClosureError("invalid closure input")
        if not isinstance(item["path"], str) \
                or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) \
                or not isinstance(item["size"], int) \
                or isinstance(item["size"], bool) or item["size"] < 0 \
                or item["kind"] not in {"object", "archive", "shared-library", "script", "other"} \
                or not isinstance(item["order"], int) \
                or isinstance(item["order"], bool) or item["order"] < 0:
            raise LinkClosureError("invalid closure input identity")
    for item in value["archive_members"]:
        if not isinstance(item, dict) or set(item) != _MEMBER_FIELDS:
            raise LinkClosureError("invalid archive member")
        if not isinstance(item["archive"], str) \
                or not isinstance(item["member"], str) or not item["member"] \
                or not re.fullmatch(r"[0-9a-f]{64}", item["archive_sha256"]) \
                or not isinstance(item["archive_size"], int) \
                or isinstance(item["archive_size"], bool) or item["archive_size"] < 0:
            raise LinkClosureError("invalid archive member identity")
    for script in value["scripts"]:
        if not isinstance(script, str):
            raise LinkClosureError("invalid script identity")


def load_closure(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        value = parse_json_bytes(raw)
    except (OSError, ClosureError) as exc:
        raise LinkClosureError("cannot read link closure") from exc
    if canonical_json_bytes(value) != raw:
        raise LinkClosureError("link closure is not canonical")
    _validate_closure(value)
    return value


def _atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = canonical_json_bytes(value)
    fd, name = tempfile.mkstemp(prefix=".closure-", suffix=".json",
                                dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def link(linker: Path, base: Path, output: Path, closure_path: Path,
         map_path: Path, arguments: list[str]) -> dict[str, Any]:
    base = base.resolve()
    if not base.is_dir():
        raise LinkClosureError("base directory is not a directory")
    linker = (base / linker).resolve() if not linker.is_absolute() else linker.resolve()
    if not linker.is_file():
        raise LinkClosureError("linker is not a regular file")
    for argument in arguments:
        if argument in ("-o", "-Map", "-t", "--trace") \
                or argument.startswith("-Map") or argument.startswith("--trace="):
            raise LinkClosureError("linker arguments may not override output, map or trace")
    if not arguments:
        raise LinkClosureError("linker requires at least one input")

    output = output if output.is_absolute() else base / output
    closure_path = closure_path if closure_path.is_absolute() else base / closure_path
    map_path = map_path if map_path.is_absolute() else base / map_path
    for path in (output, closure_path, map_path):
        path.parent.mkdir(parents=True, exist_ok=True)

    if len({output.resolve(), map_path.resolve(), closure_path.resolve()}) != 3:
        raise LinkClosureError("output, map and closure paths must be distinct")
    temporary_directory = Path(tempfile.mkdtemp(
        prefix=".link-closure-", dir=output.parent))
    try:
        output_temp = temporary_directory / "output"
        map_temp = temporary_directory / "linker.map"
        argv = [str(linker), "-o", str(output_temp),
                "-Map", str(map_temp), "-t", *arguments]
        try:
            result = subprocess.run(argv, cwd=base, capture_output=True, text=True,
                                    timeout=120)
        except (OSError, subprocess.SubprocessError) as exc:
            raise LinkClosureError("cannot execute host linker") from exc
        if result.returncode:
            raise LinkClosureError(
                "host linker refused: "
                + (result.stderr.strip() or result.stdout.strip())[:512])
        if len(result.stdout.encode("utf-8", "replace")) > _MAX_TRACE:
            raise LinkClosureError("linker trace exceeds size limit")

        trace = [line for line in result.stdout.splitlines() if line]
        inputs: list[dict[str, Any]] = []
        for order, line in enumerate(trace):
            path = Path(line)
            if not path.is_absolute():
                path = base / path
            inputs.append(_record(path, base, order=order))

        scripts: list[str] = []
        script_inputs: list[dict[str, Any]] = []
        for index, script in _script_arguments(arguments):
            path = script if script.is_absolute() else base / script
            record = _record(path, base, "script",
                             len(trace) + len(script_inputs))
            script_inputs.append(record)
            scripts.append(record["path"])
        existing = {(item["path"], item["kind"]) for item in inputs}
        for record in script_inputs:
            if (record["path"], record["kind"]) not in existing:
                inputs.append(record)
        inputs.sort(key=lambda item: item["order"])

        protected = {item["path"] for item in inputs}
        protected.add(_relative_path(linker, base))
        if _relative_path(output, base) in protected \
                or _relative_path(map_path, base) in protected \
                or _relative_path(closure_path, base) in protected:
            raise LinkClosureError("output may not replace a closure input")

        try:
            map_text = map_temp.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise LinkClosureError("cannot read linker map") from exc
        # The map records the temporary output name.  Normalize it to the
        # final public path so identical inputs produce identical evidence.
        map_text = map_text.replace(str(output_temp), str(output))
        map_temp.write_text(map_text, encoding="utf-8")
        archive_members = _archive_members(map_text, base, inputs)
        linker_record = _record(linker, base, "other")
        linker_record["path"] = _relative_path(linker, base)
        output_record = _record(output_temp, base)
        output_record["path"] = _relative_path(output, base)
        map_record = _record(map_temp, base)
        map_record["path"] = _relative_path(map_path, base)
        closure = {
            "schema": SCHEMA,
            "version": 1,
            "lane": "host-ld",
            "linker": {key: linker_record[key]
                       for key in ("path", "sha256", "size")},
            "arguments": list(arguments),
            "inputs": inputs,
            "archive_members": archive_members,
            "scripts": scripts,
            "trace": trace,
            "output": {key: output_record[key]
                       for key in ("path", "sha256", "size")},
            "map": {key: map_record[key]
                    for key in ("path", "sha256", "size")},
            "status": "linked",
        }
        _validate_closure(closure)
        # Publish output, map and closure only after a successful link.  An old
        # closure may remain, but it will fail verification against a new output.
        os.replace(output_temp, output)
        os.replace(map_temp, map_path)
        _atomic_json(closure_path, closure)
        return {
            "schema": SCHEMA,
            "status": "linked",
            "lane": "host-ld",
            "inputs": len(inputs),
            "archive_members": len(archive_members),
            "scripts": len(scripts),
            "output": closure["output"],
            "closure": str(closure_path),
        }
    finally:
        shutil.rmtree(temporary_directory, ignore_errors=True)


def verify_closure(closure_path: Path, base: Path) -> dict[str, Any]:
    closure = load_closure(closure_path)
    base = base.resolve()

    def check(record: dict[str, Any]) -> None:
        path = _resolve_recorded(base, record["path"])
        digest, size = _sha256(path)
        if digest != record["sha256"] or size != record["size"]:
            raise LinkClosureError("closure member differs: " + record["path"])

    check(closure["linker"])
    for item in closure["inputs"]:
        check(item)
    for item in closure["archive_members"]:
        archive = _resolve_recorded(base, item["archive"])
        digest, size = _sha256(archive)
        if digest != item["archive_sha256"] or size != item["archive_size"]:
            raise LinkClosureError("archive member container differs")
    check(closure["output"])
    check(closure["map"])
    return {
        "schema": VERIFICATION_SCHEMA,
        "decision": "admit",
        "lane": closure["lane"],
        "inputs": len(closure["inputs"]),
        "archive_members": len(closure["archive_members"]),
        "scripts": len(closure["scripts"]),
        "output_sha256": closure["output"]["sha256"],
        "closure_sha256": hashlib.sha256(closure_path.read_bytes()).hexdigest(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    link_parser = sub.add_parser("link", help="link with host ld and capture closure")
    link_parser.add_argument("--linker", required=True, type=Path)
    link_parser.add_argument("--base-dir", required=True, type=Path)
    link_parser.add_argument("--output", required=True, type=Path)
    link_parser.add_argument("--closure", required=True, type=Path)
    link_parser.add_argument("--map", required=True, type=Path)
    link_parser.add_argument("arguments", nargs=argparse.REMAINDER)
    verify_parser = sub.add_parser("verify", help="verify captured input/output identities")
    verify_parser.add_argument("--closure", required=True, type=Path)
    verify_parser.add_argument("--base-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.command == "link":
        arguments = list(args.arguments)
        if arguments and arguments[0] == "--":
            arguments = arguments[1:]
        try:
            result = link(args.linker, args.base_dir, args.output,
                          args.closure, args.map, arguments)
        except (LinkClosureError, ClosureError, OSError, ValueError) as exc:
            print(json.dumps({"status": "rejected", "reason": str(exc)}), file=sys.stderr)
            return 1
        print(json.dumps(result, sort_keys=True))
        return 0
    try:
        result = verify_closure(args.closure, args.base_dir)
    except (LinkClosureError, ClosureError, OSError, ValueError) as exc:
        print(json.dumps({"decision": "reject", "reason": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())