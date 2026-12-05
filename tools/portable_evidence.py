#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W04: safe identity and path resolution for portable evidence packages.

The resolver never uses producer-recorded filesystem paths.  It maps the
content-addressed ``blobs/sha256/<digest>`` namespace under a consumer-selected
root and rejects symlinks, hardlink aliases, special files, traversal, and
metadata that does not match the bytes on disk.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
from typing import Iterable

_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_BLOB_PREFIX = ("blobs", "sha256")


class EvidencePathError(ValueError):
    """A package member cannot be resolved safely."""


@dataclass(frozen=True)
class Member:
    """The path-relevant portion of a portable evidence member."""

    id: str
    role: str
    path: str
    sha256: str
    size: int
    required: bool = True


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _validate_id(member_id: str) -> None:
    if not isinstance(member_id, str) or not _ID.fullmatch(member_id):
        raise EvidencePathError("invalid member id")


def _validate_digest(digest: str) -> None:
    if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
        raise EvidencePathError("invalid member sha256")


def _validate_member(member: Member) -> None:
    _validate_id(member.id)
    _validate_digest(member.sha256)
    if not isinstance(member.role, str) or not member.role:
        raise EvidencePathError("invalid member role")
    if not isinstance(member.size, int) or isinstance(member.size, bool) or not 0 <= member.size <= 1073741824:
        raise EvidencePathError("invalid member size")


def _split_blob_path(path: str) -> tuple[str, ...]:
    if not isinstance(path, str) or not path or "\x00" in path or "\\" in path:
        raise EvidencePathError("invalid blob path")
    if path.startswith("/") or path.endswith("/") or "//" in path:
        raise EvidencePathError("invalid blob path")
    parts = tuple(path.split("/"))
    if len(parts) != 3 or parts[:2] != _BLOB_PREFIX:
        raise EvidencePathError("blob path escapes content-addressed namespace")
    if any(part in ("", ".", "..") for part in parts):
        raise EvidencePathError("blob path contains traversal")
    if not _HEX64.fullmatch(parts[2]):
        raise EvidencePathError("invalid blob path digest")
    return parts


class PackagePaths:
    """Resolve member identities under one consumer-selected package root."""

    def __init__(self, root: str | os.PathLike[str]):
        root_path = Path(root)
        try:
            info = root_path.lstat()
        except FileNotFoundError as exc:
            raise EvidencePathError("package root is missing") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise EvidencePathError("package root must be a real directory")
        self.root = root_path
        self.root_real = root_path.resolve(strict=True)

    def _directory_chain(self, parts: tuple[str, ...]) -> Path:
        current = self.root
        for part in parts:
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError as exc:
                raise EvidencePathError("blob parent is missing") from exc
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise EvidencePathError("blob parent must be a real directory")
        return current

    def resolve_member(self, member: Member) -> Path:
        _validate_member(member)
        parts = _split_blob_path(member.path)
        if parts[2] != member.sha256:
            raise EvidencePathError("member path does not match its digest")
        parent = self._directory_chain(parts[:-1])
        candidate = parent / parts[-1]
        try:
            link_info = candidate.lstat()
        except FileNotFoundError as exc:
            raise EvidencePathError("blob is missing") from exc
        if stat.S_ISLNK(link_info.st_mode) or not stat.S_ISREG(link_info.st_mode):
            raise EvidencePathError("blob must be a regular file")
        if link_info.st_nlink != 1:
            raise EvidencePathError("blob has an ambiguous hardlink alias")
        if link_info.st_size != member.size:
            raise EvidencePathError("blob size differs from declaration")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            descriptor = os.open(candidate, flags)
        except OSError as exc:
            raise EvidencePathError("blob cannot be opened safely") from exc
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise EvidencePathError("blob must be a regular file")
            if (info.st_dev, info.st_ino) != (link_info.st_dev, link_info.st_ino):
                raise EvidencePathError("blob changed while being opened")
            if info.st_nlink != 1:
                raise EvidencePathError("blob has an ambiguous hardlink alias")
            if info.st_size != member.size:
                raise EvidencePathError("blob size differs from declaration")
            digest = hashlib.sha256()
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            if digest.hexdigest() != member.sha256:
                raise EvidencePathError("blob digest differs from declaration")
        finally:
            os.close(descriptor)
        return candidate

    def resolve_all(self, members: Iterable[Member]) -> dict[str, Path]:
        resolved: dict[str, Path] = {}
        inodes: dict[tuple[int, int], str] = {}
        for member in members:
            if member.id in resolved:
                raise EvidencePathError("duplicate member id")
            path = self.resolve_member(member)
            info = path.lstat()
            key = (info.st_dev, info.st_ino)
            if key in inodes and inodes[key] != str(path):
                raise EvidencePathError("two member paths alias one inode")
            inodes[key] = str(path)
            resolved[member.id] = path
        return resolved
