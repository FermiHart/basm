#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""Create deterministic source or development binary tarballs with file hashes."""
from __future__ import annotations

import argparse
import contextlib
import errno
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
ALLOWED_ROOT_FILES = {
    "AGENTS.md", "Makefile", "VERSION", "version.h", "README.md", "LICENSE", "NOTICE", "REUSE.toml",
    "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md", "SUPPORTED-SUBSET.md",
    "POLITICA-BASM.md", "ATOMIC-PUBLICATION.md", ".gitignore", "index.html", "downloads/README.md",
    "basm.c", "sign.c", "sign.h", "elftool.c", "sha256_ni.h", "test_sha.c", "test_sign.c",
    "bear_ed25519.c", "bear_ed25519.h", "bench_nasm.sh", "bench_sha.c", "ddc-basm.sh",
    "gate.sh", "verify_one.sh", "build.sh",
    "quarantine/basm_monolith_legacy.c", "quarantine/README.md",
}
ALLOWED_DIRECTORIES = {"modules", "intent", "isa", "runtime", "crypto", "tests", "tools",
                       "examples", "docs", "provenance", "LICENSES", "contracts", "lab", ".github"}
SOURCE_SUFFIXES = {".c", ".h", ".inc", ".basm", ".S", ".md", ".json", ".txt", ".tsv",
                   ".sh", ".py", ".pl", ".yml", ".yaml", ".patch", ".ld"}
PUBLIC_ASSET_FILES = {
    "demo/README.md", "demo/demo.py", "demo/demo.pub", "demo/other-demo.pub",
    "demo/explain_summary.py", "demo/hello.basm", "demo/object_edit.py", "demo/run.sh",
    "readme/LICENSE.media.txt", "readme/generate_media.py",
    "readme/hero-basm.svg", "readme/hero-basm-mobile.svg", "readme/hero-basm.png",
    "readme/basm-in-action.gif", "readme/basm-in-action-mobile.gif",
    "readme/basm-in-action.mp4", "readme/basm-in-action-mobile.mp4",
    "readme/basm-poster.png", "readme/basm-poster-mobile.png",
}
# Published packages are outputs, never inputs to the source package. Keep this
# list exact: another archive, a key or an unknown file must still stop packaging.
PUBLISHED_DOWNLOADS = {
    "downloads/0.1.0-dev.1/bear-basm-0.1.0-dev.1-source.tar.gz",
    "downloads/0.1.0-dev.1/bear-basm-0.1.0-dev.1-source.tar.gz.sha256",
    "downloads/0.1.0-dev.1/bear-basm-0.1.0-dev.1-linux-x86_64.tar.gz",
    "downloads/0.1.0-dev.1/bear-basm-0.1.0-dev.1-linux-x86_64.tar.gz.sha256",
    "downloads/0.1.0-dev.1/bear-basm-0.1.0-dev.1-linux-x86_64-host-diagnostic.tar.gz",
    "downloads/0.1.0-dev.1/bear-basm-0.1.0-dev.1-linux-x86_64-host-diagnostic.tar.gz.sha256",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_relative(name: str) -> bool:
    path = PurePosixPath(name)
    return (bool(name) and not path.is_absolute() and ".." not in path.parts and
            "\\" not in name and "\x00" not in name and
            all(part not in ("", ".") for part in name.split("/")))


def read_regular(path: Path) -> bytes:
    if any(component.is_symlink() for component in (path, *path.parents)) or not path.is_file():
        raise ValueError(f"package input must be a regular file, not a symlink: {path}")
    return path.read_bytes()


def read_version(root: Path) -> str:
    value = read_regular(root / "VERSION").decode("utf-8").strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9][A-Za-z0-9.-]*)?", value):
        raise ValueError("invalid VERSION")
    return value


def source_entries(root: Path) -> tuple[dict, dict]:
    names = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"], timeout=20)
    entries = {}
    excluded = []
    for raw in names.split(b"\0"):
        if not raw:
            continue
        name = raw.decode("utf-8")
        if not safe_relative(name):
            raise ValueError(f"unsafe tracked path: {name!r}")
        path = PurePosixPath(name)
        if name in PUBLISHED_DOWNLOADS:
            # Validate the declared output too; do not silently accept a symlink
            # merely because its filename matches an excluded archive.
            read_regular(root / name)
            excluded.append(name)
            continue
        if (len(path.parts) >= 4 and path.parts[0] == "docs"
                and path.parts[1] == "waves" and path.parts[3] == "evidence"):
            # Raw wave logs and captured corpora can contain local paths and
            # large fixtures.  Keep the wave contracts, omit raw evidence from
            # the source distribution, and record the exclusion explicitly.
            read_regular(root / name)
            excluded.append(name)
            continue
        allow = (name in ALLOWED_ROOT_FILES or name in PUBLIC_ASSET_FILES or
                 path.parts[0] in ALLOWED_DIRECTORIES and
                 (path.suffix in SOURCE_SUFFIXES or path.name in ("Makefile", "LICENSE", "NOTICE")))
        if not allow:
            # Do not silently package a new binary, key, dump or unknown build input.
            raise ValueError(f"tracked file has no source-distribution policy: {name}")
        if any(part in ("__pycache__", ".git", "node_modules") for part in path.parts):
            raise ValueError(f"cache or repository internals cannot be packaged: {name}")
        source = root / name
        entries[name] = (read_regular(source), 0o755 if source.stat().st_mode & 0o111 else 0o644)
    required = {"Makefile", "VERSION", "version.h", "README.md", "LICENSE", "NOTICE", "REUSE.toml",
                "LICENSES/BSD-3-Clause.txt", "LICENSES/LicenseRef-SPL-1.0.txt",
                "LICENSES/LicenseRef-TweetNaCl-Public-Domain.txt", "LICENSES/Unlicense.txt",
                "basm.c", "tools/build.py", "tools/package.py", "tools/install.py"}
    absent = sorted(required - entries.keys())
    if absent:
        raise ValueError("source distribution requires explicitly Git-staged files: " + ", ".join(absent))
    commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True, timeout=20).strip()
    dirty = bool(subprocess.check_output(["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"], timeout=20))
    excluded_evidence = sorted(name for name in excluded
                               if "/evidence/" in name)
    excluded_published = sorted(name for name in excluded
                                if "/evidence/" not in name)
    return entries, {"source_commit": commit, "tracked_worktree_modified": dirty,
                     "selection": "allowlisted Git-tracked worktree files; no untracked files or declared published packages",
                     "excluded_published_artifacts": excluded_published,
                     "excluded_wave_evidence": excluded_evidence}


def documentation_entries(root: Path) -> dict:
    names = ["README.md", "LICENSE", "NOTICE", "REUSE.toml", "SUPPORTED-SUBSET.md", "POLITICA-BASM.md", "docs/BUILD.md",
             "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md", "docs/TESTING.md",
             "lab/README.md", "lab/MEASUREMENT.md", "provenance/UPSTREAM.json",
             "index.html", "downloads/README.md",
             "LICENSES/BSD-3-Clause.txt", "LICENSES/LicenseRef-SPL-1.0.txt",
             "LICENSES/LicenseRef-TweetNaCl-Public-Domain.txt", "LICENSES/Unlicense.txt",
             "examples/hello_linux_x86_64.basm", "examples/bytes.basm",
             "readme/LICENSE.media.txt", "readme/hero-basm.svg", "readme/hero-basm-mobile.svg",
             "readme/basm-in-action.gif", "readme/basm-in-action-mobile.gif", "readme/basm-in-action.mp4",
             "readme/basm-in-action-mobile.mp4", "readme/basm-poster.png", "readme/basm-poster-mobile.png",
             "demo/README.md", "demo/demo.py", "demo/demo.pub", "demo/other-demo.pub",
             "demo/explain_summary.py", "demo/hello.basm", "demo/object_edit.py", "demo/run.sh"]
    return {name: (read_regular(root / name), 0o644) for name in names}


def binary_entries(root: Path, build_dir: Path) -> tuple[dict, dict]:
    receipt_data = read_regular(build_dir / "build-receipt.json")
    receipt = json.loads(receipt_data)
    if receipt.get("schema") != "bear-basm-build-v1" or receipt.get("status") != "BUILT":
        raise ValueError("a successful standalone build receipt is required")
    if receipt.get("lane") not in ("sovereign", "host-diagnostic"):
        raise ValueError("unrecognized build lane")
    if receipt.get("version") != read_version(root):
        raise ValueError("VERSION changed since the build")
    binary = read_regular(build_dir / "basm")
    identity = {"bytes": len(binary), "sha256": sha256(binary)}
    if receipt.get("artifacts", {}).get("basm") != identity:
        raise ValueError("assembler does not match its build receipt; refusing stale/mixed output")
    for name, expected in receipt.get("source_inputs", {}).items():
        if not safe_relative(name):
            raise ValueError("unsafe source path in build receipt")
        current = read_regular(root / name)
        if {"sha256": sha256(current), "bytes": len(current)} != expected:
            raise ValueError("source changed since build: " + name)
    if not receipt.get("source_inputs"):
        raise ValueError("build receipt does not identify its sources")
    if receipt["lane"] == "sovereign" and receipt.get("target") != "linux-x86_64":
        raise ValueError("the current sovereign distribution contract is Linux x86-64")
    entries = documentation_entries(root)
    entries.update({"bin/basm": (binary, 0o755), "build-receipt.json": (receipt_data, 0o644),
                    "install.py": (read_regular(root / "tools/install.py"), 0o644)})
    return entries, {"build_lane": receipt["lane"], "target": receipt["target"],
                     "build_receipt_sha256": sha256(receipt_data),
                     "qualification": receipt["qualification"]}


def complete_entries(entries: dict, metadata: dict) -> dict:
    if "MANIFEST.json" in entries or "SHA256SUMS" in entries:
        raise ValueError("reserved package metadata path")
    for name, (_, mode) in entries.items():
        if not safe_relative(name) or mode not in (0o644, 0o755):
            raise ValueError("unsafe package entry: " + name)
    result = dict(entries)
    manifest = {"schema": "bear-basm-package-v1", **metadata,
                "files": [{"path": name, "sha256": sha256(data), "bytes": len(data), "mode": mode}
                          for name, (data, mode) in sorted(entries.items())]}
    result["MANIFEST.json"] = ((json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(), 0o644)
    sums = "".join(sha256(data) + "  " + name + "\n" for name, (data, _) in sorted(result.items()))
    result["SHA256SUMS"] = (sums.encode(), 0o644)
    return result


def path_identity(path: Path):
    """Identity of the directory entry itself; never follow a final symlink."""
    try:
        info = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return None
    return (info.st_dev, info.st_ino)


def stage_bytes(destination: Path, data: bytes, mode: int = 0o644) -> Path:
    """Complete one output in an exclusively created sibling temporary."""
    descriptor, name = tempfile.mkstemp(prefix=".bear-basm-", dir=destination.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        temporary.chmod(mode)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return temporary


def stage_archive(destination: Path, prefix: str, entries: dict, epoch: int) -> tuple[Path, str]:
    """Write the deterministic archive to a sibling temporary and hash its bytes."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", prefix):
        raise ValueError("unsafe archive prefix")
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(prefix=".bear-basm-", dir=destination.parent)
    temporary = Path(name)
    try:
        digest = hashlib.sha256()
        with os.fdopen(descriptor, "w+b") as output:
            with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=epoch, compresslevel=9) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                    for relative, (content, mode) in sorted(entries.items()):
                        if not safe_relative(relative):
                            raise ValueError("unsafe archive path: " + relative)
                        member = tarfile.TarInfo(prefix + "/" + relative)
                        member.size, member.mode, member.mtime = len(content), mode, epoch
                        member.uid = member.gid = 0
                        member.uname = member.gname = ""
                        archive.addfile(member, io.BytesIO(content))
            output.flush()
            os.fsync(output.fileno())
            output.seek(0)
            while True:
                block = output.read(1024 * 1024)
                if not block:
                    break
                digest.update(block)
        temporary.chmod(0o644)
        return temporary, digest.hexdigest()
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def write_archive(destination: Path, prefix: str, entries: dict, epoch: int) -> None:
    temporary, _ = stage_archive(destination, prefix, entries, epoch)
    try:
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def create_backup(destination: Path) -> Path:
    """Hard-link the old directory entry (including a symlink) beside itself."""
    for _ in range(32):
        backup = destination.with_name(".bear-basm-backup-" + uuid.uuid4().hex)
        try:
            os.link(destination, backup, follow_symlinks=False)
            return backup
        except FileExistsError:
            continue
    raise OSError(errno.EEXIST, "could not allocate a package backup")


def restore_previous(destination: Path, backup: Path | None, temporary_identity) -> None:
    """Restore one prior entry after a failed pair publication.

    A failed rename may leave its destination untouched, so avoid rewriting an
    entry whose identity still matches the backup. This also lets rollback
    succeed when the injected failure is specific to the checksum path.
    """
    current = path_identity(destination)
    if backup is not None:
        if path_identity(backup) is None:
            raise OSError("package backup disappeared: " + str(backup))
        if current != path_identity(backup):
            os.replace(backup, destination)
    elif current is not None and current == temporary_identity:
        destination.unlink()


def publish_pair(archive: Path, checksum: Path, archive_temporary: Path,
                 checksum_temporary: Path) -> None:
    """Publish archive + checksum as one recoverable same-directory pair."""
    backups = {}
    records = []
    restore_failed = False
    try:
        for destination in (archive, checksum):
            if os.path.lexists(destination):
                backups[destination] = create_backup(destination)
        for temporary, destination in ((archive_temporary, archive),
                                       (checksum_temporary, checksum)):
            identity = path_identity(temporary)
            if identity is None:
                raise OSError("package temporary disappeared: " + str(temporary))
            records.append((destination, backups.get(destination), identity))
            os.replace(temporary, destination)
    except BaseException:
        # Roll back every entry that may have changed, not just the one whose
        # rename raised. Both prior entries (or their prior absence) return.
        for destination, backup, identity in records:
            try:
                restore_previous(destination, backup, identity)
            except BaseException:
                restore_failed = True
        raise
    finally:
        for temporary in (archive_temporary, checksum_temporary):
            temporary.unlink(missing_ok=True)
        if not restore_failed:
            for backup in backups.values():
                backup.unlink(missing_ok=True)


@contextlib.contextmanager
def output_directory_lock(directory: Path):
    """Serialize cooperating publishers on the output directory inode."""
    descriptor = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        opened = os.fstat(descriptor)
        current = os.stat(directory)
        if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
            raise OSError("package output directory changed while locking it")
        yield
    finally:
        os.close(descriptor)


def publish_archive(destination: Path, prefix: str, entries: dict, epoch: int) -> Path:
    """Complete both outputs, then publish them under the directory lock."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    archive_temporary, archive_sha256 = stage_archive(destination, prefix, entries, epoch)
    checksum_temporary = None
    try:
        checksum = destination.with_name(destination.name + ".sha256")
        checksum_data = (archive_sha256 + "  " + destination.name + "\n").encode("utf-8")
        checksum_temporary = stage_bytes(checksum, checksum_data)
        with output_directory_lock(destination.parent):
            publish_pair(destination, checksum, archive_temporary, checksum_temporary)
        return checksum
    finally:
        archive_temporary.unlink(missing_ok=True)
        if checksum_temporary is not None:
            checksum_temporary.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", required=True, choices=("source", "binary"))
    parser.add_argument("--build-dir", type=Path, default=ROOT / "build/sovereign")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    try:
        raw_epoch = os.environ.get("SOURCE_DATE_EPOCH", "0")
        if not re.fullmatch(r"[0-9]+", raw_epoch) or int(raw_epoch) > 0xffffffff:
            raise ValueError("SOURCE_DATE_EPOCH must be an integer from 0 through 4294967295")
        epoch = int(raw_epoch)
        release_version = read_version(ROOT)
        if args.kind == "source":
            entries, metadata = source_entries(ROOT)
            suffix = "source"
        else:
            entries, metadata = binary_entries(ROOT, args.build_dir.resolve())
            suffix = metadata["target"]
            if metadata["build_lane"] == "host-diagnostic":
                suffix += "-host-diagnostic"
        name = "bear-basm-" + release_version + "-" + suffix
        metadata.update({"version": release_version, "kind": args.kind,
                         "source_date_epoch": epoch, "integrity": "SHA-256 file inventory; unsigned development package"})
        payload = complete_entries(entries, metadata)
        archive = args.out_dir.resolve() / (name + ".tar.gz")
        checksum_path = publish_archive(archive, name, payload, epoch)
        print(archive)
        print(checksum_path)
        return 0
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print("basm package: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
