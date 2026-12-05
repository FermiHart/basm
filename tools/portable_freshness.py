#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W18: signed external freshness state for generation admission.

The state is external to current.json.  A caller-supplied anchor set authorizes
its signer; an optional sequence floor and state digest let the caller detect
rollback of the state file itself.  Publication writes state before the
pointer, so an interrupted transition fails closed rather than admitting a
mismatched generation.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile
from contextlib import contextmanager
from typing import Any

from portable_closure import ClosureError, canonical_json_bytes, parse_json_bytes
from portable_policy import active_keys
from portable_verify import (
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
)

STATE_SCHEMA = "basm-generation-freshness-v1"
VERIFICATION_SCHEMA = "basm-generation-freshness-verification-v1"
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_STATE_FIELDS = {
    "schema", "version", "sequence", "generation", "manifest_sha256",
    "previous_state_sha256", "signature",
}
_SIGNATURE_FIELDS = {"role", "key_id", "public_key", "signature"}
_MAX_STATE = 1024 * 1024


class FreshnessError(ValueError):
    """The external freshness state is invalid or does not authorize a generation."""


def state_digest(state: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(state)).hexdigest()


def manifest_digest(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(manifest)).hexdigest()


def _payload(state: dict[str, Any]) -> bytes:
    body = {key: value for key, value in state.items() if key != "signature"}
    return (b"basm-generation-freshness-v1\x00"
            + canonical_json_bytes(body))


def _hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def _validate_state(state: Any) -> None:
    if not isinstance(state, dict) or set(state) != _STATE_FIELDS:
        raise FreshnessError("invalid freshness state fields")
    if state["schema"] != STATE_SCHEMA or state["version"] != 1:
        raise FreshnessError("unsupported freshness state")
    if not isinstance(state["sequence"], int) \
            or isinstance(state["sequence"], bool) \
            or state["sequence"] < 1:
        raise FreshnessError("invalid freshness sequence")
    generation = state["generation"]
    if not isinstance(generation, str) or not generation.startswith("generation-") \
            or len(generation) > 128 or Path(generation).name != generation \
            or generation in (".", ".."):
        raise FreshnessError("invalid freshness generation")
    if not _hex64(state["manifest_sha256"]):
        raise FreshnessError("invalid freshness manifest digest")
    if state["previous_state_sha256"] is not None \
            and not _hex64(state["previous_state_sha256"]):
        raise FreshnessError("invalid previous freshness state digest")
    signature = state["signature"]
    if not isinstance(signature, dict) or set(signature) != _SIGNATURE_FIELDS:
        raise FreshnessError("invalid freshness signature")
    if signature["role"] != "freshness":
        raise FreshnessError("invalid freshness signer role")
    if not _hex64(signature["key_id"]) or not _hex64(signature["public_key"]) \
            or not isinstance(signature["signature"], str) \
            or not re.fullmatch(r"[0-9a-f]{128}", signature["signature"]):
        raise FreshnessError("invalid freshness signature encoding")


def _verify_state_signature(state: dict[str, Any], anchors: dict[str, Any],
                            now: int | None) -> None:
    _validate_state(state)
    signature = state["signature"]
    public = bytes.fromhex(signature["public_key"])
    if hashlib.sha256(public).hexdigest() != signature["key_id"]:
        raise FreshnessError("freshness signer key id mismatch")
    if not ed25519_verify(public, _payload(state),
                           bytes.fromhex(signature["signature"])):
        raise FreshnessError("freshness state signature is invalid")
    matching = [key for key in active_keys(anchors, "freshness", now)
                if key["key_id"] == signature["key_id"]]
    if len(matching) != 1:
        raise FreshnessError("freshness signer is not currently authorized")


def load_state(path: Path, allow_missing: bool = False) -> dict[str, Any] | None:
    """Read a canonical state file without following a final symlink."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        if allow_missing:
            return None
        raise FreshnessError("freshness state is missing")
    except OSError as exc:
        raise FreshnessError("cannot open freshness state") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise FreshnessError("freshness state is not a regular file")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            raw = stream.read(_MAX_STATE + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > _MAX_STATE:
        raise FreshnessError("freshness state exceeds size limit")
    try:
        state = parse_json_bytes(raw)
    except ClosureError as exc:
        raise FreshnessError("invalid freshness state JSON") from exc
    if canonical_json_bytes(state) != raw:
        raise FreshnessError("freshness state is not canonical")
    _validate_state(state)
    return state


def create_state(manifest: dict[str, Any], sequence: int,
                 previous_state_sha256: str | None, seed: bytes,
                 anchors: dict[str, Any], now: int | None = None) -> dict[str, Any]:
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
        raise FreshnessError("invalid freshness sequence")
    if previous_state_sha256 is not None \
            and not _hex64(previous_state_sha256):
        raise FreshnessError("invalid previous freshness state digest")
    public = ed25519_public_key(seed)
    key_id = hashlib.sha256(public).hexdigest()
    matching = [key for key in active_keys(anchors, "freshness", now)
                if key["key_id"] == key_id]
    if len(matching) != 1:
        raise FreshnessError("freshness signing key is not currently authorized")
    state = {
        "schema": STATE_SCHEMA,
        "version": 1,
        "sequence": sequence,
        "generation": manifest["generation"],
        "manifest_sha256": manifest_digest(manifest),
        "previous_state_sha256": previous_state_sha256,
        "signature": None,
    }
    signature = ed25519_sign(seed, _payload(state))
    state["signature"] = {
        "role": "freshness",
        "key_id": key_id,
        "public_key": public.hex(),
        "signature": signature.hex(),
    }
    _validate_state(state)
    return state


def verify_state(state: dict[str, Any], anchors: dict[str, Any],
                 now: int | None = None,
                 min_sequence: int | None = None,
                 expected_state_digest: str | None = None,
                 expected_generation: str | None = None,
                 expected_manifest_digest: str | None = None) -> dict[str, Any]:
    if now is not None and (not isinstance(now, int)
                            or isinstance(now, bool) or now < 0):
        raise FreshnessError("invalid freshness verification time")
    if min_sequence is not None and (
            not isinstance(min_sequence, int)
            or isinstance(min_sequence, bool) or min_sequence < 1):
        raise FreshnessError("invalid freshness sequence floor")
    if expected_state_digest is not None \
            and not _hex64(expected_state_digest):
        raise FreshnessError("invalid expected freshness state digest")
    if expected_manifest_digest is not None \
            and not _hex64(expected_manifest_digest):
        raise FreshnessError("invalid expected generation manifest digest")
    _verify_state_signature(state, anchors, now)
    if min_sequence is not None and state["sequence"] < min_sequence:
        raise FreshnessError("freshness state is older than the required sequence")
    digest = state_digest(state)
    if expected_state_digest is not None and digest != expected_state_digest:
        raise FreshnessError("freshness state differs from the expected state")
    if expected_generation is not None \
            and state["generation"] != expected_generation:
        raise FreshnessError("freshness state names another generation")
    if expected_manifest_digest is not None \
            and state["manifest_sha256"] != expected_manifest_digest:
        raise FreshnessError("freshness state names another generation manifest")
    return {
        "schema": VERIFICATION_SCHEMA,
        "valid": True,
        "sequence": state["sequence"],
        "generation": state["generation"],
        "manifest_sha256": state["manifest_sha256"],
        "state_digest": digest,
        "previous_state_sha256": state["previous_state_sha256"],
        "signer_key_id": state["signature"]["key_id"],
    }


def verify_manifest(manifest: dict[str, Any], anchors: dict[str, Any],
                    now: int | None = None,
                    min_sequence: int | None = None,
                    expected_state_digest: str | None = None,
                    state: dict[str, Any] | None = None) -> dict[str, Any]:
    if state is None:
        raise FreshnessError("freshness state is required")
    return verify_state(
        state, anchors, now=now, min_sequence=min_sequence,
        expected_state_digest=expected_state_digest,
        expected_generation=manifest["generation"],
        expected_manifest_digest=manifest_digest(manifest))


def write_state(path: Path, state: dict[str, Any]) -> None:
    """Atomically replace one canonical state file."""
    _validate_state(state)
    if path.is_symlink():
        raise FreshnessError("freshness state path cannot be a symlink")
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = canonical_json_bytes(state)
    fd, name = tempfile.mkstemp(prefix=".freshness-", suffix=".json",
                                dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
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


@contextmanager
def state_lock(state_path: Path):
    """Serialize state/pointer transitions using a local lock file."""
    lock_path = state_path.with_name(state_path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise FreshnessError("cannot open freshness lock") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise FreshnessError("freshness lock is not a regular file")
        try:
            import fcntl
        except ImportError as exc:
            raise FreshnessError("freshness locking is unavailable") from exc
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
        except (ImportError, OSError):
            pass
        os.close(fd)

