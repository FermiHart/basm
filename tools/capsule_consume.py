#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W29: controlled local capsule admission and exact-byte execution.

Admission never executes.  Execution re-runs W28 and uses a Linux memfd; it
fails closed when the exact-byte handoff is unavailable.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import tempfile
from typing import Any

from capsule_contract import CapsuleError, load_manifest
from chain_verify import ChainError, load_policy, verify_chain
from portable_closure import ClosureError, canonical_json_bytes, parse_json_bytes
from portable_evidence import EvidencePathError, Member, PackagePaths
from portable_policy import active_keys, load_anchors
from portable_verify import (
    VerifyError,
    _load_key,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
)

ADMISSION_SCHEMA = "basm-capsule-admission-v1"
EXECUTION_SCHEMA = "basm-capsule-execution-v1"
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_ADMISSION_FIELDS = {
    "schema", "version", "decision", "policy", "anchors_digest",
    "capsule_digest", "executable_sha256", "decision_digest", "scope",
    "unverified", "signature",
}
_SIGNATURE_FIELDS = {"role", "key_id", "public_key", "signature"}
_SCOPE = ["object-chain", "link-derivation", "final-image", "capsule-content"]
_UNVERIFIED = [
    "execution", "runtime-confinement", "functional-correctness",
]
_MAX_OUTPUT = 1024 * 1024


class CapsuleConsumeError(ValueError):
    """The capsule cannot be admitted or executed."""


def _signer_payload(admission: dict[str, Any], signer: dict[str, str]) -> bytes:
    body = {key: value for key, value in admission.items()
            if key != "signature"}
    return (b"basm-capsule-admission-v1\x00" + canonical_json_bytes({
        "admission": body,
        "signer": signer,
    }))


def _validate_admission(admission: Any) -> None:
    if not isinstance(admission, dict) or set(admission) != _ADMISSION_FIELDS:
        raise CapsuleConsumeError("invalid admission fields")
    if admission["schema"] != ADMISSION_SCHEMA or admission["version"] != 1:
        raise CapsuleConsumeError("unsupported admission")
    if admission["decision"] != "admit":
        raise CapsuleConsumeError("admission does not admit")
    if not isinstance(admission["policy"], dict) \
            or set(admission["policy"]) != {"name", "digest"} \
            or not isinstance(admission["policy"]["name"], str) \
            or not _HEX64.fullmatch(admission["policy"]["digest"]):
        raise CapsuleConsumeError("invalid admission policy")
    for field in ("anchors_digest", "capsule_digest",
                  "executable_sha256", "decision_digest"):
        if not _HEX64.fullmatch(admission[field]):
            raise CapsuleConsumeError("invalid admission identity")
    if admission["scope"] != _SCOPE or admission["unverified"] != _UNVERIFIED:
        raise CapsuleConsumeError("invalid admission scope")
    signature = admission["signature"]
    if not isinstance(signature, dict) or set(signature) != _SIGNATURE_FIELDS:
        raise CapsuleConsumeError("invalid admission signature")
    if not isinstance(signature["role"], str) \
            or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", signature["role"]):
        raise CapsuleConsumeError("invalid admission signer role")
    if not _HEX64.fullmatch(signature["key_id"]) \
            or not _HEX64.fullmatch(signature["public_key"]) \
            or not isinstance(signature["signature"], str) \
            or not re.fullmatch(r"[0-9a-f]{128}", signature["signature"]):
        raise CapsuleConsumeError("invalid admission signature encoding")


def create_admission(chain: dict[str, Any], anchors: dict[str, Any],
                     seed: bytes, role: str = "consumer",
                     now: int | None = None) -> dict[str, Any]:
    if chain.get("decision") != "admit":
        raise CapsuleConsumeError("chain was not admitted")
    public = ed25519_public_key(seed)
    key_id = hashlib.sha256(public).hexdigest()
    matching = [key for key in active_keys(anchors, role, now)
                if key["key_id"] == key_id]
    if len(matching) != 1:
        raise CapsuleConsumeError("admission signer is not authorized")
    admission = {
        "schema": ADMISSION_SCHEMA,
        "version": 1,
        "decision": "admit",
        "policy": chain["policy"],
        "anchors_digest": chain["anchors_digest"],
        "capsule_digest": chain["stages"]["capsule"]["digest"],
        "executable_sha256": chain["stages"]["image"]["sha256"],
        "decision_digest": chain["decision_digest"],
        "scope": list(_SCOPE),
        "unverified": list(_UNVERIFIED),
        "signature": {
            "role": role,
            "key_id": key_id,
            "public_key": public.hex(),
            "signature": "",
        },
    }
    signer = {
        "role": role,
        "key_id": key_id,
        "public_key": public.hex(),
    }
    admission["signature"]["signature"] = ed25519_sign(
        seed, _signer_payload(admission, signer)).hex()
    _validate_admission(admission)
    return admission


def load_admission(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        admission = parse_json_bytes(raw)
    except (OSError, ClosureError) as exc:
        raise CapsuleConsumeError("cannot read admission") from exc
    if canonical_json_bytes(admission) != raw:
        raise CapsuleConsumeError("admission is not canonical")
    _validate_admission(admission)
    return admission


def verify_admission(admission: dict[str, Any], anchors: dict[str, Any],
                     role: str = "consumer",
                     now: int | None = None) -> dict[str, Any]:
    _validate_admission(admission)
    signature = admission["signature"]
    if signature["role"] != role:
        raise CapsuleConsumeError("admission signer role differs from expected role")
    public = bytes.fromhex(signature["public_key"])
    if hashlib.sha256(public).hexdigest() != signature["key_id"]:
        raise CapsuleConsumeError("admission key id mismatch")
    signer = {key: signature[key] for key in ("role", "key_id", "public_key")}
    if not ed25519_verify(public, _signer_payload(admission, signer),
                           bytes.fromhex(signature["signature"])):
        raise CapsuleConsumeError("admission signature is invalid")
    matching = [key for key in active_keys(anchors, role, now)
                if key["key_id"] == signature["key_id"]]
    if len(matching) != 1:
        raise CapsuleConsumeError("admission signer is not authorized")
    return {
        "schema": "basm-capsule-admission-verification-v1",
        "valid": True,
        "decision_digest": admission["decision_digest"],
        "capsule_digest": admission["capsule_digest"],
        "executable_sha256": admission["executable_sha256"],
        "signer_key_id": signature["key_id"],
        "admission_revalidated": False,
    }


def _executable_bytes(capsule: Path, expected_sha256: str) -> bytes:
    manifest = load_manifest(capsule / "manifest.json")
    member = next((item for item in manifest["members"]
                   if item["role"] == "executable"), None)
    if member is None:
        raise CapsuleConsumeError("capsule has no executable")
    paths = PackagePaths(capsule)
    resolved = paths.resolve_member(Member(
        member["id"], member["role"], member["path"],
        member["sha256"], member["size"], True))
    data = resolved.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise CapsuleConsumeError("executable bytes differ from admitted identity")
    return data


def _run_memfd(data: bytes, timeout: float) -> dict[str, Any]:
    if not hasattr(os, "memfd_create"):
        raise CapsuleConsumeError("exact-byte memfd execution is unavailable")
    flags = getattr(os, "MFD_CLOEXEC", 0)
    descriptor = os.memfd_create("basm-capsule-exec", flags)
    try:
        offset = 0
        while offset < len(data):
            written = os.write(descriptor, data[offset:])
            if written <= 0:
                raise CapsuleConsumeError("cannot stage executable bytes")
            offset += written
        os.lseek(descriptor, 0, os.SEEK_SET)
        with tempfile.TemporaryDirectory(prefix="basm-capsule-run-") as temporary:
            work = Path(temporary)
            stdout_path = work / "stdout"
            stderr_path = work / "stderr"
            with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
                def limits():
                    resource.setrlimit(resource.RLIMIT_FSIZE,
                                       (_MAX_OUTPUT, _MAX_OUTPUT))
                    resource.setrlimit(resource.RLIMIT_CPU,
                                       (max(1, int(timeout) + 1),
                                        max(1, int(timeout) + 1)))
                    resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))

                try:
                    completed = subprocess.run(
                        [f"/proc/self/fd/{descriptor}"],
                        cwd=work,
                        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                        stdin=subprocess.DEVNULL,
                        stdout=stdout,
                        stderr=stderr,
                        pass_fds=(descriptor,),
                        timeout=timeout,
                        preexec_fn=limits,
                        check=False,
                    )
                    timed_out = False
                    exit_code = completed.returncode
                except subprocess.TimeoutExpired:
                    timed_out = True
                    exit_code = None
            out_bytes = stdout_path.read_bytes()[:_MAX_OUTPUT + 1]
            err_bytes = stderr_path.read_bytes()[:_MAX_OUTPUT + 1]
            if len(out_bytes) > _MAX_OUTPUT or len(err_bytes) > _MAX_OUTPUT:
                raise CapsuleConsumeError("execution output exceeds limit")
    finally:
        os.close(descriptor)
    return {
        "schema": EXECUTION_SCHEMA,
        "execution": "PERFORMED_HOST",
        "exit_code": exit_code,
        "timed_out": timed_out,
        "stdout": out_bytes.decode("utf-8", "replace"),
        "stderr": err_bytes.decode("utf-8", "replace"),
        "stdout_sha256": hashlib.sha256(out_bytes).hexdigest(),
        "stderr_sha256": hashlib.sha256(err_bytes).hexdigest(),
        "sandbox": "none",
        "host": "linux-x86_64",
        "beyond_guest": "NOT_RUN",
    }


def run_admission(admission: dict[str, Any], capsule: Path,
                  packages: list[Path], anchors: dict[str, Any],
                  policy: dict[str, Any],
                  expected_capsule_digest: str,
                  expected_executable_digest: str,
                  consumer_role: str = "consumer",
                  now: int | None = None,
                  contract: Path | None = None,
                  target: Path | None = None,
                  source: Path | None = None,
                  object_receipt: Path | None = None,
                  timeout: float = 5.0) -> dict[str, Any]:
    verified = verify_admission(admission, anchors, consumer_role, now)
    try:
        chain = verify_chain(
            capsule, packages, anchors, policy, now=now,
            contract=contract, target=target, source=source,
            object_receipt=object_receipt)
    except ChainError as exc:
        raise CapsuleConsumeError(str(exc)) from exc
    if chain["decision"] != "admit":
        raise CapsuleConsumeError("chain was not admitted")
    if admission["decision_digest"] != chain["decision_digest"] \
            or admission["capsule_digest"] != chain["stages"]["capsule"]["digest"] \
            or admission["executable_sha256"] != chain["stages"]["image"]["sha256"]:
        raise CapsuleConsumeError("admission does not match current chain")
    if admission["capsule_digest"] != expected_capsule_digest:
        raise CapsuleConsumeError("capsule differs from expected identity")
    if admission["executable_sha256"] != expected_executable_digest:
        raise CapsuleConsumeError("executable differs from expected identity")
    data = _executable_bytes(capsule, expected_executable_digest)
    execution = _run_memfd(data, timeout)
    execution.update({
        "admission_digest": hashlib.sha256(
            canonical_json_bytes(admission)).hexdigest(),
        "admission_signature_key_id": verified["signer_key_id"],
        "capsule_digest": admission["capsule_digest"],
        "executable_sha256": admission["executable_sha256"],
        "chain_revalidated": True,
        "admission_revalidated": True,
    })
    return execution


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    admit = sub.add_parser("admit", help="admit without executing")
    admit.add_argument("--capsule", required=True, type=Path)
    admit.add_argument("--object-package", action="append", default=[],
                       type=Path)
    admit.add_argument("--anchors", required=True, type=Path)
    admit.add_argument("--policy", required=True, type=Path)
    admit.add_argument("--contract", type=Path)
    admit.add_argument("--target", type=Path)
    admit.add_argument("--source", type=Path)
    admit.add_argument("--object-receipt", type=Path)
    admit.add_argument("--consumer-key", required=True, type=Path)
    admit.add_argument("--role", default="consumer")
    admit.add_argument("--now", type=int)
    admit.add_argument("--out", required=True, type=Path)
    run = sub.add_parser("run", help="re-admit and execute exact bytes")
    run.add_argument("--admission", required=True, type=Path)
    run.add_argument("--capsule", required=True, type=Path)
    run.add_argument("--object-package", action="append", default=[],
                     type=Path)
    run.add_argument("--anchors", required=True, type=Path)
    run.add_argument("--policy", required=True, type=Path)
    run.add_argument("--contract", type=Path)
    run.add_argument("--target", type=Path)
    run.add_argument("--source", type=Path)
    run.add_argument("--object-receipt", type=Path)
    run.add_argument("--consumer-role", default="consumer")
    run.add_argument("--now", type=int)
    run.add_argument("--expect-capsule-digest", required=True)
    run.add_argument("--expect-executable-digest", required=True)
    run.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args(argv)
    try:
        anchors = load_anchors(args.anchors)
        policy = load_policy(args.policy)
        if args.command == "admit":
            chain = verify_chain(
                args.capsule, args.object_package, anchors, policy,
                now=args.now, contract=args.contract, target=args.target,
                source=args.source, object_receipt=args.object_receipt)
            seed = _load_key(args.consumer_key, "admission signing key")
            admission = create_admission(chain, anchors, seed,
                                         args.role, args.now)
            args.out.write_bytes(canonical_json_bytes(admission))
            print(json.dumps({
                "schema": ADMISSION_SCHEMA,
                "decision": "admit",
                "capsule_digest": admission["capsule_digest"],
                "executable_sha256": admission["executable_sha256"],
                "decision_digest": admission["decision_digest"],
            }, sort_keys=True))
            return 0
        admission = load_admission(args.admission)
        result = run_admission(
            admission, args.capsule, args.object_package, anchors, policy,
            expected_capsule_digest=args.expect_capsule_digest,
            expected_executable_digest=args.expect_executable_digest,
            consumer_role=args.consumer_role, now=args.now,
            contract=args.contract, target=args.target, source=args.source,
            object_receipt=args.object_receipt, timeout=args.timeout)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["exit_code"] == 0 and not result["timed_out"] else 1
    except (CapsuleConsumeError, ChainError, CapsuleError, VerifyError,
            ClosureError, EvidencePathError, OSError, ValueError, KeyError,
            TypeError) as exc:
        print(json.dumps({
            "schema": EXECUTION_SCHEMA,
            "decision": "reject",
            "reason": str(exc),
            "execution": "NOT_PERFORMED",
        }), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())