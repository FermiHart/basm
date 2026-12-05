#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""Build and atomically select a complete object/evidence generation.

Consumers read current.json once, then verify the named immutable generation.
This is an optional host deployment boundary, separate from the assembler core.
It never executes assembled code. A failed build leaves the previous pointer.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

SCHEMA = "basm-generation-v1"
MANIFEST_MAX = 16384
ARTIFACT_MAX = 1024 * 1024 * 1024


def regular_reader(path):
    # O_NONBLOCK prevents a static or substituted FIFO from blocking at open.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("generation member is not a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def digest(path):
    h = hashlib.sha256()
    size = 0
    with regular_reader(path) as stream:
        while True:
            block = stream.read(65536)
            if not block:
                break
            h.update(block)
            size += len(block)
            if size > ARTIFACT_MAX:
                raise ValueError("generation artifact exceeds size limit")
    return {"sha256": h.hexdigest(), "bytes": size}


def command(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError("command refused (%d): %s" % (result.returncode, result.stderr.strip()))
    return result


def verify_proof(basm, proof, trusted, object_digest, expected_proof=None):
    with regular_reader(proof) as stream:
        body = stream.read(16 * 1024 * 1024 + 1)
    if len(body) > 16 * 1024 * 1024:
        raise ValueError("attestation exceeds size limit")
    identity = {"sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}
    if expected_proof is not None and identity != expected_proof:
        raise ValueError("attestation changed after manifest validation")
    # Generations require consumed-input/configuration commitments from v4.
    # Check the same body whose binding and signature are verified below;
    # the standalone basm CLI retains its separate v2/v3 compatibility policy.
    if not body.startswith(b"basm attestation v4\n"):
        raise ValueError("generation requires attestation v4")
    lines = body.splitlines()
    expected = ("output_sha256: " + object_digest).encode("ascii")
    if [line for line in lines if line.startswith(b"output_sha256:")] != [expected] or \
            [line for line in lines if line.startswith(b"output_format:")] != [b"output_format: elf64"]:
        raise ValueError("attestation does not bind this generation's object")
    # Authenticate exactly the body whose output binding was checked above.
    # Reopening the original path here allowed an A/B/ABA substitution between
    # field extraction and signature verification by the real basm verifier.
    with tempfile.TemporaryDirectory(prefix="basm-proof-snapshot-") as temporary:
        snapshot = Path(temporary) / "proof.basmproof"
        snapshot.write_bytes(body)
        argv = [basm, "--verify-attestation-strict" if trusted else "--verify-attestation", str(snapshot)]
        if trusted:
            argv += ["--trusted-key", trusted]
        command(argv)
    return identity


def verify_contract(obj, contract, source, target=None, expected=None):
    """Run the independent checker; a stored status can never authorize bytes."""
    checker = Path(__file__).resolve().with_name("contract_check.py")
    argv = [sys.executable, str(checker), "--object", str(obj), "--contract", str(contract)]
    if source:
        argv += ["--source", str(source.resolve())]
    if target:
        argv += ["--target", str(target)]
    if expected:
        argv += ["--expect", str(expected)]
    result = subprocess.run(argv, capture_output=True, text=True, timeout=15)
    if len(result.stdout) > 1024 * 1024:
        raise ValueError("contract result exceeds size limit")
    try:
        report = json.loads(result.stdout)
    except ValueError as exc:
        raise ValueError("contract checker returned invalid JSON") from exc
    if result.returncode or not isinstance(report, dict) or \
            report.get("schema") != "bearbasm-contract-result-v1" or report.get("status") != "VERIFIED_WITHIN_MODEL":
        diagnostics = report.get("diagnostics", []) if isinstance(report, dict) else []
        code = diagnostics[0].get("code", "UNKNOWN") if diagnostics and isinstance(diagnostics[0], dict) else "UNKNOWN"
        raise ValueError("independent contract checker refused: " + str(code)[:96])
    return result.stdout


def policy_admission(args, obj):
    """Evaluate an optional external policy against a matching portable package."""
    if not getattr(args, "policy", None):
        return None
    from portable_closure import canonical_json_bytes, parse_json_bytes
    from portable_evidence import Member, PackagePaths
    from portable_policy import evaluate_policy, load_anchors, load_policy

    policy = load_policy(args.policy)
    anchors = load_anchors(args.anchors)
    requirements = policy["requirements"]
    needs_analysis = any(requirements.get(field) for field in
                         ("contracts", "targets", "checkers", "analyses"))
    if needs_analysis and not args.contract:
        raise ValueError("policy requires contract analysis but generation has no contract_result")
    result = evaluate_policy(policy, anchors, args.portable_package)
    if result["decision"] != "admit":
        raise ValueError("admission policy refused: " + "; ".join(result["reasons"]))

    package = PackagePaths(args.portable_package)
    raw = (package.root / "manifest.json").read_bytes()
    manifest = parse_json_bytes(raw)
    if canonical_json_bytes(manifest) != raw:
        raise ValueError("portable package manifest is not canonical")
    members = {item["id"]: item for item in manifest["members"]}
    if "object" not in members or members["object"]["role"] != "artifact":
        raise ValueError("portable package has no object member")
    item = members["object"]
    member = Member(item["id"], item["role"], item["path"], item["sha256"],
                    item["size"], item["required"])
    package_object = package.resolve_member(member)
    if digest(package_object) != digest(obj):
        raise ValueError("portable package object does not match generation object")
    return result


def read_generation_manifest(root: Path) -> dict:
    """Read the strict generation manifest, rejecting duplicate keys."""
    with regular_reader(root / "current.json") as stream:
        raw = stream.read(MANIFEST_MAX + 1)
    if len(raw) > MANIFEST_MAX:
        raise ValueError("generation manifest exceeds size limit")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate manifest key")
            result[key] = value
        return result

    manifest = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(manifest, dict) \
            or set(manifest) != {"schema", "generation", "trust", "files"} \
            or manifest["schema"] != SCHEMA:
        raise ValueError("invalid generation manifest schema")
    return manifest


def freshness_requested(args) -> bool:
    return any(getattr(args, name, None) is not None for name in (
        "freshness_anchors", "freshness_state", "freshness_signing_key",
        "freshness_now", "freshness_min_sequence", "freshness_state_digest",
    ))


def freshness_config(args, publishing: bool) -> dict | None:
    """Resolve the optional external freshness authority."""
    if not freshness_requested(args):
        return None
    if not getattr(args, "freshness_anchors", None) \
            or not getattr(args, "freshness_state", None):
        raise ValueError("freshness requires --freshness-anchors and --freshness-state")
    if publishing and not getattr(args, "freshness_signing_key", None):
        raise ValueError("freshness publication requires --freshness-signing-key")
    now = getattr(args, "freshness_now", None)
    if now is not None and (not isinstance(now, int)
                            or isinstance(now, bool) or now < 0):
        raise ValueError("invalid --freshness-now")
    minimum = getattr(args, "freshness_min_sequence", None)
    if minimum is None:
        minimum = 1
    if not isinstance(minimum, int) or isinstance(minimum, bool) or minimum < 1:
        raise ValueError("invalid --freshness-min-sequence")
    expected = getattr(args, "freshness_state_digest", None)
    if expected is not None and (
            not isinstance(expected, str)
            or not __import__("re").fullmatch(r"[0-9a-f]{64}", expected)):
        raise ValueError("invalid --freshness-state-digest")
    from portable_policy import load_anchors
    from portable_verify import _load_key

    config = {
        "anchors": load_anchors(args.freshness_anchors),
        "state": args.freshness_state,
        "now": now,
        "min_sequence": minimum,
        "expected_state_digest": expected,
    }
    if publishing:
        config["seed"] = _load_key(args.freshness_signing_key,
                                   "freshness signing key")
    return config


def fsync_directory(path: Path) -> None:
    if hasattr(os, "O_DIRECTORY"):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def write_pointer(root: Path, encoded: bytes) -> Path:
    fd, name = tempfile.mkstemp(prefix=".current-", suffix=".json", dir=root)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return temporary


def publish(args):
    root = args.root.resolve()
    generations = root / "generations"
    if generations.is_symlink():
        raise ValueError("generation directory cannot be a symlink")
    generations.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix="generation-", dir=generations))
    committed = False
    pointer_temp = None
    try:
        obj, proof = stage / "object.o", stage / "object.basmproof"
        argv = [args.basm, "--target-profile", args.target_profile, "-f", "elf64",
                "-o", str(obj), "--emit-attestation-v4", str(proof)]
        if args.sign:
            argv += ["--sign", str(args.sign)]
        for path in args.include:
            argv += ["-I", path]
        for definition in args.define:
            argv += ["-D", definition]
        argv += [str(args.source.resolve())]
        command(argv)
        verified_proof = verify_proof(args.basm, proof, args.trusted_key, digest(obj)["sha256"])
        members = [("object", obj), ("attestation", proof)]
        if args.contract:
            result_path = stage / "contract-result.json"
            result_path.write_text(verify_contract(obj, args.contract, args.source, args.contract_target))
            members.append(("contract_result", result_path))
        policy_admission(args, obj)
        records = {}
        for name, path in members:
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
            records[name] = {"path": str(path.relative_to(root)), **digest(path)}
            path.chmod(0o444)
        manifest = {"schema": SCHEMA, "generation": stage.name,
                    "trust": "external-key-verified" if args.trusted_key else "integrity-only",
                    "files": records}
        if {k: records["attestation"][k] for k in ("sha256", "bytes")} != verified_proof:
            raise ValueError("attestation changed before generation publication")
        encoded = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
        freshness = freshness_config(args, True)
        if freshness is not None:
            from portable_freshness import (
                create_state,
                load_state,
                state_digest,
                state_lock,
                verify_state,
                write_state,
            )

            with state_lock(freshness["state"]):
                previous = load_state(freshness["state"], allow_missing=True)
                previous_info = None
                if previous is not None:
                    previous_info = verify_state(
                        previous, freshness["anchors"], freshness["now"],
                        expected_state_digest=freshness["expected_state_digest"])
                elif freshness["expected_state_digest"] is not None:
                    raise ValueError("freshness state is missing for expected digest")
                sequence = previous_info["sequence"] + 1 if previous_info else 1
                if sequence < freshness["min_sequence"]:
                    raise ValueError("freshness sequence would not reach required floor")
                previous_digest = state_digest(previous) if previous else None
                next_state = create_state(
                    manifest, sequence, previous_digest, freshness["seed"],
                    freshness["anchors"], freshness["now"])
                # State first, pointer second: a crash between them leaves a
                # mismatch that verification rejects, never a false admission.
                write_state(freshness["state"], next_state)
                pointer_temp = write_pointer(root, encoded)
                # Completed generation directory entries precede publication.
                fsync_directory(stage)
                fsync_directory(generations)
                os.replace(pointer_temp, root / "current.json")
                pointer_temp = None
                committed = True
                fsync_directory(root)
        else:
            pointer_temp = write_pointer(root, encoded)
            # Completed generation directory entries precede publication.
            fsync_directory(stage)
            fsync_directory(generations)
            os.replace(pointer_temp, root / "current.json")
            pointer_temp = None
            committed = True
            fsync_directory(root)
        return manifest
    finally:
        if pointer_temp is not None:
            pointer_temp.unlink(missing_ok=True)
        if not committed:
            # Only this invocation's owned generation is eligible for cleanup.
            shutil.rmtree(stage)


def _verify_generation(args, freshness: dict | None):
    root = args.root.resolve()
    manifest = read_generation_manifest(root)
    if freshness is not None:
        from portable_freshness import load_state, verify_manifest
        state = load_state(freshness["state"])
        freshness_result = verify_manifest(
            manifest, freshness["anchors"], now=freshness["now"],
            min_sequence=freshness["min_sequence"],
            expected_state_digest=freshness["expected_state_digest"],
            state=state)
    else:
        freshness_result = None
    generation = manifest["generation"]
    if not isinstance(generation, str) or not generation.startswith("generation-") or \
            Path(generation).name != generation or generation in (".", ".."):
        raise ValueError("invalid generation name")
    generations = root / "generations"
    directory = generations / generation
    if generations.is_symlink() or directory.is_symlink() or not directory.is_dir() or \
            directory.resolve().parent != generations.resolve():
        raise ValueError("generation directory escaped its publication root")
    file_set = set(manifest["files"])
    if file_set not in ({"object", "attestation"}, {"object", "attestation", "contract_result"}):
        raise ValueError("invalid generation file set")
    if ("contract_result" in file_set) != bool(args.contract):
        raise ValueError("contract-bearing verification requires an explicit consumer contract and the stored result")
    paths = {}
    members = [("object", "object.o"), ("attestation", "object.basmproof")]
    if args.contract:
        members.append(("contract_result", "contract-result.json"))
    for name, leaf in members:
        record = manifest["files"][name]
        expected = Path("generations") / generation / leaf
        if set(record) != {"path", "sha256", "bytes"} or record["path"] != str(expected):
            raise ValueError("generation member escaped its declared directory")
        path = root / expected
        if path.is_symlink() or not path.is_file() or path.resolve().parent != directory.resolve():
            raise ValueError("generation member is not a regular owned path")
        actual = digest(path)
        if actual != {"sha256": record["sha256"], "bytes": record["bytes"]}:
            raise ValueError("generation %s digest/size mismatch" % name)
        paths[name] = path
    verify_proof(args.basm, paths["attestation"], args.trusted_key,
                 manifest["files"]["object"]["sha256"],
                 {k: manifest["files"]["attestation"][k] for k in ("sha256", "bytes")})
    if args.contract:
        verify_contract(paths["object"], args.contract, args.source, args.contract_target, paths["contract_result"])
    policy_result = policy_admission(args, paths["object"])
    # A manifest's trust label cannot grant authority; the caller supplies a key.
    result = {"schema": SCHEMA, "generation": generation, "status": "verified",
              "trust": "external-key-verified" if args.trusted_key else "integrity-only",
              "contract_status": "VERIFIED_WITHIN_MODEL" if args.contract else "not-requested"}
    if policy_result is not None:
        result["policy_decision"] = policy_result
    if freshness_result is not None:
        result["freshness"] = freshness_result
    return result


def verify(args):
    freshness = freshness_config(args, False)
    if freshness is None:
        return _verify_generation(args, None)
    from portable_freshness import state_lock
    with state_lock(freshness["state"]):
        return _verify_generation(args, freshness)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="operation", required=True)
    for name in ("publish", "verify"):
        parser = sub.add_parser(name)
        parser.add_argument("--basm", required=True)
        parser.add_argument("--root", type=Path, required=True)
        parser.add_argument("--trusted-key")
        parser.add_argument("--contract", type=Path, help="Require the independent bounded ABI contract before admission")
        parser.add_argument("--contract-target", type=Path, help="Consumer-declared CPU/OS configuration for --contract")
        parser.add_argument("--policy", type=Path, help="Optional external admission policy")
        parser.add_argument("--anchors", type=Path, help="External anchors for --policy")
        parser.add_argument("--portable-package", type=Path,
                            help="Portable package whose object must match the generation")
        parser.add_argument("--freshness-anchors", type=Path,
                            help="External anchors authorizing freshness state")
        parser.add_argument("--freshness-state", type=Path,
                            help="External monotonic freshness state")
        parser.add_argument("--freshness-now", type=int,
                            help="Explicit time for freshness key validity")
        parser.add_argument("--freshness-min-sequence", type=int,
                            help="Minimum acceptable external state sequence")
        parser.add_argument("--freshness-state-digest",
                            help="Expected current state digest for CAS/rollback detection")
        parser.add_argument("--source", type=Path, required=name == "publish",
                            help="Source input; also required when verifying a source-bound contract")
        if name == "publish":
            parser.add_argument("--target-profile", choices=("public", "beyond"), default="public")
            parser.add_argument("--sign", type=Path)
            parser.add_argument("--freshness-signing-key", type=Path,
                                help="Seed authorized for the freshness role")
            parser.add_argument("--include", action="append", default=[])
            parser.add_argument("--define", action="append", default=[])
    args = ap.parse_args()
    if args.operation == "publish" and bool(args.sign) != bool(args.trusted_key):
        ap.error("signed publication requires both --sign and an external --trusted-key")
    if args.contract_target and not args.contract:
        ap.error("--contract-target requires --contract")
    if any((args.policy, args.anchors, args.portable_package)) and not all(
            (args.policy, args.anchors, args.portable_package)):
        ap.error("--policy, --anchors and --portable-package must be supplied together")
    if freshness_requested(args):
        if not args.freshness_anchors or not args.freshness_state:
            ap.error("freshness requires --freshness-anchors and --freshness-state")
        if args.operation == "publish" and not args.freshness_signing_key:
            ap.error("freshness publication requires --freshness-signing-key")
        if args.freshness_min_sequence is not None and args.freshness_min_sequence < 1:
            ap.error("--freshness-min-sequence must be at least 1")
        if args.freshness_now is not None and args.freshness_now < 0:
            ap.error("--freshness-now cannot be negative")
    try:
        result = publish(args) if args.operation == "publish" else verify(args)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"schema": SCHEMA, "status": "rejected", "reason": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
