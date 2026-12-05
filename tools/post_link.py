#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""W24: independent post-link ELF image verification (no execution)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

from elf_image import ELFImageError, read_image
from executable_evidence import (
    ExecutableEvidenceError,
    load_evidence,
    verify_evidence,
)
from portable_policy import load_anchors

SCHEMA = "basm-post-link-verification-v1"


def verify_post_link(image: Path, evidence: Path | None = None,
                     base: Path | None = None, anchors: Path | None = None,
                     role: str = "producer", now: int | None = None,
                     expected_image_digest: str | None = None,
                     closure: Path | None = None) -> dict[str, Any]:
    parsed = read_image(image)
    if expected_image_digest is not None \
            and parsed.sha256 != expected_image_digest:
        raise ELFImageError("image differs from expected digest")
    result = {
        "schema": SCHEMA,
        "decision": "admit",
        "mode": "structural-only",
        "image": parsed.summary(),
        "segments": parsed.segments,
        "sections": [
            {key: section[key] for key in
             ("index", "name", "type", "flags", "addr", "offset", "size")}
            for section in parsed.sections
        ],
        "entry_verified": True,
        "permissions_verified": True,
        "ranges_verified": True,
        "execution_verified": False,
        "functional_result": "NOT_CHECKED",
    }
    if evidence is not None:
        if base is None or anchors is None or closure is None:
            raise ELFImageError(
                "evidence-bound verification requires anchors, base and closure")
        from link_closure import verify_closure
        closure_result = verify_closure(closure, base)
        loaded = load_evidence(evidence)
        if closure_result["closure_sha256"] != loaded["closure_sha256"]:
            raise ELFImageError("closure file differs from executable evidence")
        anchor_data = load_anchors(anchors) if isinstance(anchors, (str, Path)) \
            else anchors
        evidence_result = verify_evidence(
            loaded, base, anchor_data, role=role, now=now,
            executable=image)
        result["mode"] = "evidence-bound"
        result["evidence"] = {
            "closure_sha256": evidence_result["closure_sha256"],
            "closure_inputs": closure_result["inputs"],
            "closure_archive_members": closure_result["archive_members"],
            "executable_sha256": evidence_result["executable_sha256"],
            "objects": evidence_result["objects"],
            "packages": evidence_result["packages"],
            "signer_key_id": evidence_result["signer_key_id"],
            "execution_verified": False,
        }
        result["derivation_verified"] = True
    else:
        result["derivation_verified"] = False
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="verify an ELF64 final image")
    verify.add_argument("--image", required=True, type=Path)
    verify.add_argument("--evidence", type=Path)
    verify.add_argument("--closure", type=Path)
    verify.add_argument("--base-dir", type=Path)
    verify.add_argument("--anchors", type=Path)
    verify.add_argument("--role", default="producer")
    verify.add_argument("--now", type=int)
    verify.add_argument("--expected-image-digest")
    args = parser.parse_args(argv)
    if args.evidence and (not args.base_dir or not args.anchors or not args.closure):
        parser.error("--evidence requires --base-dir, --anchors and --closure")
    try:
        result = verify_post_link(
            args.image, args.evidence, args.base_dir, args.anchors,
            args.role, args.now, args.expected_image_digest, args.closure)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (ELFImageError, ExecutableEvidenceError, OSError, ValueError,
            KeyError, TypeError) as exc:
        print(json.dumps({
            "schema": SCHEMA,
            "decision": "reject",
            "reason": str(exc),
            "execution_verified": False,
        }), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())