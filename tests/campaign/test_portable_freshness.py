#!/usr/bin/env python3
"""W18: freshness, rollback detection, and concurrent generation advance."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from portable_closure import canonical_json_bytes  # noqa: E402
from portable_freshness import (  # noqa: E402
    create_state,
    load_state,
    state_digest,
    verify_state,
    write_state,
)
from portable_policy import load_anchors  # noqa: E402
from portable_verify import ed25519_public_key  # noqa: E402

PUBLISHER = ROOT / "tools/publish_generation.py"


class PortableFreshness(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="basm-freshness-")
        self.work = Path(self.temporary.name)
        self.root = self.work / "generations"
        self.state = self.work / "freshness-state.json"
        self.source = self.work / "input.basm"
        self.source.write_text("bits 64\nsection .text\nglobal entry\nentry: ret\n")
        self.basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        self.seed = bytes(range(32))
        self.seed_path = self.work / "seed"
        self.seed_path.write_bytes(self.seed)
        self.public = ed25519_public_key(self.seed)
        self.public_path = self.work / "public.key"
        self.public_path.write_bytes(self.public)
        self.anchors = {
            "schema": "basm-trust-anchors-v1",
            "version": 1,
            "keys": [{
                "role": "freshness",
                "key_id": hashlib.sha256(self.public).hexdigest(),
                "public_key": self.public.hex(),
                "status": "active",
            }],
            "tools": [],
            "contracts": [],
            "targets": [],
            "checkers": [],
        }
        self.anchors_path = self.work / "anchors.json"
        self.write_anchors()

    def tearDown(self):
        self.temporary.cleanup()

    def write_anchors(self, name="anchors.json", mutate=None):
        anchors = copy.deepcopy(self.anchors)
        if mutate:
            mutate(anchors)
        path = self.work / name
        path.write_bytes(canonical_json_bytes(anchors))
        if name == "anchors.json":
            self.anchors_path = path
        return path

    def publish_argv(self, source=None, extra=()):
        return [
            sys.executable, str(PUBLISHER), "publish",
            "--basm", str(self.basm), "--root", str(self.root),
            "--source", str(source or self.source),
            "--sign", str(self.seed_path),
            "--trusted-key", str(self.public_path),
            "--freshness-state", str(self.state),
            "--freshness-anchors", str(self.anchors_path),
            "--freshness-signing-key", str(self.seed_path),
            *extra,
        ]

    def verify_argv(self, extra=()):
        return [
            sys.executable, str(PUBLISHER), "verify",
            "--basm", str(self.basm), "--root", str(self.root),
            "--trusted-key", str(self.public_path),
            "--freshness-state", str(self.state),
            "--freshness-anchors", str(self.anchors_path),
            *extra,
        ]

    def run_command(self, argv, expected=0):
        result = subprocess.run(argv, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, expected,
                         (result.returncode, result.stdout, result.stderr))
        return result

    def publish(self, source=None, extra=(), expected=0):
        return self.run_command(self.publish_argv(source, extra), expected)

    def verify(self, extra=(), expected=0):
        return self.run_command(self.verify_argv(extra), expected)

    def manifest(self):
        return json.loads((self.root / "current.json").read_text())

    def test_external_state_is_required_and_bound_to_generation(self):
        # A normal generation has no freshness state; the stricter consumer
        # must not silently treat it as fresh.
        self.run_command([
            sys.executable, str(PUBLISHER), "publish",
            "--basm", str(self.basm), "--root", str(self.root),
            "--source", str(self.source),
        ])
        self.assertEqual(set(self.manifest()),
                         {"schema", "generation", "trust", "files"})
        self.verify(expected=1)

        self.publish()
        state = load_state(self.state)
        manifest = self.manifest()
        self.assertEqual(state["sequence"], 1)
        self.assertIsNone(state["previous_state_sha256"])
        self.assertEqual(state["generation"], manifest["generation"])
        result = json.loads(self.verify().stdout)
        self.assertEqual(result["freshness"]["sequence"], 1)
        self.assertEqual(result["freshness"]["state_digest"],
                         state_digest(state))
        self.assertEqual(result["freshness"]["generation"],
                         manifest["generation"])
        self.verify(["--freshness-min-sequence", "2"], expected=1)

    def test_old_generation_and_old_state_are_rejected(self):
        self.publish()
        current1 = (self.root / "current.json").read_bytes()
        state1 = self.state.read_bytes()
        state1_digest = state_digest(load_state(self.state))

        self.publish()
        current2 = (self.root / "current.json").read_bytes()
        state2 = self.state.read_bytes()
        state2_digest = state_digest(load_state(self.state))
        self.assertNotEqual(current1, current2)
        self.assertNotEqual(state1, state2)
        self.assertEqual(load_state(self.state)["previous_state_sha256"],
                         state1_digest)

        # Roll back only current.json: the external state still names the new
        # generation, so the old signed generation is refused.
        (self.root / "current.json").write_bytes(current1)
        self.verify(expected=1)

        # Roll back both files: the consumer's sequence floor/CAS digest is
        # the explicit external rollback rule.
        self.state.write_bytes(state1)
        self.verify(["--freshness-min-sequence", "2"], expected=1)
        self.verify(["--freshness-state-digest", state2_digest], expected=1)

        self.state.write_bytes(state2)
        (self.root / "current.json").write_bytes(current2)
        self.assertEqual(self.verify().returncode, 0)
        self.assertEqual(self.verify([
            "--freshness-min-sequence", "2",
            "--freshness-state-digest", state2_digest,
        ]).returncode, 0)

    def test_publish_uses_cas_and_sequence_floor(self):
        self.publish()
        state1 = state_digest(load_state(self.state))
        self.publish(extra=["--freshness-state-digest", state1])
        state2 = self.state.read_bytes()
        state2_digest = state_digest(load_state(self.state))
        current2 = (self.root / "current.json").read_bytes()

        self.publish(extra=["--freshness-state-digest", state1], expected=1)
        self.assertEqual(self.state.read_bytes(), state2)
        self.assertEqual((self.root / "current.json").read_bytes(), current2)
        self.publish(extra=["--freshness-min-sequence", "4"], expected=1)
        self.assertEqual(self.state.read_bytes(), state2)
        self.assertEqual((self.root / "current.json").read_bytes(), current2)
        self.assertEqual(state2_digest, state_digest(load_state(self.state)))

    def test_concurrent_publications_advance_one_state(self):
        processes = [
            subprocess.Popen(self.publish_argv(), stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
            for _ in range(4)
        ]
        results = [process.communicate(timeout=120) +
                   (process.returncode,) for process in processes]
        for stdout, stderr, code in results:
            self.assertEqual(code, 0, (stdout, stderr))
        state = load_state(self.state)
        manifest = self.manifest()
        self.assertEqual(state["sequence"], 4)
        self.assertEqual(state["generation"], manifest["generation"])
        self.assertEqual(self.verify([
            "--freshness-min-sequence", "4",
        ]).returncode, 0)
        self.assertEqual(len(list((self.root / "generations").iterdir())), 4)

    def test_interrupted_pointer_publication_fails_closed_and_recovers(self):
        self.publish()
        original = (self.root / "current.json").read_bytes()
        self.assertEqual(load_state(self.state)["sequence"], 1)

        spec = importlib.util.spec_from_file_location("publisher_w18", PUBLISHER)
        publisher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(publisher)
        args = SimpleNamespace(
            root=self.root, basm=str(self.basm), target_profile="public",
            sign=str(self.seed_path), trusted_key=str(self.public_path),
            include=[], define=[], source=self.source,
            contract=None, contract_target=None, policy=None,
            anchors=None, portable_package=None,
            freshness_anchors=self.anchors_path,
            freshness_state=self.state,
            freshness_signing_key=self.seed_path,
            freshness_now=None, freshness_min_sequence=1,
            freshness_state_digest=None,
        )
        real_replace = os.replace

        def fail_pointer(src, dst):
            if Path(dst) == self.root / "current.json":
                raise OSError("injected pointer failure")
            return real_replace(src, dst)

        with patch.object(publisher.os, "replace", side_effect=fail_pointer):
            with self.assertRaises(OSError):
                publisher.publish(args)
        self.assertEqual((self.root / "current.json").read_bytes(), original)
        self.assertEqual(load_state(self.state)["sequence"], 2)
        # The state names an interrupted generation.  The old pointer is not
        # compatible with it and must not be admitted.
        self.verify(expected=1)

        # A later invocation can advance from the valid state and recover.
        self.publish()
        self.assertEqual(load_state(self.state)["sequence"], 3)
        self.assertEqual(self.verify([
            "--freshness-min-sequence", "3",
        ]).returncode, 0)

    def test_state_tampering_and_unanchored_signer_are_rejected(self):
        self.publish()
        original = self.state.read_bytes()
        state = load_state(self.state)
        state["sequence"] = 99
        write_state(self.state, state)
        self.verify(expected=1)

        # A correctly signed state from an unauthorized key is still not
        # authoritative.
        self.state.write_bytes(original)
        self.publish()
        other_seed = bytes(range(32, 64))
        other_public = ed25519_public_key(other_seed)
        other_anchors = copy.deepcopy(self.anchors)
        other_anchors["keys"].append({
            "role": "freshness",
            "key_id": hashlib.sha256(other_public).hexdigest(),
            "public_key": other_public.hex(),
            "status": "active",
        })
        manifest = self.manifest()
        forged = create_state(manifest, 2, None, other_seed, other_anchors)
        write_state(self.state, forged)
        self.verify(expected=1)

    def test_freshness_signer_validity_uses_explicit_time(self):
        self.write_anchors(mutate=lambda data: data["keys"][0].update(
            {"not_before": 100, "not_after": 200}))
        self.publish(expected=1)
        self.assertFalse(self.state.exists())
        self.publish(extra=["--freshness-now", "150"])
        self.assertEqual(load_state(self.state)["sequence"], 1)
        self.verify(expected=1)
        self.verify(["--freshness-now", "50"], expected=1)
        self.verify(["--freshness-now", "250"], expected=1)
        self.assertEqual(self.verify([
            "--freshness-now", "150",
        ]).returncode, 0)

    def test_anchor_validation_is_still_required(self):
        anchors = load_anchors(self.anchors_path)
        state = load_state(self.state, allow_missing=True)
        self.assertIsNone(state)
        self.assertTrue(any(key["role"] == "freshness" for key in anchors["keys"]))
        with self.assertRaises(Exception):
            verify_state({"schema": "bad"}, anchors)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PortableFreshness)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)