#!/usr/bin/env python3
"""W22: host linker input closure and no-fallback behavior."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from portable_closure import canonical_json_bytes  # noqa: E402

TOOL = ROOT / "tools/link_closure.py"


class LinkClosure(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="basm-link-closure-")
        self.work = Path(self.temporary.name)
        self.basm = Path(os.environ.get("BASM", ROOT / "build/host/basm"))
        self.ld = Path(shutil.which("ld") or "/usr/bin/ld")
        self.source = self.work / "main.basm"
        self.source.write_text(
            "bits 64\nextern helper\nsection .text\nglobal _start\n"
            "_start: call helper\nmov eax, 60\nmov edi, 0\nsyscall\n")
        self.helper = self.work / "helper.basm"
        self.helper.write_text(
            "bits 64\nsection .text\n"
            "global helper:function (helper_end - helper)\n"
            "helper: ret\nhelper_end:\n")
        self.unused = self.work / "unused.basm"
        self.unused.write_text(
            "bits 64\nsection .text\nglobal unused\nunused: ret\n")
        self.main_obj = self.build(self.source)
        self.helper_obj = self.build(self.helper)
        self.unused_obj = self.build(self.unused)
        self.archive = self.work / "libhelpers.a"
        subprocess.run(["ar", "rcs", str(self.archive),
                        str(self.helper_obj), str(self.unused_obj)],
                       check=True, capture_output=True, timeout=30)
        self.script = self.work / "layout.ld"
        self.script.write_text(
            "SECTIONS\n{\n  . = 0x400000;\n"
            "  .text : { *(.text) }\n}\n")
        self.output = self.work / "program"
        self.closure = self.work / "closure.json"
        self.map = self.work / "program.map"

    def tearDown(self):
        self.temporary.cleanup()

    def build(self, source):
        obj = source.with_suffix(".o")
        subprocess.run([
            str(self.basm), "--target-profile", "public", "-f", "elf64",
            "-o", str(obj), str(source),
        ], check=True, capture_output=True, timeout=30)
        return obj

    def link(self, arguments, expected=0, linker=None, output=None,
             closure=None, map_path=None):
        result = subprocess.run([
            sys.executable, str(TOOL), "link",
            "--linker", str(linker or self.ld),
            "--base-dir", str(self.work),
            "--output", str(output or self.output),
            "--closure", str(closure or self.closure),
            "--map", str(map_path or self.map),
            "--", *arguments,
        ], capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, expected,
                         (result.stdout, result.stderr))
        return result

    def verify(self, expected=0, closure=None):
        result = subprocess.run([
            sys.executable, str(TOOL), "verify",
            "--closure", str(closure or self.closure),
            "--base-dir", str(self.work),
        ], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, expected,
                         (result.stdout, result.stderr))
        return result

    def test_real_link_closure_and_order(self):
        self.link(["-T", "layout.ld", "main.o", "libhelpers.a"])
        self.assertTrue(self.output.is_file())
        self.assertTrue(self.map.is_file())
        closure = json.loads(self.closure.read_text())
        self.assertEqual(closure["schema"], "basm-link-closure-v1")
        self.assertEqual(closure["lane"], "host-ld")
        self.assertEqual(closure["status"], "linked")
        self.assertEqual(closure["arguments"],
                         ["-T", "layout.ld", "main.o", "libhelpers.a"])
        self.assertEqual([item["path"] for item in closure["inputs"]],
                         ["main.o", "libhelpers.a", "layout.ld"])
        self.assertEqual([item["order"] for item in closure["inputs"]],
                         [0, 1, 2])
        self.assertEqual(closure["scripts"], ["layout.ld"])
        self.assertEqual(closure["archive_members"], [{
            "archive": "libhelpers.a",
            "member": "helper.o",
            "archive_sha256": closure["inputs"][1]["sha256"],
            "archive_size": closure["inputs"][1]["size"],
        }])
        self.assertNotIn("unused.o",
                         [item["member"] for item in closure["archive_members"]])
        result = json.loads(self.verify().stdout)
        self.assertEqual(result["decision"], "admit")
        self.assertEqual(result["archive_members"], 1)
        self.assertEqual(result["scripts"], 1)

    def test_unresolved_and_missing_inputs_preserve_previous_output(self):
        self.link(["main.o", "libhelpers.a"])
        old_output = self.output.read_bytes()
        old_closure = self.closure.read_bytes()
        missing = self.work / "missing.basm"
        missing.write_text(
            "bits 64\nextern absent\nsection .text\nglobal _start\n"
            "_start: call absent\n")
        self.build(missing)
        result = self.link(["missing.o"], expected=1)
        self.assertIn("refused", result.stderr)
        self.assertEqual(self.output.read_bytes(), old_output)
        self.assertEqual(self.closure.read_bytes(), old_closure)
        self.link(["does-not-exist.o"], expected=1)
        self.assertEqual(self.output.read_bytes(), old_output)
        self.assertEqual(self.closure.read_bytes(), old_closure)

    def test_altered_input_script_and_output_are_detected(self):
        self.link(["-T", "layout.ld", "main.o", "libhelpers.a"])
        self.assertEqual(self.verify().returncode, 0)

        self.helper.write_text(
            "bits 64\nsection .text\nglobal helper\nhelper: nop\nret\n")
        subprocess.run(["ar", "rcs", str(self.archive),
                        str(self.build(self.helper)), str(self.unused_obj)],
                       check=True, capture_output=True, timeout=30)
        self.assertEqual(self.verify(expected=1).returncode, 1)

        self.link(["-T", "layout.ld", "main.o", "libhelpers.a"])
        self.script.write_text(self.script.read_text() + "\n/* changed */\n")
        self.assertEqual(self.verify(expected=1).returncode, 1)

        self.link(["-T", "layout.ld", "main.o", "libhelpers.a"])
        with self.output.open("ab") as stream:
            stream.write(b"changed")
        self.assertEqual(self.verify(expected=1).returncode, 1)

    def test_no_linker_fallback_and_spaces(self):
        result = self.link(["main.o", "libhelpers.a"],
                           expected=1, linker=self.work / "BearLinker")
        self.assertIn("linker", result.stderr)
        self.assertFalse(self.output.exists())
        self.assertFalse(self.closure.exists())

        spaced = self.work / "space dir"
        spaced.mkdir()
        main = spaced / "main object.o"
        helper = spaced / "helper object.o"
        shutil.copy2(self.main_obj, main)
        shutil.copy2(self.helper_obj, helper)
        archive = spaced / "lib helpers.a"
        subprocess.run(["ar", "rcs", str(archive), str(helper)],
                       check=True, capture_output=True, timeout=30)
        output = spaced / "program image"
        closure = spaced / "closure file.json"
        map_path = spaced / "program map"
        self.link([str(main), str(archive)], output=output,
                  closure=closure, map_path=map_path)
        self.assertEqual(self.verify(closure=closure).returncode, 0)
        data = json.loads(closure.read_text())
        self.assertIn("space dir/lib helpers.a",
                  [item["path"] for item in data["inputs"]])
        self.assertEqual(data["archive_members"][0]["archive"],
                         "space dir/lib helpers.a")


if __name__ == "__main__":
    unittest.main(verbosity=2)