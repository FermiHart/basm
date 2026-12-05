#!/usr/bin/env python3
"""W02/W03: adversarial ELF64 parser and comparator regression gate.

Default: build the canonical-source harness under ASan + UBSan, with unused
attestation sections removed by the linker (no signing stub). --binary can
instead exercise a complete elftool build. No emitted object is executed.
"""

import argparse
import hashlib
import os
from pathlib import Path
import random
import shlex
import struct
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
U64_MAX = (1 << 64) - 1
COMMANDS = ("secs", "sec", "syms", "relocs", "audit", "notes", "digest", "diff")


def elf_object(symbol="exported", *, bss_size=64, text_flags=6, text=b"\0" * 8 + b"\xc3",
               note=None, note_type=7, duplicate=False, rel=False, extra=(), phdrs=()):
    """Small independent ELF writer; does not import the assembler implementation."""
    if note is None:
        note = struct.pack("<III", 5, 3, 1) + b"BEAR\0\0\0\0" + b"abc\0"
    names = ("", ".text", ".text" if duplicate else ".bss", ".shstrtab", ".strtab",
             ".symtab", ".rel.text" if rel else ".rela.text", ".note.test")
    names += tuple(item[0] for item in extra)
    name_offsets, shstrings = [], bytearray()
    for name in names:
        name_offsets.append(len(shstrings))
        shstrings.extend(name.encode() + b"\0")
    strings = b"\0" + symbol.encode() + b"\0"
    symbols = (bytes(24) + struct.pack("<IBBHQQ", 0, 3, 0, 1, 0, 0)
               + struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0, len(text)))
    reloc = struct.pack("<QQ", 0, (2 << 32) | 1) if text else b""
    if not rel and text:
        reloc += struct.pack("<q", 0)
    # type, flags, payload, memory size, link, info, alignment, entry size
    sections = [
        (0, 0, b"", 0, 0, 0, 0, 0),
        (1, text_flags, text, len(text), 0, 0, 16, 0),
        (8, 3, b"", bss_size, 0, 0, 16, 0),
        (3, 0, bytes(shstrings), len(shstrings), 0, 0, 1, 0),
        (3, 0, strings, len(strings), 0, 0, 1, 0),
        (2, 0, symbols, len(symbols), 4, 2, 8, 24),
        (9 if rel else 4, 0, reloc, len(reloc), 5, 1, 8, 16 if rel else 24),
        (note_type, 0, note, len(note), 0, 0, 4, 0),
    ]
    sections.extend(tuple(item[1:]) for item in extra)
    shoff = 64
    blob = bytearray(64 + 64 * len(sections))
    headers = {}
    for i, (typ, flags, payload, size, link, info, align, entsize) in enumerate(sections):
        if not i:
            continue
        while len(blob) % max(align, 1):
            blob.append(0)
        off = len(blob)
        if typ != 8:
            blob.extend(payload)
        h = shoff + i * 64
        struct.pack_into("<IIQQQQIIQQ", blob, h, name_offsets[i], typ, flags, 0,
                         off, size, link, info, align, entsize)
        headers[names[i]] = (h, off, size)
    phoff = 0
    if phdrs:
        while len(blob) % 8:
            blob.append(0)
        phoff = len(blob)
        for ph in phdrs:
            blob.extend(struct.pack("<IIQQQQQQ", *ph))
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<16sHHIQQQIHHHHHH", blob, 0, ident, 1, 62, 1, 0, phoff,
                     shoff, 0, 64, 56 if phdrs else 0, len(phdrs), 64,
                     len(sections), 3)
    return blob, headers


def elf_amplification(path, name_len=3800, count=4096):
    """Valid ELF whose escaped section/symbol names amplify a small file.

    The control bytes are legal ELF string-table data and make norm_name()
    spend four output bytes per input byte. One snapshot fits the cumulative
    budget; a second snapshot in the same process must not reset it.
    """
    nsecs = count + 4
    shstr = bytearray(b"\0")

    def add_name(name):
        off = len(shstr)
        shstr.extend(name + b"\0")
        return off

    shstr_name = add_name(b".shstrtab")
    str_name = add_name(b".strtab")
    sym_name = add_name(b".symtab")
    name_offsets = [0] * nsecs
    name_offsets[1] = shstr_name
    name_offsets[2] = str_name
    name_offsets[3] = sym_name
    for i in range(count):
        prefix = f".n{i:04d}_".encode()
        name = prefix + b"\x01" * (name_len - len(prefix))
        name_offsets[4 + i] = add_name(name)

    nsyms = count + 1
    syms = bytearray(nsyms * 24)
    for j in range(1, nsyms):
        struct.pack_into("<IBBHQQ", syms, j * 24, 0, 3, 0, j + 3, 0, 0)

    shoff = 64
    off_shstr = shoff + 64 * nsecs
    off_str = off_shstr + len(shstr)
    off_sym = (off_str + 1 + 7) & ~7
    blob = bytearray(off_sym + len(syms))
    blob[off_shstr:off_shstr + len(shstr)] = shstr
    blob[off_str] = 0
    blob[off_sym:off_sym + len(syms)] = syms

    def section(index, name, typ, off, size, link=0, info=0, align=1, entsize=0):
        struct.pack_into("<IIQQQQIIQQ", blob, shoff + index * 64, name, typ, 0,
                         0, off, size, link, info, align, entsize)

    section(1, name_offsets[1], 3, off_shstr, len(shstr))
    section(2, name_offsets[2], 3, off_str, 1)
    section(3, name_offsets[3], 2, off_sym, len(syms), link=2,
            info=nsyms, align=8, entsize=24)
    for i in range(count):
        section(4 + i, name_offsets[4 + i], 8, 0, 0)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<16sHHIQQQIHHHHHH", blob, 0, ident, 1, 62, 1, 0, 0,
                     shoff, 0, 64, 0, 0, 64, nsecs, 1)
    path.write_bytes(blob)
    return path


class ElfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.TemporaryDirectory(prefix="bearbasm-elf-w02-w03-")
        cls.dir = Path(cls.work.name)
        cls.binary = BINARY
        cls.env = dict(os.environ)
        # Fatal parser exits intentionally do not unwind all caller allocations.
        # Address/undefined behavior checking stays enabled for every input.
        cls.env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1:abort_on_error=1"
        cls.env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        cls.raw, cls.headers = elf_object()
        cls.good = cls.dir / "valid.o"
        cls.good.write_bytes(cls.raw)
        cls.sequence = 0
        cls.checked = 0

    @classmethod
    def tearDownClass(cls):
        print(f"ELF gate: {cls.checked} command executions; malformed fixtures never executed as code")
        cls.work.cleanup()

    def save(self, data):
        type(self).sequence += 1
        path = self.dir / f"case-{self.sequence}.o"
        path.write_bytes(data)
        return path

    def run_cmd(self, cmd, path, other=None):
        args = [str(self.binary), cmd, str(path)]
        if cmd == "diff":
            args.append(str(other or self.good))
        if cmd == "sec":
            args.append(".text")
        result = subprocess.run(args, capture_output=True, env=self.env, timeout=8)
        type(self).checked += 1
        self.assertIn(result.returncode, (0, 1), (args, result.returncode, result.stderr.decode(errors="replace")))
        self.assertNotIn(b"AddressSanitizer", result.stderr, result.stderr.decode(errors="replace"))
        self.assertNotIn(b"runtime error:", result.stderr, result.stderr.decode(errors="replace"))
        return result

    def reject(self, raw, commands=COMMANDS):
        path = self.save(raw)
        for cmd in commands:
            with self.subTest(command=cmd):
                result = self.run_cmd(cmd, path)
                self.assertEqual(result.returncode, 1, (cmd, result.stdout, result.stderr))
                self.assertNotIn(b"AUDIT OK", result.stdout)
                self.assertEqual(result.stdout, b"", (cmd, result.stdout))

    def mutate(self, offset, fmt, value):
        raw = bytearray(self.raw)
        struct.pack_into("<" + fmt, raw, offset, value)
        return raw

    def test_01_valid_object_all_commands(self):
        for cmd in COMMANDS:
            with self.subTest(command=cmd):
                result = self.run_cmd(cmd, self.good)
                self.assertEqual(result.returncode, 0, result.stderr)
        output = self.run_cmd("sec", self.good).stdout
        self.assertEqual(output, b"\0" * 8 + b"\xc3")
        digest = self.run_cmd("digest", self.good).stdout.decode()
        self.assertIn(hashlib.sha256(output).hexdigest(), digest)
        self.assertIn(b'owner="BEAR" type=1', self.run_cmd("notes", self.good).stdout)

    def test_02_header_and_section_table_bounds(self):
        cases = [
            (40, "Q", U64_MAX - 8), (40, "Q", len(self.raw)),
            (40, "Q", 0), (58, "H", 0), (58, "H", 63),
            (60, "H", 65535), (60, "H", 0), (62, "H", 8),
            (62, "H", 65535), (52, "H", 63), (20, "I", 2),
            (6, "B", 0), (4, "B", 1), (5, "B", 2),
            (64 + 4, "I", 1),
        ]
        for off, fmt, val in cases:
            with self.subTest(offset=off, value=val):
                self.reject(self.mutate(off, fmt, val))
        self.reject(self.raw[:63])

    def test_03_file_backed_spans_do_not_wrap(self):
        for name in (".text", ".shstrtab", ".strtab", ".symtab", ".rela.text", ".note.test"):
            h, _, _ = self.headers[name]
            with self.subTest(section=name):
                raw = self.mutate(h + 24, "Q", U64_MAX - 15)
                struct.pack_into("<Q", raw, h + 32, 32)
                self.reject(raw)
                self.reject(self.mutate(h + 24, "Q", 0x4000000000))
                self.reject(self.mutate(h + 32, "Q", U64_MAX))

    def test_04_strings_are_bounded_and_linked(self):
        sh, soff, ssize = self.headers[".shstrtab"]
        st, off, size = self.headers[".strtab"]
        symh, symoff, _ = self.headers[".symtab"]
        self.reject(self.mutate(sh + 4, "I", 1))
        self.reject(self.mutate(soff + ssize - 1, "B", 65))
        self.reject(self.mutate(off + size - 1, "B", 65))
        self.reject(self.mutate(off, "B", 65))
        self.reject(self.mutate(symh + 40, "I", 1))
        self.reject(self.mutate(symh + 40, "I", 0x10004))
        self.reject(self.mutate(symoff + 48, "I", 0xffffffff))
        self.reject(self.mutate(self.headers[".text"][0], "I", ssize))
        # A NUL exists elsewhere in the file, but outside the shortened table.
        self.reject(self.mutate(st + 32, "Q", size - 1))

    def test_05_symbol_table_shape_and_indices(self):
        h, off, size = self.headers[".symtab"]
        for pos, fmt, value in (
            (h + 56, "Q", 0), (h + 56, "Q", 23), (h + 32, "Q", size - 1),
            (h + 44, "I", 4), (h + 44, "I", 0),
            (off + 48 + 6, "H", 20), (off + 48 + 6, "H", 0xffff),
            (off + 48 + 4, "B", 2), (off, "I", 1),
        ):
            with self.subTest(offset=pos, value=value):
                self.reject(self.mutate(pos, fmt, value))

    def test_06_relocation_shape_and_full_width_links(self):
        h, off, size = self.headers[".rela.text"]
        for pos, fmt, value in (
            (h + 56, "Q", 0), (h + 56, "Q", 23), (h + 32, "Q", size - 1),
            (h + 40, "I", 4), (h + 40, "I", 0x10005), (h + 44, "I", 8),
            (h + 44, "I", 0), (off + 8, "Q", (3 << 32) | 1),
            (off, "Q", U64_MAX), (off, "Q", 9), (off, "Q", 2),
        ):
            with self.subTest(offset=pos, value=value):
                self.reject(self.mutate(pos, fmt, value))
        raw, _ = elf_object(rel=True)
        path = self.save(raw)
        self.assertEqual(self.run_cmd("audit", path).returncode, 0)
        self.assertIn(b"implicit addend", self.run_cmd("relocs", path).stdout)

    def test_07_notes_lengths_padding_and_termination(self):
        h, off, size = self.headers[".note.test"]
        for pos, value in ((off, 0xffffffff), (off, 0xfffffffd),
                           (off + 4, 0xffffffff), (off + 4, 0xfffffffd)):
            with self.subTest(offset=pos, value=value):
                self.reject(self.mutate(pos, "I", value))
        self.reject(self.mutate(off + 16, "B", 65))
        self.reject(self.mutate(h + 32, "Q", 8))
        self.reject(self.mutate(h + 32, "Q", size - 1))
        trailing, _ = elf_object(note=struct.pack("<III", 0, 0, 1) + b"x")
        self.reject(trailing)
        zero, _ = elf_object(note=struct.pack("<III", 0, 0, 1))
        self.assertEqual(self.run_cmd("notes", self.save(zero)).returncode, 0)
        legacy, _ = elf_object(note=struct.pack("<III", 0xffffffff, 0, 1) + b"\0", note_type=1)
        self.reject(legacy, ("notes",))

    def test_08_nobits_is_virtual_and_policy_still_applies(self):
        raw = self.mutate(self.headers[".bss"][0] + 24, "Q", U64_MAX)
        self.assertEqual(self.run_cmd("audit", self.save(raw)).returncode, 0)
        huge, _ = elf_object(bss_size=1 << 48)
        self.assertEqual(self.run_cmd("audit", self.save(huge)).returncode, 0)
        wx, _ = elf_object(text_flags=7)
        result = self.run_cmd("audit", self.save(wx))
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"A3", result.stdout)
        not_rel = self.mutate(16, "H", 2)
        self.assertEqual(self.run_cmd("audit", self.save(not_rel)).returncode, 1)
        overlap = self.mutate(self.headers[".text"][0] + 24, "Q", self.headers[".strtab"][1])
        self.assertEqual(self.run_cmd("audit", self.save(overlap)).returncode, 1)

    def test_09_program_headers_cannot_claim_wrapped_ranges(self):
        for phoff in (U64_MAX - 8, len(self.raw) - 8):
            raw = self.mutate(32, "Q", phoff)
            struct.pack_into("<HH", raw, 54, 56, 1)
            self.reject(raw)

    def test_10_comparator_binds_flags_bss_and_empty_sizes(self):
        baseline = self.run_cmd("digest", self.good).stdout
        for raw, _ in (elf_object(bss_size=65), elf_object(text_flags=7), elf_object(text=b"")):
            path = self.save(raw)
            self.assertEqual(self.run_cmd("diff", path).returncode, 1)
            self.assertNotEqual(self.run_cmd("digest", path).stdout, baseline)
        aligned = self.mutate(self.headers[".text"][0] + 48, "Q", 8)
        path = self.save(aligned)
        self.assertEqual(self.run_cmd("diff", path).returncode, 1)
        self.assertNotEqual(self.run_cmd("digest", path).stdout, baseline)

    def test_11_long_names_cannot_collapse_to_one_comparison(self):
        a, _ = elf_object("g" * 700 + "A")
        b, _ = elf_object("g" * 700 + "B")
        pa, pb = self.save(a), self.save(b)
        self.assertEqual(self.run_cmd("diff", pa, pb).returncode, 1)
        self.assertNotEqual(self.run_cmd("digest", pa).stdout, self.run_cmd("digest", pb).stdout)
        # A symbol spelling cannot trick the comparator into dropping a GLOBAL.
        a, _ = elf_object("global bind=0 A")
        b, _ = elf_object("global bind=0 B")
        self.assertEqual(self.run_cmd("diff", self.save(a), self.save(b)).returncode, 1)

    def test_12_relocation_target_and_ambiguous_section_names(self):
        h, _, _ = self.headers[".rela.text"]
        path = self.save(self.mutate(h + 44, "I", 2))
        self.assertEqual(self.run_cmd("diff", path).returncode, 1)
        self.assertNotEqual(self.run_cmd("digest", path).stdout, self.run_cmd("digest", self.good).stdout)
        duplicate, _ = elf_object(duplicate=True)
        self.reject(duplicate, ("diff", "digest"))
        self.assertEqual(self.run_cmd("secs", self.save(duplicate)).returncode, 0)

    def test_13_deterministic_mutation_safety(self):
        rng = random.Random(203003)
        for index in range(96):
            raw = bytearray(self.raw)
            for _ in range(1 + index % 4):
                at = rng.randrange(len(raw))
                raw[at] ^= 1 << rng.randrange(8)
            self.run_cmd(COMMANDS[index % len(COMMANDS)], self.save(raw))

    def test_14_header_identity_and_referenced_locals_are_bound(self):
        baseline = self.run_cmd("digest", self.good).stdout
        for off, fmt, value in ((16, "H", 2), (18, "H", 183), (7, "B", 3),
                                (8, "B", 1), (48, "I", 1), (24, "Q", 1)):
            path = self.save(self.mutate(off, fmt, value))
            self.assertEqual(self.run_cmd("diff", path).returncode, 1)
            self.assertNotEqual(self.run_cmd("digest", path).stdout, baseline)
        _, so, _ = self.headers[".symtab"]
        _, ro, _ = self.headers[".rela.text"]
        a = bytearray(self.raw)
        struct.pack_into("<IBBHQQ", a, so + 24, 1, 2, 0, 1, 0, 1)
        struct.pack_into("<Q", a, ro + 8, (1 << 32) | 1)
        b = bytearray(a)
        struct.pack_into("<Q", b, so + 24 + 8, 1)
        self.assertEqual(self.run_cmd("diff", self.save(a), self.save(b)).returncode, 1)
        raw, headers = elf_object(rel=True)
        a = self.save(raw)
        struct.pack_into("<I", raw, headers[".rel.text"][0] + 44, 2)
        self.assertEqual(self.run_cmd("diff", a, self.save(raw)).returncode, 1)

    def assert_inspection_ok(self, path):
        for cmd in COMMANDS:
            if cmd == "audit":
                continue
            other = path if cmd == "diff" else None
            result = self.run_cmd(cmd, path, other)
            self.assertEqual(result.returncode, 0, (cmd, result.stderr))

    def test_15_etrel_loader_metadata_rejected_only_by_audit(self):
        fixtures = []
        # Every program-header table is outside the documented ET_REL policy.
        for ptype in (1, 2, 3, 4):  # PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE
            raw, _ = elf_object(phdrs=[(ptype, 0, 0, 0, 0, 0, 0, 0)])
            fixtures.append(self.save(raw))

        symbols = (bytes(24) + struct.pack("<IBBHQQ", 0, 3, 0, 1, 0, 0)
                   + struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0, 11))
        dynamic_types = (5, 6, 10, 14, 15, 16, 19,
                         0x60000001, 0x60000002, 0x6fffff00,
                         0x6ffffff6, 0x6ffffff7, 0x6ffffff8,
                         0x6ffffffd, 0x6ffffffe, 0x6fffffff)
        for typ in dynamic_types:
            raw, _ = elf_object(extra=((f".loader-{typ:x}", typ, 0, b"", 0, 0, 0, 1, 0),))
            fixtures.append(self.save(raw))
        raw, _ = elf_object(extra=((".loader-dynsym", 11, 0, symbols, len(symbols),
                                    4, 2, 8, 24),))
        fixtures.append(self.save(raw))

        loader_names = (".plt", ".plt.got", ".plt.sec", ".got", ".got.plt",
                        ".dynsym", ".dynstr", ".dynamic", ".interp", ".hash",
                        ".gnu.hash", ".gnu.version", ".gnu.version_r",
                        ".gnu.version_d", ".rel.dyn", ".rela.dyn", ".rel.plt",
                        ".rela.plt", ".relr.dyn", ".iplt", ".igot.plt",
                        ".init_array", ".fini_array", ".preinit_array", ".jcr")
        for name in loader_names:
            raw, _ = elf_object(extra=((name, 1, 0, b"", 0, 0, 0, 1, 0),))
            fixtures.append(self.save(raw))

        for path in fixtures:
            with self.subTest(fixture=path.name):
                result = self.run_cmd("audit", path)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(b"A2", result.stdout)
                self.assertNotIn(b"AUDIT OK", result.stdout)
                # Enforcement is audit policy, not an inspection parser change.
                self.assert_inspection_ok(path)

        # An ordinary unrelated PROGBITS section remains admissible.
        raw, _ = elf_object(extra=((".ordinary", 1, 0, b"\xc3", 1, 0, 0, 1, 0),))
        ordinary = self.save(raw)
        self.assertEqual(self.run_cmd("audit", ordinary).returncode, 0)
        self.assert_inspection_ok(ordinary)

    def test_16_loader_relocation_flags_and_links_are_audit_only(self):
        symbols = (bytes(24) + struct.pack("<IBBHQQ", 0, 3, 0, 1, 0, 0)
                   + struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0, 11))
        for rel in (False, True):
            raw, headers = elf_object(rel=rel)
            name = ".rel.text" if rel else ".rela.text"
            struct.pack_into("<Q", raw, headers[name][0] + 8, 2)  # SHF_ALLOC
            path = self.save(raw)
            result = self.run_cmd("audit", path)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"A2", result.stdout)
            self.assertEqual(self.run_cmd("relocs", path).returncode, 0)

        raw, headers = elf_object(extra=((".loader-dynsym", 11, 0, symbols,
                                          len(symbols), 4, 2, 8, 24),))
        # The extra section is index 8; point .rela.text's sh_link at .dynsym.
        struct.pack_into("<I", raw, headers[".rela.text"][0] + 40, 8)
        path = self.save(raw)
        result = self.run_cmd("audit", path)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"links to .dynsym", result.stdout)
        self.assertEqual(self.run_cmd("relocs", path).returncode, 0)

    def test_17_file_size_type_and_regular_symlink_controls(self):
        link = self.dir / "regular-link.o"
        link.symlink_to(self.good)
        for cmd in COMMANDS:
            with self.subTest(control=cmd):
                result = self.run_cmd(cmd, link, link if cmd == "diff" else None)
                self.assertEqual(result.returncode, 0, result.stderr)
        for cmd in ("sec", "digest", "notes"):
            self.assertEqual(self.run_cmd(cmd, link).stdout,
                             self.run_cmd(cmd, self.good).stdout)

        # Non-regular paths are rejected before open/read, including FIFOs.
        fifo = self.dir / "inspection.fifo"
        os.mkfifo(fifo)
        for cmd in COMMANDS:
            with self.subTest(nonregular=cmd):
                result = self.run_cmd(cmd, fifo)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b"")
        for cmd in COMMANDS:
            with self.subTest(device=cmd):
                result = self.run_cmd(cmd, Path("/dev/zero"))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b"")

        # 64 MiB is accepted; the first byte beyond it is rejected.
        exact = self.dir / "exact-64m.o"
        exact.write_bytes(bytes(self.raw) + bytes(64 * 1024 * 1024 - len(self.raw)))
        for cmd in ("sec", "audit", "digest", "notes", "diff"):
            other = self.good if cmd == "diff" else None
            self.assertEqual(self.run_cmd(cmd, exact, other).returncode, 0)
        self.assertEqual(self.run_cmd("sec", exact).stdout,
                         self.run_cmd("sec", self.good).stdout)
        self.assertEqual(self.run_cmd("digest", exact).stdout,
                         self.run_cmd("digest", self.good).stdout)

        too_large = self.dir / "too-large.o"
        with too_large.open("wb") as handle:
            handle.truncate(64 * 1024 * 1024 + 1)
        for cmd in COMMANDS:
            with self.subTest(toolarge=cmd):
                result = self.run_cmd(cmd, too_large)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b"")

    def test_18_cumulative_allocation_budget_covers_both_diff_inputs(self):
        first = elf_amplification(self.dir / "amplify-a.o")
        second = elf_amplification(self.dir / "amplify-b.o")
        # One snapshot is within the ceiling...
        result = subprocess.run([str(self.binary), "digest", str(first)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                env=self.env, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertNotIn(b"AddressSanitizer", result.stderr)
        self.assertNotIn(b"runtime error:", result.stderr)
        # ...but the same budget is shared by the second diff operand.
        result = subprocess.run([str(self.binary), "diff", str(first), str(second)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=self.env, timeout=60)
        self.assertEqual(result.returncode, 1, result.stderr[-2000:])
        self.assertIn(b"allocation budget exceeded", result.stderr)
        self.assertNotIn(b"AddressSanitizer", result.stderr)
        self.assertNotIn(b"runtime error:", result.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--no-sanitize", action="store_true")
    args, remaining = parser.parse_known_args()
    with tempfile.TemporaryDirectory(prefix="bearbasm-elf-harness-") as build:
        BINARY = args.binary.resolve() if args.binary else Path(build) / "elf-harness"
        if not args.binary:
            cc = shlex.split(os.environ.get("CC", "cc"))
            flags = ["-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                     "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections"]
            if not args.no_sanitize:
                flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-fno-pie", "-no-pie"]
            subprocess.run(cc + flags + [str(ROOT / "tests/campaign/elf_harness.c"), "-o", str(BINARY)], check=True)
        unittest.main(argv=[__file__] + remaining, verbosity=2)
