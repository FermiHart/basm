#!/usr/bin/env python3
"""Focused security regressions for the x86 encoder's compatibility modes.

Covers control-transfer operand signatures, scalar width validation, and
resolved displacement bounds in BITS 16/32/64. Valid cases pin the existing
output bytes; invalid cases must fail with a controlled diagnostic and leave
an existing output untouched. Never executes assembled code.
"""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

SENTINEL = b"encoder-security-existing-output\n"


def elf_sections(path):
    data = path.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        raise AssertionError("assembler did not publish ELF64 little-endian")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    off, stride, count, names_index = header[6], header[11], header[12], header[13]
    if stride != 64 or count > 128 or names_index >= count or off + count * stride > len(data):
        raise AssertionError("invalid section-header bounds")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, off + i * stride) for i in range(count)]
    table = sections[names_index]
    names = data[table[4]:table[4] + table[5]]
    result = {}
    for sec in sections:
        end = names.find(b"\0", sec[0])
        if end < 0:
            raise AssertionError("invalid section name")
        name = names[sec[0]:end].decode("ascii", "strict")
        result[name] = {"type": sec[1], "bytes": b"" if sec[1] == 8 else data[sec[4]:sec[4] + sec[5]]}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--basm", type=Path, required=True, help="compatibility assembler")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--filter", default="")
    args = parser.parse_args()
    binary = args.basm.resolve()
    results = []

    with tempfile.TemporaryDirectory(prefix="basm-encoder-modes-") as tmp:
        work = Path(tmp)

        def run(name, bits, text, expected=None, fmt="bin", elf_check=None):
            if args.filter and args.filter not in name:
                return
            source = work / (name + ".basm")
            output = work / (name + ".out")
            source.write_text("bits %d\n%s" % (bits, text))
            output.write_bytes(SENTINEL)
            proc = subprocess.run([str(binary), "-f", fmt, "-o", str(output), str(source)],
                                  capture_output=True, timeout=20)
            diagnostic = proc.stderr.decode("utf-8", "replace")
            try:
                assert not any(marker in diagnostic for marker in
                               ("AddressSanitizer", "LeakSanitizer", "runtime error:")), \
                    "sanitizer diagnostic"
                if expected is None and elf_check is None:
                    assert proc.returncode == 1, "invalid input did not return a controlled error"
                    assert output.read_bytes() == SENTINEL, "rejection modified existing output"
                    assert diagnostic, "rejection had no diagnostic"
                else:
                    assert proc.returncode == 0, "valid source refused: " + diagnostic[:300]
                    if elf_check:
                        elf_check(output)
                    else:
                        assert output.read_bytes() == expected, \
                            "wrong bytes: got %s expected %s" % (output.read_bytes().hex(), expected.hex())
                status = "PASS"
            except (AssertionError, OSError, subprocess.TimeoutExpired) as exc:
                status = "FAIL"
                print(json.dumps({"name": name, "status": status, "reason": str(exc),
                                  "rc": proc.returncode, "stderr": diagnostic[:500]}), flush=True)
            results.append({"name": name, "status": status})

        def bad(name, bits, text, fmt="bin"):
            run(name, bits, text, None, fmt)

        def ok(name, bits, text, expected, fmt="bin", elf_check=None):
            run(name, bits, text, bytes.fromhex(expected) if expected is not None else None,
                fmt, elf_check)

        # #2: fail-closed control-transfer signatures.
        for bits in (16, 32, 64):
            for op in ("call", "jmp", "jz", "loop"):
                bad("control_missing_%s_%d" % (op, bits), bits, "section .text\n%s\n" % op)
        for name, text in (
            ("call_extra", "foo: ret\ncall foo bar\n"),
            ("call_comma", "foo: ret\ncall foo, foo\n"),
            ("call_macro_comma", "%define T foo, bar\nfoo: ret\ncall T\n"),
            ("call_macro_space", "%define T foo bar\nfoo: ret\ncall T\n"),
            ("jmp_extra", "foo: ret\njmp foo bar\n"),
            ("jmp_comma", "foo: ret\njmp foo, foo\n"),
            ("jmp_macro_comma", "%define T foo, bar\nfoo: ret\njmp T\n"),
            ("jmp_macro_space", "%define T foo bar\nfoo: ret\njmp T\n"),
            ("jmp_memory_trailing", "jmp [rax] junk\n"),
            ("jmp_memory_comma", "jmp [rax], rbx\n"),
            ("jcc_extra", "foo: ret\njz foo bar\n"),
            ("jcc_macro_space", "%define T foo bar\nfoo: ret\njz T\n"),
            ("loop_extra", "foo: ret\nloop foo bar\n"),
            ("loop_macro_space", "%define T foo bar\nfoo: ret\nloop T\n"),
        ):
            bad("control_%s_64" % name, 64, "section .text\n" + text)
        ok("control_valid_64", 64,
           "section .text\nfoo: ret\njmp short foo\njmp near foo\njz short foo\njz near foo\n"
           "call rax\njmp rax\njmp [rax]\nloop foo\n",
           "c3ebfde9f8ffffff74f60f84f0ffffffffd0ffe0ff20e2e8")
        for name, bits, text, expected in (
            ("far16_word", 16, "jmp 8:0x1234\n", "ea34120800"),
            ("far16_dword", 16, "jmp dword 8:0x12345678\n", "66ea785634120800"),
            ("far32_dword", 32, "jmp dword 8:0x12345678\n", "ea785634120800"),
            ("far32_word", 32, "jmp word 8:0x1234\n", "66ea34120800"),
            ("far32_expression", 32, "jmp dword 8:1+2+3\n", "ea060000000800"),
        ):
            ok("control_" + name, bits, "section .text\n" + text, expected)
        # The old joiner silently dropped whole trailing tokens once the
        # fixed buffer filled, accepting a different offset. Keep this source
        # as a regression for fail-closed overlong-expression handling.
        term = "+" + "(" * 40 + "1" + ")" * 40
        overlong = "8:1" + (" " + term) * 4
        bad("control_far_overlong", 32, "section .text\njmp dword " + overlong + "\n")
        bad("control_far_comma", 32, "section .text\njmp dword 8:1, 9:2\n")
        bad("control_far_missing_offset", 32, "section .text\njmp dword 8:\n")

        # #7: legal scalar widths, including width-correct prefixes/opcodes.
        for bits in (16, 32):
            for name, text in (
                ("inc_r8", "inc r8d\n"), ("inc_rax", "inc rax\n"),
                ("inc_spl", "inc spl\n"), ("mul_r8", "mul r8d\n"),
                ("mul_rax", "mul rax\n"), ("mul_spl", "mul spl\n"),
                ("imul_r8", "imul r8d,r9d\n"), ("imul_rax", "imul rax,rbx\n"),
                ("lea_r8", "lea r8d,[ebx]\n"), ("lea_rax", "lea rax,[ebx]\n"),
                ("movsxd_64", "movsxd rax,ecx\n"),
                ("movsxd_32", "movsxd eax,ecx\n"),
                ("inc_qword_mem", "inc qword [eax]\n"),
            ):
                bad("scalar_%s_%d" % (name, bits), bits, "section .text\n" + text)
        for name, text in (
            ("imul_byte", "imul al,bl\n"), ("imul_mixed_word", "imul eax,ax\n"),
            ("imul_mixed_dword", "imul rax,eax\n"), ("lea_byte", "lea al,[rbx]\n"),
            ("lea_extra", "lea rax,[rbx] junk\n"),
            ("movsxd_dest32", "movsxd eax,ecx\n"),
            ("movsxd_source16", "movsxd rax,ax\n"),
            ("movsxd_source64", "movsxd rax,r8\n"),
            ("movsxd_extra", "movsxd rax,ecx,rdx\n"),
            ("inc_extra", "inc byte [rax] junk\n"),
            ("group3_extra", "mul al,cl\n"),
        ):
            bad("scalar_%s_64" % name, 64, "section .text\n" + text)
        for bits, rows in (
            (16, (
                ("inc ax", "40"), ("inc eax", "6640"),
                ("dec ax", "48"), ("dec eax", "6648"),
                ("mul ax", "f7e0"), ("mul eax", "66f7e0"), ("mul al", "f6e0"),
                ("neg ax", "f7d8"), ("neg eax", "66f7d8"),
                ("imul ax,bx", "0fafc3"), ("imul eax,ebx", "660fafc3"),
                ("imul ax,0x1234", "69c03412"),
                ("imul eax,0x1234", "6669c034120000"),
                ("inc byte [0x1234]", "fe063412"),
                ("inc word [0x1234]", "ff063412"),
                ("dec dword [0x1234]", "66ff0e3412"),
            )),
            (32, (
                ("inc eax", "40"), ("inc ax", "6640"),
                ("dec eax", "48"), ("dec ax", "6648"),
                ("mul eax", "f7e0"), ("mul ax", "66f7e0"), ("mul al", "f6e0"),
                ("neg eax", "f7d8"), ("neg ax", "66f7d8"),
                ("imul eax,ebx", "0fafc3"), ("imul ax,bx", "660fafc3"),
                ("imul eax,0x1234", "69c034120000"),
                ("imul ax,0x1234", "6669c03412"),
                ("lea eax,[0x12345678]", "8d0578563412"),
                ("lea ax,[0x12345678]", "668d0578563412"),
                ("inc byte [0x12345678]", "fe0578563412"),
                ("inc word [0x12345678]", "66ff0578563412"),
                ("dec dword [0x12345678]", "ff0d78563412"),
            )),
            (64, (
                ("inc ax", "66ffc0"), ("dec r8w", "6641ffc8"),
                ("inc spl", "40fec4"), ("mul al", "f6e0"),
                ("div bx", "66f7f3"), ("neg dl", "f6da"),
                ("imul ax,bx", "660fafc3"), ("imul eax,ebx", "0fafc3"),
                ("imul rax,rbx", "480fafc3"), ("imul r8w,r9w", "66450fafc1"),
                ("imul ax,0x1234", "6669c03412"),
                ("lea ax,[rbx]", "668d03"),
                ("lea r8d,[r9+rcx*4+8]", "458d448908"),
                ("movsxd rax,ecx", "4863c1"),
                ("movsxd r8,r9d", "4d63c1"),
                ("inc byte [rbx]", "fe03"),
                ("dec word [rbx]", "66ff0b"),
                ("inc dword [rbx]", "ff03"),
                ("dec qword [rbx]", "48ff0b"),
            )),
        ):
            for i, (instruction, expected) in enumerate(rows):
                ok("scalar_valid_%d_%02d" % (bits, i), bits,
                   "section .text\n" + instruction + "\n", expected)

        # #10: resolved displacement ranges, including A1/A2 shortcuts.
        for bits, names in (
            (16, (("disp16_over", "mov al,[0x10000]\n"),
                  ("disp16_below", "mov al,[-32769]\n"))),
            (32, (("a1_over", "mov eax,[0x100000000]\n"),
                  ("a2_over", "mov [0x100000000],al\n"),
                  ("base_over", "mov eax,[ebx+0x100000000]\n"),
                  ("base_below", "mov eax,[ebx-0x80000001]\n"),
                  ("rip_over", "mov eax,[rel foo+0x100000000]\nfoo: ret\n"),
                  ("rip_host_overflow", "mov eax,[rel foo+0x7fffffffffffffff]\nfoo: ret\n"))),
            (64, (("absolute_over", "mov eax,[0x100000000]\n"),
                  ("absolute_u32", "mov eax,[0xffffffff]\n"),
                  ("base_over", "mov eax,[rbx+0x100000000]\n"),
                  ("base_u32", "mov eax,[rbx+0xffffffff]\n"),
                  ("base_below", "mov eax,[rbx-0x80000001]\n"),
                  ("addr32_over", "mov eax,[eax+0x100000000]\n"),
                  ("addr32_below", "mov eax,[eax-0x80000001]\n"),
                  ("rip_over", "mov eax,[rel foo+0x100000000]\nfoo: ret\n"),
                  ("rip_host_overflow", "mov eax,[rel foo+0x7fffffffffffffff]\nfoo: ret\n"))),
        ):
            for name, text in names:
                bad("disp_%s_%d" % (name, bits), bits, "section .text\n" + text)
        for name, bits, text, expected in (
            ("disp16_u16", 16, "mov al,[0xffff]\n", "8a06ffff"),
            ("disp16_s16", 16, "mov al,[-32768]\n", "8a060080"),
            ("disp16_minus1", 16, "mov al,[-1]\n", "8a06ffff"),
            ("a1_u32", 32, "mov eax,[0xffffffff]\n", "a1ffffffff"),
            ("a2_u32", 32, "mov [0xffffffff],al\n", "a2ffffffff"),
            ("a1_max", 32, "mov eax,[0x7fffffff]\n", "a1ffffff7f"),
            ("base_max", 32, "mov eax,[ebx+0x7fffffff]\n", "678b83ffffff7f"),
            ("base_min", 32, "mov eax,[ebx-0x80000000]\n", "678b8300000080"),
            ("base_max", 64, "mov eax,[rbx+0x7fffffff]\n", "8b83ffffff7f"),
            ("base_min", 64, "mov eax,[rbx-0x80000000]\n", "8b8300000080"),
            ("addr32_u32", 64, "mov eax,[eax+0xffffffff]\n", "678b80ffffffff"),
            ("addr32_u31", 64, "mov eax,[eax+0x80000000]\n", "678b8000000080"),
            ("absolute_max", 64, "mov eax,[0x7fffffff]\n", "8b0425ffffff7f"),
            ("rip_max", 64, "mov eax,[rel foo+0x7fffffff]\nfoo: ret\n", "8b05ffffff7fc3"),
            ("rip_min", 64, "mov eax,[rel foo-0x80000000]\nfoo: ret\n", "8b0500000080c3"),
        ):
            ok("disp_%s_%d" % (name, bits), bits, "section .text\n" + text, expected)

        def check_a1_a2_relocations(output):
            sections = elf_sections(output)
            assert sections[".text"]["bytes"] == b"\xa1" + b"\0" * 4 + b"\xa2" + b"\0" * 8, \
                "A1/A2 did not use relocatable displacement fields"
            rela = sections[".rela.text"]["bytes"]
            assert len(rela) == 48, "expected two RELA entries"
            entries = [struct.unpack_from("<QQq", rela, i) for i in range(0, len(rela), 24)]
            assert sorted(entry[0] for entry in entries) == [1, 6], "wrong relocation offsets"
            assert all((entry[1] & 0xffffffff) == 10 for entry in entries), "wrong relocation type"

        ok("disp_a1_a2_elf_relocations", 32,
           "section .text\nmov eax,[target]\nmov [target],al\ntarget: dd 0\n",
           None, fmt="elf64", elf_check=check_a1_a2_relocations)

    failed = sum(item["status"] == "FAIL" for item in results)
    summary = {"schema": "BASM-ENCODER-MODES-v1", "binary": str(binary),
               "cases": len(results), "passed": len(results) - failed, "failed": failed,
               "results": results}
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, indent=2) + "\n")
    print("%s encoder modes: %d/%d cases" % ("FAIL" if failed else "PASS",
                                             len(results) - failed, len(results)))
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())