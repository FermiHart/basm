#!/usr/bin/env python3
"""Exec-proof v2 must bind the complete normalized ELF object, not only sections."""
import argparse
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path


def sections(data):
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        raise AssertionError("expected ELF64 little-endian")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    stride, count, strings_index = struct.unpack_from("<HHH", data, 58)
    if stride != 64 or not 1 <= count <= 128 or strings_index >= count:
        raise AssertionError("invalid section table shape")
    if shoff + count * stride > len(data):
        raise AssertionError("section table outside file")
    rows = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * stride)
            for i in range(count)]
    strings = rows[strings_index]
    if strings[4] + strings[5] > len(data):
        raise AssertionError("section names outside file")
    names = data[strings[4]:strings[4] + strings[5]]
    result = {}
    for row in rows[1:]:
        end = names.find(b"\0", row[0])
        if row[0] >= len(names) or end < 0:
            raise AssertionError("invalid section name")
        name = names[row[0]:end].decode("utf-8")
        if row[1] != 8 and row[4] + row[5] > len(data):
            raise AssertionError("section payload outside file")
        if name in result:
            raise AssertionError("duplicate section name")
        result[name] = row
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--basm", required=True, type=Path)
    args = parser.parse_args()
    basm = args.basm.resolve()
    with tempfile.TemporaryDirectory(prefix="basm-exec-proof-") as temporary:
        work = Path(temporary)
        source = work / "input.basm"
        source.write_text(
            "bits 64\n"
            "section .text\n"
            "global entry\n"
            "entry: mov rax, rbx\n"
            "ret\n"
            "section .data\n"
            "db 1,2,3\n")
        seed = work / "seed"
        seed.write_bytes(bytes(range(32)))
        obj = work / "output.o"
        subprocess.run(
            [str(basm), "--target-profile", "public", "--emit-exec-proof",
             "--sign-exec-proof", str(seed), "-f", "elf64", "-o", str(obj), str(source)],
            check=True, capture_output=True, timeout=20)
        data = obj.read_bytes()
        table = sections(data)
        if ".note.TinaProof" not in table:
            raise AssertionError("exec proof note missing")
        note_row = table[".note.TinaProof"]
        note = data[note_row[4]:note_row[4] + note_row[5]]
        if len(note) < 24:
            raise AssertionError("truncated note")
        namesz, descsz, kind = struct.unpack_from("<III", note)
        if (namesz, descsz, kind) != (12, 2320, 0x54494E41):
            raise AssertionError("exec proof is not v2 framing")
        if note[12:24] != b"TinaLinux\0\0\0" or len(note) != 24 + descsz:
            raise AssertionError("invalid note name or length")
        desc = note[24:]
        if struct.unpack_from("<II", desc) != (0x54494E50, 2):
            raise AssertionError("invalid exec proof magic/version")
        commitment = desc[2192:2224]
        if commitment == bytes(32):
            raise AssertionError("whole-object commitment is empty")
        if desc[2224:2256] == bytes(32) or desc[2256:2320] == bytes(64):
            raise AssertionError("signed exec proof lacks signer/signature")

        normalized = bytearray(data)
        normalized[note_row[4]:note_row[4] + note_row[5]] = bytes(note_row[5])
        if hashlib.sha256(normalized).digest() != commitment:
            raise AssertionError("whole-object commitment mismatch")

        shoff = struct.unpack_from("<Q", data, 40)[0]
        targets = {
            "elf-header": 0,
            "section-header": shoff + 64,
            "text": table[".text"][4],
            "symtab": table[".symtab"][4],
            "strtab": table[".strtab"][4],
        }
        if ".rela.text" in table:
            targets["relocation"] = table[".rela.text"][4]
        for label, offset in targets.items():
            changed = bytearray(normalized)
            changed[offset] ^= 1
            if hashlib.sha256(changed).digest() == commitment:
                raise AssertionError(label + " is not bound by the exec proof")
    print("PASS exec proof v2: whole-object commitment covers ELF metadata and payload")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
