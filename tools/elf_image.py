#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 F E R M I ∞ H A R T <contact@fermihart.com>
# SPDX-License-Identifier: BSD-3-Clause
"""Bounded independent ELF64 image reader for post-link verification."""
from __future__ import annotations

import hashlib
import struct
from typing import Any

MAX_IMAGE = 64 * 1024 * 1024
MAX_MEMORY = 1024**3
MAX_SECTIONS = 4096
MAX_SEGMENTS = 1024
MAX_SYMBOLS = 65536
MAX_NAME = 256

PT_LOAD = 1
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
SHT_SYMTAB = 2
SHT_NOBITS = 8
SHT_DYNSYM = 11
SHN_UNDEF = 0
SHN_LORESERVE = 0xFF00
SHN_ABS = 0xFFF1
STT_FUNC = 2


class ELFImageError(ValueError):
    """The ELF image is malformed or outside the declared subset."""


def _c_string(data: bytes, offset: int, limit: int) -> str:
    if offset < 0 or offset >= limit:
        raise ELFImageError("string offset outside table")
    end = data.find(b"\x00", offset, limit)
    if end < 0:
        raise ELFImageError("unterminated string")
    raw = data[offset:end]
    if len(raw) > MAX_NAME:
        raise ELFImageError("string exceeds name limit")
    try:
        return raw.decode("utf-8")
    except UnicodeError as exc:
        raise ELFImageError("invalid string encoding") from exc


class ELFImage:
    """Read-only ELF64 little-endian x86-64 image parser."""

    def __init__(self, data: bytes, source: str = "<memory>"):
        if len(data) > MAX_IMAGE:
            raise ELFImageError("image exceeds size limit")
        self.data = data
        self.source = source
        self.size = len(data)
        self.sha256 = hashlib.sha256(data).hexdigest()
        self.segments: list[dict[str, Any]] = []
        self.sections: list[dict[str, Any]] = []
        self.symbols: list[dict[str, Any]] = []
        self.dynamic = False
        self.interpreter = None
        self._parse()

    def _span(self, offset: int, size: int, label: str) -> None:
        if offset < 0 or size < 0 or offset > len(self.data) \
                or size > len(self.data) - offset:
            raise ELFImageError(label + " outside file")

    def _parse(self) -> None:
        if len(self.data) < 64 or self.data[:4] != b"\x7fELF":
            raise ELFImageError("not an ELF64 image")
        if self.data[4] != 2 or self.data[5] != 1 or self.data[6] != 1:
            raise ELFImageError("only little-endian ELF64 version 1 is supported")
        header = struct.unpack_from("<16sHHIQQQIHHHHHH", self.data, 0)
        (_, self.elf_type, machine, version, self.entry, phoff, shoff,
         flags, ehsize, phentsize, phnum, shentsize, shnum,
         shstrndx) = header
        if machine != 62 or version != 1:
            raise ELFImageError("only x86-64 ELF images are supported")
        if self.elf_type not in (2, 3):
            raise ELFImageError("only ET_EXEC and ET_DYN images are supported")
        if ehsize != 64 or phentsize != 56 or shentsize != 64:
            raise ELFImageError("unexpected ELF header sizes")
        if phnum == 0xFFFF or shnum == 0xFFFF or shstrndx == 0xFFFF:
            raise ELFImageError("extended ELF numbering is not supported")
        if phnum > MAX_SEGMENTS or shnum > MAX_SECTIONS:
            raise ELFImageError("too many ELF headers")
        if phnum and phoff == 0:
            raise ELFImageError("program headers are missing")
        if shnum and shoff == 0:
            raise ELFImageError("section headers are missing")
        if phnum:
            self._span(phoff, phnum * 56, "program headers")
        if shnum:
            self._span(shoff, shnum * 64, "section headers")
        if shnum and shstrndx >= shnum:
            raise ELFImageError("section name table index is invalid")

        for index in range(phnum):
            values = struct.unpack_from("<IIQQQQQQ", self.data, phoff + index * 56)
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = values
            segment = {
                "index": index,
                "type": p_type,
                "flags": p_flags,
                "offset": p_offset,
                "vaddr": p_vaddr,
                "paddr": p_paddr,
                "filesz": p_filesz,
                "memsz": p_memsz,
                "align": p_align,
                "permissions": ""
                             + ("R" if p_flags & 4 else "")
                             + ("W" if p_flags & 2 else "")
                             + ("X" if p_flags & 1 else ""),
            }
            if p_type == PT_LOAD:
                self._span(p_offset, p_filesz, "load segment")
                if p_filesz > p_memsz:
                    raise ELFImageError("load segment file size exceeds memory size")
                if p_memsz > MAX_MEMORY or p_vaddr + p_memsz > 1 << 63:
                    raise ELFImageError("load segment memory range is excessive")
                if p_align > 1:
                    if p_align & (p_align - 1):
                        raise ELFImageError("load segment alignment is not a power of two")
                    if p_vaddr % p_align != p_offset % p_align:
                        raise ELFImageError("load segment alignment is inconsistent")
                if p_flags & 3 == 3:
                    raise ELFImageError("writable executable load segment")
            elif p_type == PT_INTERP:
                self._span(p_offset, p_filesz, "interpreter")
                if p_filesz == 0 or p_filesz > 4096:
                    raise ELFImageError("invalid interpreter path")
                raw = self.data[p_offset:p_offset + p_filesz]
                if not raw.endswith(b"\x00"):
                    raise ELFImageError("unterminated interpreter path")
                self.interpreter = raw[:-1].decode("utf-8", "replace")
                self.dynamic = True
            elif p_type == PT_GNU_STACK:
                if p_flags & 1:
                    raise ELFImageError("executable stack")
            self.segments.append(segment)

        loads = [segment for segment in self.segments if segment["type"] == PT_LOAD]
        if not loads:
            raise ELFImageError("image has no loadable segment")
        stacks = [segment for segment in self.segments if segment["type"] == PT_GNU_STACK]
        if len(stacks) != 1:
            raise ELFImageError("image must declare exactly one non-executable stack")
        if self.elf_type == 2 and self.entry == 0:
            raise ELFImageError("ET_EXEC entry point is zero")
        if self.entry:
            if not self._entry_backed(self.entry):
                raise ELFImageError("entry point is not in an executable file-backed segment")

        if shnum:
            self._parse_sections(shoff, shnum, shstrndx)
        self._validate_layout(phoff, phnum, shoff, shnum)

    def _validate_layout(self, phoff: int, phnum: int,
                         shoff: int, shnum: int) -> None:
        """Reject hidden non-zero bytes outside all declared file ranges."""
        ranges = [(0, 64)]
        if phnum:
            ranges.append((phoff, phoff + phnum * 56))
        if shnum:
            ranges.append((shoff, shoff + shnum * 64))
        for segment in self.segments:
            if segment["filesz"]:
                ranges.append((segment["offset"],
                               segment["offset"] + segment["filesz"]))
        for section in self.sections:
            if section["type"] != SHT_NOBITS and section["size"]:
                ranges.append((section["offset"],
                               section["offset"] + section["size"]))
        ranges.sort()
        merged = []
        for start, end in ranges:
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        cursor = 0
        for start, end in merged:
            if start > cursor and any(self.data[cursor:start]):
                raise ELFImageError("non-zero bytes outside declared ELF ranges")
            cursor = max(cursor, end)
        if cursor < len(self.data):
            trailing = self.data[cursor:]
            if len(trailing) > 4096 or any(trailing):
                raise ELFImageError("trailing data outside declared ELF ranges")

    def _entry_backed(self, address: int) -> bool:
        for segment in self.segments:
            if segment["type"] != PT_LOAD or not segment["flags"] & 1:
                continue
            start = segment["vaddr"]
            if start <= address < start + segment["filesz"]:
                return True
        return False

    def _parse_sections(self, shoff: int, shnum: int, shstrndx: int) -> None:
        for index in range(shnum):
            values = struct.unpack_from("<IIQQQQIIQQ", self.data,
                                        shoff + index * 64)
            section = {
                "index": index,
                "name_offset": values[0],
                "type": values[1],
                "flags": values[2],
                "addr": values[3],
                "offset": values[4],
                "size": values[5],
                "link": values[6],
                "info": values[7],
                "align": values[8],
                "entsize": values[9],
                "name": "",
            }
            if section["type"] != SHT_NOBITS:
                self._span(section["offset"], section["size"], "section")
            self.sections.append(section)
        names = self.sections[shstrndx]
        if names["type"] == SHT_NOBITS:
            raise ELFImageError("section name table has no file bytes")
        name_data = self.data[names["offset"]:names["offset"] + names["size"]]
        for section in self.sections:
            section["name"] = _c_string(name_data, section["name_offset"],
                                         len(name_data))
        for section in self.sections:
            if section["type"] not in (SHT_SYMTAB, SHT_DYNSYM):
                continue
            if section["entsize"] != 24 or section["size"] % 24:
                raise ELFImageError("invalid symbol table entry size")
            count = section["size"] // 24
            if count > MAX_SYMBOLS:
                raise ELFImageError("too many symbols")
            if section["link"] >= shnum:
                raise ELFImageError("symbol string table link is invalid")
            strings = self.sections[section["link"]]
            if strings["type"] == SHT_NOBITS:
                raise ELFImageError("symbol string table has no file bytes")
            string_data = self.data[strings["offset"]:strings["offset"] + strings["size"]]
            for index in range(count):
                offset = section["offset"] + index * 24
                st_name, st_info, st_other, st_shndx, st_value, st_size = \
                    struct.unpack_from("<IBBHQQ", self.data, offset)
                if st_name >= len(string_data):
                    raise ELFImageError("symbol name outside string table")
                name = _c_string(string_data, st_name, len(string_data))
                kind = st_info & 0x0F
                binding = st_info >> 4
                if st_shndx >= shnum and st_shndx < SHN_LORESERVE:
                    raise ELFImageError("symbol section index is invalid")
                if st_shndx not in (SHN_UNDEF, SHN_ABS) \
                        and st_shndx < SHN_LORESERVE:
                    target = self.sections[st_shndx]
                    if target["type"] != SHT_NOBITS and st_size \
                            and (st_value < target["addr"]
                                 or st_value + st_size > target["addr"] + target["size"]):
                        raise ELFImageError("symbol extent leaves its section")
                self.symbols.append({
                    "name": name,
                    "binding": binding,
                    "kind": kind,
                    "visibility": st_other & 3,
                    "section": st_shndx,
                    "value": st_value,
                    "size": st_size,
                })

    def vaddr_to_offset(self, address: int, size: int = 1,
                        executable: bool = False) -> int:
        if size < 0:
            raise ELFImageError("negative virtual range")
        for segment in self.segments:
            if segment["type"] != PT_LOAD:
                continue
            if executable and not segment["flags"] & 1:
                continue
            start = segment["vaddr"]
            if start <= address and address + size <= start + segment["filesz"]:
                return segment["offset"] + (address - start)
        raise ELFImageError("virtual range is not file-backed")

    def function(self, name: str) -> dict[str, Any]:
        matches = [symbol for symbol in self.symbols
                   if symbol["name"] == name and symbol["kind"] == STT_FUNC
                   and symbol["section"] != SHN_UNDEF]
        if len(matches) != 1:
            raise ELFImageError("function symbol is not uniquely defined")
        symbol = matches[0]
        if symbol["binding"] not in (1, 2):
            raise ELFImageError("function symbol is not global")
        if symbol["size"] == 0 or symbol["size"] > 4096:
            raise ELFImageError("function size is outside the supported bound")
        symbol = dict(symbol)
        symbol["file_offset"] = self.vaddr_to_offset(
            symbol["value"], symbol["size"], executable=True)
        return symbol

    def summary(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "bytes": self.size,
            "type": "ET_EXEC" if self.elf_type == 2 else "ET_DYN",
            "machine": "x86-64",
            "entry": self.entry,
            "segments": len(self.segments),
            "load_segments": sum(1 for s in self.segments if s["type"] == PT_LOAD),
            "sections": len(self.sections),
            "symbols": len(self.symbols),
            "dynamic": self.dynamic,
            "interpreter": self.interpreter,
            "permissions": [
                {"index": s["index"], "flags": s["permissions"]}
                for s in self.segments if s["type"] == PT_LOAD
            ],
        }


def parse_image(data: bytes, source: str = "<memory>") -> ELFImage:
    return ELFImage(data, source)


def read_image(path) -> ELFImage:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ELFImageError("cannot read image") from exc
    return ELFImage(data, str(path))