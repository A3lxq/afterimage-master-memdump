#!/usr/bin/env python3
"""
Independent verifier for afterimage-master-memdump's memdump.core.

Deliberately does NOT import generate_artifacts.py or core_writer.py
-- this re-parses the ELF (ET_CORE) file from scratch using only the
Python standard library (struct), reading the program header table
exactly the way `readelf -l` / `pyelftools` would, then scans the
real captured memory bytes of every PT_LOAD segment for plain flags
and brute-forces single-byte XOR for the obfuscated ones. Never
trusts the generator's own notion of where it put anything.

Usage:
  python3 verify_artifacts.py <path to memdump.core>
Prints a JSON object {"1": "HLC{...}", ..., "10": "HLC{...}"} with
whichever flags it could recover (dict keys reflect discovery order,
not a specific memory region).
"""
import json
import os
import re
import struct
import sys

FLAG_PREFIX_B = os.environ.get("FLAG_PREFIX", "HLC").encode()
FLAG_RE = re.compile(re.escape(FLAG_PREFIX_B) + rb"\{[0-9a-f]{10}\}")
PT_LOAD = 1


def parse_core_segments(path: str) -> list[bytes]:
    with open(path, "rb") as fh:
        data = fh.read()

    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")

    (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
     e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
     e_shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)

    segments = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        (p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz,
         p_align) = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type != PT_LOAD:
            continue
        segments.append(data[p_offset:p_offset + p_filesz])
    return segments


def extract_plain_flags(blob: bytes) -> list[str]:
    return [m.group().decode() for m in FLAG_RE.finditer(blob)]


def brute_force_xor_flags(blob: bytes) -> list[str]:
    found = []
    for key in range(1, 256):  # skip key 0 (that's just the plain scan)
        x = bytes(b ^ key for b in blob)
        for m in FLAG_RE.finditer(x):
            found.append(m.group().decode())
    return found


def main(path: str) -> None:
    segments = parse_core_segments(path)

    plain_flags: list[str] = []
    xor_flags: list[str] = []
    for seg in segments:
        plain_flags.extend(extract_plain_flags(seg))
        xor_flags.extend(brute_force_xor_flags(seg))

    def dedup(seq):
        seen = set()
        out = []
        for item in seq:
            if item not in seen:
                seen.add(item)
                out.append(item)
        return out

    all_flags = dedup(plain_flags) + dedup(xor_flags)
    result = {str(i + 1): flag for i, flag in enumerate(all_flags[:10])}
    print(json.dumps(result))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: verify_artifacts.py <memdump.core>", file=sys.stderr)
        sys.exit(1)
    main(sys.argv[1])
