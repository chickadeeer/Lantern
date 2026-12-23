#!/usr/bin/env python3
"""Combine thin 64-bit Mach-O binaries into one universal (fat) Mach-O."""
import struct
import sys

FAT_MAGIC = 0xCAFEBABE
CPU_TYPE_ARM64 = 0x0100000C
MH_MAGIC_64 = 0xFEEDFACF
ALIGN_BYTES = 0x4000  # 2^14, the page size alignment used by Apple tools


def read_arch(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 32:
        raise SystemExit(f"{path}: too small to be a Mach-O")
    magic, cputype, cpusubtype = struct.unpack_from("<IIi", data, 0)
    if magic != MH_MAGIC_64:
        raise SystemExit(f"{path}: not a thin 64-bit little-endian Mach-O")
    if cputype != CPU_TYPE_ARM64:
        raise SystemExit(f"{path}: not arm64 (cputype {cputype:#x})")
    return data, cputype, cpusubtype & 0x00FFFFFF


def main(argv):
    if len(argv) < 4 or argv[1] != "-o":
        print("usage: fat_macho.py -o <out> <thin-macho> <thin-macho> [...]", file=sys.stderr)
        return 2
    out_path = argv[2]
    inputs = argv[3:]
    slices = []
    for path in inputs:
        data, cputype, subtype = read_arch(path)
        slices.append((cputype, subtype, data, path))
    slices.sort(key=lambda s: (s[0], s[1]))

    n = len(slices)
    header_size = 8 + 20 * n
    offset = (header_size + ALIGN_BYTES - 1) & ~(ALIGN_BYTES - 1)
    entries = []
    blobs = []
    for cputype, subtype, data, _path in slices:
        entries.append(struct.pack(">IIIII", cputype, subtype, offset, len(data), 14))
        blobs.append((offset, data))
        offset += (len(data) + ALIGN_BYTES - 1) & ~(ALIGN_BYTES - 1)

    out = bytearray()
    out += struct.pack(">II", FAT_MAGIC, n)
    out += b"".join(entries)
    for slice_offset, data in blobs:
        out += b"\x00" * (slice_offset - len(out))
        out += data
    with open(out_path, "wb") as f:
        f.write(out)
    import os
    os.chmod(out_path, 0o755)
    names = ", ".join("arm64e" if s[1] == 2 else "arm64" for s in slices)
    print(f"wrote {out_path}: {n} slices ({names}), {len(out)} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
