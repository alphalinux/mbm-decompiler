#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Reconstruct a complete APU image from the original header and new executable content.

Usage: add_header.py <original.bin> <new_content.bin> <output.bin>

Copies the 0x40-byte APU header from the original, appends the new content,
updates the data_size field at header offset 0x2c, then computes and appends
the ROL32+add checksum.
"""

import struct
import sys

# HEADER_SIZE and HDR_DATA_SIZE_OFF mirror the APU header layout in
# src/firmware.rs; keep them in sync.
HEADER_SIZE = 0x40
HDR_DATA_SIZE_OFF = 0x2C
SECTOR_SIZE = 512


def rol32(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def compute_checksum(data):
    acc = 0
    for b in data:
        acc = rol32(acc, 1)
        acc = (acc + b) & 0xFFFFFFFF
    return acc


def main():
    if len(sys.argv) != 4:
        sys.exit(f"Usage: {sys.argv[0]} <original.bin> <new_content.bin> <output.bin>")

    orig_path, content_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]

    with open(orig_path, "rb") as f:
        header = bytearray(f.read(HEADER_SIZE))
    with open(content_path, "rb") as f:
        content = f.read()

    # Update data_size in header.
    struct.pack_into("<I", header, HDR_DATA_SIZE_OFF, len(content))

    # Assemble: header + content.
    body = header + content

    # Compute and append checksum (covers header + content).
    cksum = compute_checksum(body)
    result = body + struct.pack("<I", cksum)

    # Pad with zeros to the next 512-byte sector boundary.
    remainder = len(result) % SECTOR_SIZE
    if remainder:
        result += bytes(SECTOR_SIZE - remainder)

    with open(out_path, "wb") as f:
        f.write(result)

    print(f"Written {out_path}: {len(result)} bytes, checksum {cksum:#010x}")


if __name__ == "__main__":
    main()
