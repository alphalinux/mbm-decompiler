# mbm-decompiler

Decompiles the Marvel (AlphaServer ES47/ES80/GS1280) MBM firmware (a
VxWorks x86-32 image) into NASM source that reassembles bit-identically, so
the firmware can be patched at the source level.

## Requirements

- Rust 1.88 or later
- NASM
- Python 3
- GNU make 4.3 or later

The firmware image is not included. The annotations are keyed by
address, so they fit only MBM firmware V2.7-7 (`mbm_v2_7_7.bin`; its
sha256 is in
[overview.md](https://github.com/alphalinux/marvel-docs/blob/main/overview.md)
in marvel-docs).

## Usage

    make FIRMWARE=path/to/mbm_v2_7_7.bin check

`make check` decompiles the image to `output/firmware.nasm`, reassembles
it, compares the result byte for byte with the original, and runs
`tools/check_classification.py` over the output. `FIRMWARE` defaults to
`../GS1280/mbm_v2_7_7.bin`.

`make patched.bin` applies `patches/*.patch` (see `patches/README`) and
builds `output/firmware.bin`; `make unpatch` regenerates the unpatched
source. The other targets are listed at the top of the `Makefile`.

The decompiler can also be run directly:

    cargo run --release -- <firmware.bin> [--output DIR] [--annotations DIR] [--base-va VA] [--loose]

`--loose` drops the encoding hints for readable output that no longer
reassembles bit-identically.

`--base-va 0x03fa0000` disassembles the CMM3 firmware (`CMM3_V2_7_5.BIN`),
also a VxWorks x86 image. The annotations do not cover it.

## Annotations

`annotations/` holds what the image's symbol table does not say. All but
`bit16_entries.json` map hex address strings to entries:

- `labels.json`: names for addresses the symbol table does not name
- `functions.json`: a function's name override and description (none
  yet)
- `comments.json`: comments attached to addresses
- `constants.json`: what the constant in the instruction at an address is,
  such as a device register or a value written to one; emitted in the
  comment after the instruction bytes
- `bit16_entries.json`: a list of entry points of 16-bit code

## Documentation

What the firmware does, the SM protocol it serves, and why each patch
exists are in [marvel-docs](https://github.com/alphalinux/marvel-docs):
start with `mbm-pmus.md` for the patches and `sm-protocol.md` for the
protocol.

## License

GPL-3.0-or-later; see `COPYING`.
