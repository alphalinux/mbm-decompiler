// SPDX-License-Identifier: GPL-3.0-or-later
//! Firmware image loading and address translation.

use anyhow::{Context, Result, bail};
use iced_x86::Instruction;
use std::collections::BTreeSet;
use std::path::Path;

use crate::x86::decode_insn_bits;

/// VA of the first content byte of an MBM image. The loader maps file byte
/// `f` to VA `f + 0x1070b8`, so the header occupies 0x1070b8..0x1070f8 and the
/// content starts at 0x1070b8 + HEADER_SIZE.
pub const MBM_BASE_VA: u32 = 0x1070f8;

/// Firmware header is 0x40 bytes; executable content follows immediately.
pub const HEADER_SIZE: usize = 0x40;

/// Offset within the firmware header where data_size (u32 LE) is stored.
const HDR_DATA_SIZE_OFF: usize = 0x2c;

pub struct Firmware {
    /// Executable content only (file[HEADER_SIZE..HEADER_SIZE+data_size]).
    pub content: Vec<u8>,
    /// VA of the first byte of content.
    pub base_va: u32,
}

impl Firmware {
    pub fn load(path: &Path, base_va: u32) -> Result<Self> {
        let raw =
            std::fs::read(path).with_context(|| format!("Failed to read {}", path.display()))?;

        if raw.len() < HEADER_SIZE {
            bail!("File too small to be a firmware image");
        }

        let data_size = read_u32_le(&raw, HDR_DATA_SIZE_OFF);
        if base_va.checked_add(data_size).is_none() {
            bail!("Content of {data_size:#x} bytes at {base_va:#x} does not fit below 4 GiB");
        }
        let content_end = HEADER_SIZE + data_size as usize;
        if content_end > raw.len() {
            bail!(
                "Firmware header claims data_size={:#x} but file is only {:#x} bytes",
                data_size,
                raw.len()
            );
        }

        let content = raw[HEADER_SIZE..content_end].to_vec();
        Ok(Self { content, base_va })
    }

    /// Convert a virtual address to a byte offset within `content`.
    pub fn va_to_offset(&self, va: u32) -> Option<usize> {
        let offset = va.checked_sub(self.base_va)? as usize;
        (offset < self.content.len()).then_some(offset)
    }

    /// Convert a byte offset within `content` to a virtual address.
    pub fn offset_to_va(&self, offset: usize) -> u32 {
        self.base_va + offset as u32
    }

    /// True if `va` is within the executable content range.
    pub fn contains_va(&self, va: u32) -> bool {
        self.va_to_offset(va).is_some()
    }

    /// Decode the `bits`-bit instruction at content offset `off`. None if
    /// `off` is past the end or the bytes are not a valid instruction.
    pub fn decode(&self, off: usize, bits: u32) -> Option<Instruction> {
        let insn = decode_insn_bits(self.content.get(off..)?, self.offset_to_va(off), bits);
        (!insn.is_invalid()).then_some(insn)
    }

    /// `decode` at the width `bits_for` gives `off`.
    pub fn decode_at(&self, off: usize, bit16_offsets: &BTreeSet<usize>) -> Option<Instruction> {
        self.decode(off, bits_for(off, bit16_offsets))
    }
}

/// Decode width for the instruction at content offset `off`: 16 if `off`
/// is in `bit16_offsets`, otherwise 32.
pub fn bits_for(off: usize, bit16_offsets: &BTreeSet<usize>) -> u32 {
    if bit16_offsets.contains(&off) { 16 } else { 32 }
}

/// True for the bytes the string heuristics treat as C-string text:
/// printable ASCII, tab, LF and CR.
pub fn is_str_byte(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e)
}

/// True for the bytes a `db` string run may hold: printable ASCII and the
/// control characters `escape_for_nasm` has a C escape for (`\a` to `\r`).
/// Wider than `is_str_byte`, which the code/data heuristics use.
pub fn is_db_text_byte(b: u8) -> bool {
    matches!(b, 0x07..=0x0d | 0x20..=0x7e)
}

/// Length of the run of bytes starting at `off` that `text` accepts.
pub fn text_run_len(content: &[u8], off: usize, text: fn(u8) -> bool) -> usize {
    content
        .get(off..)
        .map_or(0, |rest| rest.iter().take_while(|&&b| text(b)).count())
}

/// Length, NUL included, of the NUL-terminated run of bytes that `text`
/// accepts at `off`, if it has at least `min_len` bytes before the NUL.
pub fn cstring_len(
    content: &[u8],
    off: usize,
    min_len: usize,
    text: fn(u8) -> bool,
) -> Option<usize> {
    let n = text_run_len(content, off, text);
    (n >= min_len && content.get(off + n) == Some(&0)).then_some(n + 1)
}

/// Read the little-endian dword at `off`.
#[inline]
pub fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

/// Read `N` consecutive little-endian dwords starting at `off`.
pub fn read_dwords<const N: usize>(b: &[u8], off: usize) -> [u32; N] {
    std::array::from_fn(|i| read_u32_le(b, off + i * 4))
}
