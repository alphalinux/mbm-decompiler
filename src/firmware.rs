// SPDX-License-Identifier: GPL-3.0-or-later
//! Firmware image loading and address translation.

use anyhow::{Context, Result, bail};
use iced_x86::Instruction;
use std::collections::BTreeSet;
use std::path::Path;

use crate::x86::decode_insn_bits;

/// Firmware header is 0x40 bytes; executable content follows immediately.
const HEADER_SIZE: usize = 0x40;

/// VA at which the MBM loader places file byte 0, the start of the header.
const MBM_LOAD_VA: u32 = 0x1070b8;

/// VA of the first content byte of an MBM image.
pub const MBM_BASE_VA: u32 = MBM_LOAD_VA + HEADER_SIZE as u32;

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

    /// True if the dword at content offset `off` is 4-byte aligned, in
    /// bounds and a firmware VA.
    pub fn is_aligned_va_dword(&self, off: usize) -> bool {
        off.is_multiple_of(4)
            && off + 4 <= self.content.len()
            && self.contains_va(read_u32_le(&self.content, off))
    }

    /// Decode the `bits`-bit instruction at content offset `off`. None if
    /// `off` is past the end or the bytes are not a valid instruction.
    pub fn decode(&self, off: usize, bits: u32) -> Option<Instruction> {
        let insn = decode_insn_bits(self.content.get(off..)?, self.offset_to_va(off), bits);
        (!insn.is_invalid()).then_some(insn)
    }

    /// `decode` as 16-bit code if `off` is in `bit16_offsets`, otherwise as
    /// 32-bit code.
    pub fn decode_at(&self, off: usize, bit16_offsets: &BTreeSet<usize>) -> Option<Instruction> {
        let bits = if bit16_offsets.contains(&off) { 16 } else { 32 };
        self.decode(off, bits)
    }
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

/// True for printable ASCII, space included.
pub fn is_printable(b: u8) -> bool {
    matches!(b, 0x20..=0x7e)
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

/// Each 4-byte-aligned offset in `content` with the dword there.
pub fn aligned_dwords(content: &[u8]) -> impl Iterator<Item = (usize, u32)> + '_ {
    let (words, _) = content.as_chunks::<4>();
    words
        .iter()
        .enumerate()
        .map(|(i, w)| (i * 4, u32::from_le_bytes(*w)))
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

#[cfg(test)]
mod tests {
    use super::{cstring_len, is_db_text_byte, is_str_byte, text_run_len};

    #[test]
    fn str_runs() {
        // 0x07 is a db escape but not a string byte for the heuristics.
        assert_eq!(text_run_len(b"a\tb\x07c", 0, is_str_byte), 3);
        assert_eq!(text_run_len(b"a\tb\x07c", 0, is_db_text_byte), 5);
        assert_eq!(cstring_len(b"ab\x00", 0, 2, is_str_byte), Some(3));
        assert_eq!(cstring_len(b"ab\x00", 0, 3, is_str_byte), None);
        assert_eq!(cstring_len(b"ab", 0, 2, is_str_byte), None);
    }

    #[test]
    fn db_text_runs() {
        let b = b"\x01ab\tc\x00\xff";
        assert_eq!(text_run_len(b, 1, is_db_text_byte), 4);
        assert_eq!(text_run_len(b, 0, is_db_text_byte), 0);
        assert_eq!(text_run_len(b, b.len(), is_db_text_byte), 0);
        assert_eq!(cstring_len(b"abc\x00", 0, 3, is_db_text_byte), Some(4));
        assert_eq!(cstring_len(b"abc\x00", 1, 2, is_db_text_byte), Some(3));
        assert_eq!(cstring_len(b"abc\x00", 0, 4, is_db_text_byte), None);
        // Not NUL-terminated: the run ends at a non-string byte or the end.
        assert_eq!(cstring_len(b"abc\xff", 0, 3, is_db_text_byte), None);
        assert_eq!(cstring_len(b"abc", 0, 3, is_db_text_byte), None);
    }
}
