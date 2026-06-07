// SPDX-License-Identifier: GPL-3.0-or-later
//! Firmware image loading and address translation.

use anyhow::{Context, Result, bail};
use std::path::Path;

/// VA of the first byte of executable content (file[HEADER_SIZE]).
///
/// The firmware image loader maps file byte `f` to VA `f + 0x0010_70b8`, so the
/// header (file[0..HEADER_SIZE]) occupies VAs 0x1070b8..0x1070f8 and the
/// executable content starts at VA 0x1070b8 + HEADER_SIZE = 0x1070f8.
pub const BASE_VA: u32 = 0x0010_70b8 + HEADER_SIZE as u32; // = 0x0010_70f8

/// Firmware header is 0x40 bytes; executable content follows immediately.
pub const HEADER_SIZE: usize = 0x40;

/// Offset within the firmware header where data_size (u32 LE) is stored.
const HDR_DATA_SIZE_OFF: usize = 0x2c;

pub struct Firmware {
    /// Executable content only (file[HEADER_SIZE..HEADER_SIZE+data_size]).
    pub content: Vec<u8>,
}

impl Firmware {
    pub fn load(path: &Path) -> Result<Self> {
        let raw =
            std::fs::read(path).with_context(|| format!("Failed to read {}", path.display()))?;

        if raw.len() < HEADER_SIZE {
            bail!("File too small to be a firmware image");
        }

        let data_size = u32::from_le_bytes(
            raw[HDR_DATA_SIZE_OFF..HDR_DATA_SIZE_OFF + 4]
                .try_into()
                .unwrap(),
        ) as usize;

        let content_end = HEADER_SIZE + data_size;
        if content_end > raw.len() {
            bail!(
                "Firmware header claims data_size={:#x} but file is only {:#x} bytes",
                data_size,
                raw.len()
            );
        }

        let content = raw[HEADER_SIZE..content_end].to_vec();

        Ok(Self { content })
    }

    /// Convert a virtual address to a byte offset within `content`.
    pub fn va_to_offset(&self, va: u32) -> Option<usize> {
        let offset = va.checked_sub(BASE_VA)? as usize;
        if offset < self.content.len() {
            Some(offset)
        } else {
            None
        }
    }

    /// Convert a byte offset within `content` to a virtual address.
    pub fn offset_to_va(&self, offset: usize) -> u32 {
        BASE_VA + offset as u32
    }

    /// True if `va` is within the executable content range.
    pub fn contains_va(&self, va: u32) -> bool {
        va >= BASE_VA && ((va - BASE_VA) as usize) < self.content.len()
    }
}
