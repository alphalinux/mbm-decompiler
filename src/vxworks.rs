// SPDX-License-Identifier: GPL-3.0-or-later
//! VxWorks symbol table parser.
//!
//! Locates all `_identifier\0` strings in the binary, computes their VAs, then
//! scans for [name_ptr u32 LE][value u32 LE] pairs that use those VAs as the
//! name pointer. The value is the function/data VA exported from that symbol.
//!
//! VxWorks symbol table entries have additional fields (group, type) after the
//! first two words, but name+value are always at offsets 0 and 4, so a 4-byte-
//! aligned scan finds every entry regardless of the true entry stride.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::firmware::Firmware;

/// VxWorks symbol type byte extracted from the embedded symbol table.
/// 0x05 = TEXT (function), 0x07 = DATA (initialized variable/table),
/// 0x09 = BSS (uninitialized variable); bit 0 marks a global symbol.
pub type SymType = u8;
pub const SYM_TYPE_TEXT: SymType = 0x05;
pub const SYM_TYPE_DATA: SymType = 0x07;
pub const SYM_TYPE_BSS: SymType = 0x09;

#[derive(Debug, Clone)]
pub struct Symbol {
    pub name: String,
    pub va: u32,
    pub sym_type: SymType,
}

/// A single raw symbol table entry, keyed by its content offset.
/// Needed alongside `BTreeMap<u32, Symbol>` so alias entries (multiple
/// entries with the same value-VA) all get their offsets recorded.
#[derive(Debug, Clone)]
pub struct SymtabEntry {
    pub name_ptr: u32,
    pub value: u32,
    pub type_word: u32,
    pub last_word: u32,
}

/// A Software Management Variable table entry (24-byte struct).
/// Fields: name_ptr, getter, type_flags, validator, setter, initializer.
#[derive(Debug, Clone)]
pub struct SmvEntry {
    pub name_ptr: u32,
    pub getter: u32,
    pub type_flags: u32,
    pub validator: u32,
    pub setter: u32,
    pub initializer: u32,
}

/// Parse all symbols from the VxWorks symbol table embedded in the firmware.
///
/// Returns:
/// - `BTreeMap<u32, Symbol>` keyed by value-VA for name lookups (last alias wins).
/// - `BTreeMap<usize, SymtabEntry>` keyed by entry content-offset for VXSYM emission
///   (all entries recorded, including aliases that share a value-VA).
/// - `BTreeMap<usize, SmvEntry>` keyed by entry content-offset for SMV emission.
/// - `HashMap<u32, String>` mapping each `_identifier\0` string's start VA to the
///   identifier (without the leading `_`). Used to emit `.asciz` in the output.
/// - `HashMap<u32, String>` mapping each plain `identifier\0` string's start VA
///   (no leading `_`) referenced by an SMV entry to the identifier string.
pub fn parse_symbol_table(
    fw: &Firmware,
) -> (
    BTreeMap<u32, Symbol>,
    BTreeMap<usize, SymtabEntry>,
    BTreeMap<usize, SmvEntry>,
    HashMap<u32, String>,
    HashMap<u32, String>,
) {
    // Step 1: collect every "_identifier\0" string and its VA.
    let mut name_va_map: HashMap<u32, String> = HashMap::new();

    let data = &fw.content;
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'_' {
            // Scan forward for a NUL terminator.
            if let Some(rel) = data[i + 1..].iter().position(|&b| b == 0) {
                let end = i + 1 + rel; // index of NUL
                let name_bytes = &data[i + 1..end];
                if !name_bytes.is_empty() && is_identifier(name_bytes) {
                    let va = fw.offset_to_va(i);
                    let name = std::str::from_utf8(name_bytes).unwrap().to_string();
                    name_va_map.insert(va, name);
                    i = end + 1;
                    continue;
                }
            }
        }
        i += 1;
    }

    // Step 2: scan for [name_ptr u32 LE][value u32 LE] pairs.
    let mut symbols: BTreeMap<u32, Symbol> = BTreeMap::new();
    let mut entries: BTreeMap<usize, SymtabEntry> = BTreeMap::new();

    for off in (0..data.len().saturating_sub(8)).step_by(4) {
        let name_ptr = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        let value = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());

        if let Some(name) = name_va_map.get(&name_ptr)
            && off + 12 <= data.len()
            && value != 0
        {
            // Type byte lives at name_ptr_offset+10 within the 16-byte entry
            // (= off+8 for the u32 type_word, high byte = off+10).
            let type_word = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
            let sym_type = ((type_word >> 16) & 0xFF) as u8;
            // Accept only recognized VxWorks symbol types. `value` gets no
            // range check: BSS (0x08/0x09) values are RAM addresses outside
            // the image.
            let valid_type = matches!(sym_type, 0x01..=0x09 | 0x11 | 0x12);
            if !valid_type {
                continue;
            }
            let last_word = if off + 16 <= data.len() {
                u32::from_le_bytes(data[off + 12..off + 16].try_into().unwrap())
            } else {
                0
            };
            // by-VA map: last alias wins (for name lookups).
            symbols.insert(
                value,
                Symbol {
                    name: name.clone(),
                    va: value,
                    sym_type,
                },
            );
            // by-offset map: every entry recorded (handles aliases).
            entries.insert(
                off,
                SymtabEntry {
                    name_ptr,
                    value,
                    type_word,
                    last_word,
                },
            );
        }
    }

    // Step 2b: scan for SMV (Software Management Variable) entries.
    // Each entry is a 24-byte (6-dword) struct at a 4-byte-aligned offset:
    //   +0: name_ptr (must be in name_va_map, or an inline plain identifier\0)
    //   +4: getter (firmware VA)
    //   +8: type_flags (sym_type byte must be 0)
    //   +12: validator (firmware VA)
    //   +16: setter (0 or firmware VA)
    //   +20: initializer (0 or firmware VA)
    let mut smv_entries: BTreeMap<usize, SmvEntry> = BTreeMap::new();
    // Plain identifier\0 strings (no leading '_') referenced by SMV entries.
    let mut smv_plain_names: HashMap<u32, String> = HashMap::new();
    for off in (0..data.len().saturating_sub(23)).step_by(4) {
        // Skip if a VXSYM entry already starts here.
        if entries.contains_key(&off) {
            continue;
        }
        let word = |o: usize| -> u32 { u32::from_le_bytes(data[o..o + 4].try_into().unwrap()) };
        let name_ptr = word(off);
        let getter = word(off + 4);
        let type_flags = word(off + 8);
        let validator = word(off + 12);
        let setter = word(off + 16);
        let initializer = word(off + 20);

        // Criterion 1: name_ptr is a known _identifier\0 string VA, OR points
        // to a plain identifier\0 string (no leading '_').
        let name_in_map = name_va_map.contains_key(&name_ptr);
        let plain_name: Option<String> = if !name_in_map {
            // Try inline check: translate VA to offset and read identifier bytes.
            fw.va_to_offset(name_ptr).and_then(|name_off| {
                let bytes = &data[name_off..];
                // Must not start with '_' (those are handled by name_va_map).
                if bytes.first() == Some(&b'_') {
                    return None;
                }
                // Find NUL terminator.
                let nul = bytes.iter().position(|&b| b == 0)?;
                let ident = &bytes[..nul];
                if !is_identifier(ident) {
                    return None;
                }
                std::str::from_utf8(ident).ok().map(|s| s.to_string())
            })
        } else {
            None
        };
        if !name_in_map && plain_name.is_none() {
            continue;
        }
        // Criteria 2: getter is a firmware VA.
        if !fw.contains_va(getter) {
            continue;
        }
        // Criteria 3: type_flags sym_type byte (bits 23:16) must be 0
        //             (distinguishes from VXSYM which has sym_type in 0x01..=0x09|0x11|0x12).
        //             type_flags itself may be 0 (untyped/default SMV entries).
        if (type_flags >> 16) & 0xFF != 0 {
            continue;
        }
        // Criteria 4: validator is a firmware VA.
        if !fw.contains_va(validator) {
            continue;
        }
        // Criteria 5: setter is 0 (no-op) or a firmware VA.
        if setter != 0 && !fw.contains_va(setter) {
            continue;
        }
        // Criteria 6: initializer is 0 or a firmware VA.
        if initializer != 0 && !fw.contains_va(initializer) {
            continue;
        }
        // Record plain name for output if this is a plain-identifier entry.
        if let Some(pname) = plain_name {
            smv_plain_names.insert(name_ptr, pname);
        }
        smv_entries.insert(
            off,
            SmvEntry {
                name_ptr,
                getter,
                type_flags,
                validator,
                setter,
                initializer,
            },
        );
    }

    // Step 3: filter name_va_map to only strings actually referenced as name_ptr
    // values. BSS address fields can contain bytes that accidentally match the
    // _identifier\0 pattern (e.g. 0x00325f00 → 00 5f 32 00 → preceding-NUL + "_2\0"),
    // causing has_label_inside() to block VXSYM emission for the entry that contains
    // them. Keeping only referenced strings eliminates all such false positives.
    let referenced: BTreeSet<u32> = entries
        .values()
        .map(|e| e.name_ptr)
        .chain(smv_entries.values().map(|e| e.name_ptr))
        .collect();
    name_va_map.retain(|va, _| referenced.contains(va));

    eprintln!(
        "Symbol table: {} symbols ({} entries, {} SMV entries, {} name strings, {} plain SMV names)",
        symbols.len(),
        entries.len(),
        smv_entries.len(),
        name_va_map.len(),
        smv_plain_names.len()
    );
    (symbols, entries, smv_entries, name_va_map, smv_plain_names)
}

/// True if a TEXT-typed symbol holds data rather than code: a vtable
/// (`_vt$Class`) or a C++ static data member (`_Class$member`, e.g.
/// `_7filebuf$openprot`). Destructors (`_$_Class`) and module initializers
/// (`_GLOBAL_$...`) also contain `$` but are code.
pub fn is_text_data_symbol(name: &str) -> bool {
    name.contains('$') && !name.starts_with("_$_") && !name.starts_with("_GLOBAL_$")
}

fn is_identifier(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    // Allow '$' for C++ mangled names (vtable symbols, type_info, etc.)
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}
