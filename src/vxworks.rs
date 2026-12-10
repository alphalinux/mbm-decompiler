// SPDX-License-Identifier: GPL-3.0-or-later
//! VxWorks symbol table parser.
//!
//! Locates all `_identifier\0` strings in the binary, computes their VAs, then
//! scans for [name_ptr u32 LE][value u32 LE] pairs that use those VAs as the
//! name pointer. The value is the function/data VA exported from that symbol.
//!
//! An entry is a 16-byte VxWorks SYMBOL {next, name, value, type << 16 |
//! group}. The scan keys on the name field and steps 4 bytes at a time, so
//! it needs no table start; each entry starts at its `next` field, 4 bytes
//! before the name.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::firmware::{Firmware, read_dwords};

/// VxWorks symbol type byte extracted from the embedded symbol table.
/// 0x05 = TEXT (function), 0x07 = DATA (initialized variable/table),
/// 0x09 = BSS (uninitialized variable); bit 0 marks a global symbol.
pub const SYM_TYPE_TEXT: u8 = 0x05;
pub const SYM_TYPE_DATA: u8 = 0x07;
pub const SYM_TYPE_BSS: u8 = 0x09;

pub struct Symbol {
    pub name: String,
    pub sym_type: u8,
}

impl Symbol {
    /// True for a TEXT symbol that names code rather than data.
    pub fn is_code(&self) -> bool {
        self.sym_type == SYM_TYPE_TEXT && !is_text_data_symbol(&self.name)
    }
}

/// Size of a symbol table entry: next, name_ptr, value, type_word.
pub const SYMTAB_ENTRY_LEN: usize = 16;

/// Size of an SMV entry, six dwords.
pub const SMV_ENTRY_LEN: usize = 24;

/// A single raw symbol table entry, keyed by its content offset.
/// Needed alongside `BTreeMap<u32, Symbol>` so alias entries (multiple
/// entries with the same value-VA) all get their offsets recorded.
pub struct SymtabEntry {
    pub name_ptr: u32,
    pub value: u32,
    pub type_word: u32,
}

/// A Software Management Variable table entry.
/// Fields: name_ptr, getter, type_flags, validator, setter, initializer.
pub struct SmvEntry {
    pub name_ptr: u32,
    pub getter: u32,
    pub type_flags: u32,
    pub validator: u32,
    pub setter: u32,
    pub initializer: u32,
}

/// The VxWorks symbol table embedded in the firmware.
pub struct SymbolTable {
    /// Symbols keyed by value-VA for name lookups (last alias wins).
    pub symbols: BTreeMap<u32, Symbol>,
    /// Entries keyed by content offset for VXSYM emission (all entries
    /// recorded, including aliases that share a value-VA).
    pub entries: BTreeMap<usize, SymtabEntry>,
    /// SMV entries keyed by content offset for SMV emission.
    pub smv_entries: BTreeMap<usize, SmvEntry>,
    /// Each `_identifier\0` string's start VA mapped to the identifier
    /// (without the leading `_`).
    pub name_strings: HashMap<u32, String>,
    /// Each plain `identifier\0` string's start VA (no leading `_`)
    /// referenced by an SMV entry, mapped to the identifier.
    pub plain_name_strings: HashMap<u32, String>,
}

impl SymbolTable {
    /// The VA of the symbol `name` and the VA of the next symbol after it,
    /// or `u32::MAX` for the last one.
    pub fn extent(&self, name: &str) -> Option<(u32, u32)> {
        let (&start, _) = self.symbols.iter().find(|(_, s)| s.name == name)?;
        let after = (std::ops::Bound::Excluded(start), std::ops::Bound::Unbounded);
        let end = self
            .symbols
            .range(after)
            .next()
            .map_or(u32::MAX, |(&va, _)| va);
        Some((start, end))
    }
}

/// Parse all symbols from the VxWorks symbol table embedded in the firmware.
pub fn parse_symbol_table(fw: &Firmware) -> SymbolTable {
    // Step 1: collect every "_identifier\0" string and its VA.
    let mut name_strings: HashMap<u32, String> = HashMap::new();

    let data = &fw.content;
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'_'
            && let Some(name) = identifier_at(data, i + 1)
        {
            name_strings.insert(fw.offset_to_va(i), name.to_string());
            // Skip the '_', the name and its NUL.
            i += name.len() + 2;
            continue;
        }
        i += 1;
    }

    // Step 2: scan for [name_ptr u32 LE][value u32 LE] pairs.
    let mut symbols: BTreeMap<u32, Symbol> = BTreeMap::new();
    let mut entries: BTreeMap<usize, SymtabEntry> = BTreeMap::new();

    for start in entry_starts(data.len(), SYMTAB_ENTRY_LEN) {
        let [next, name_ptr, value, type_word] = read_dwords(data, start);

        // The standalone table is static, so no entry chains to another.
        if let Some(name) = name_strings.get(&name_ptr)
            && value != 0
            && next == 0
        {
            let sym_type = (type_word >> 16) as u8;
            // Accept only recognized VxWorks symbol types. `value` gets no
            // range check: BSS (0x08/0x09) values are RAM addresses outside
            // the image.
            let valid_type = matches!(sym_type, 0x01..=0x09 | 0x11 | 0x12);
            if !valid_type {
                continue;
            }
            // by-VA map: last alias wins (for name lookups).
            symbols.insert(
                value,
                Symbol {
                    name: name.clone(),
                    sym_type,
                },
            );
            // by-offset map, keyed by the entry's `next` field: every entry
            // recorded (handles aliases).
            entries.insert(
                start,
                SymtabEntry {
                    name_ptr,
                    value,
                    type_word,
                },
            );
        }
    }

    // Step 2b: scan for SMV (Software Management Variable) entries.
    // Each entry is a 24-byte (6-dword) struct at a 4-byte-aligned offset:
    //   +0: name_ptr (must be in name_strings, or an inline plain identifier\0)
    //   +4: getter (firmware VA)
    //   +8: type_flags (sym_type byte must be 0)
    //   +12: validator (firmware VA)
    //   +16: setter (0 or firmware VA)
    //   +20: initializer (0 or firmware VA)
    let mut smv_entries: BTreeMap<usize, SmvEntry> = BTreeMap::new();
    // Plain identifier\0 strings (no leading '_') referenced by SMV entries.
    let mut plain_name_strings: HashMap<u32, String> = HashMap::new();
    for off in entry_starts(data.len(), SMV_ENTRY_LEN) {
        // Skip if a VXSYM entry's name field is here.
        if off >= 4 && entries.contains_key(&(off - 4)) {
            continue;
        }
        let [name_ptr, getter, type_flags, validator, setter, initializer] = read_dwords(data, off);

        // Criterion 1: name_ptr is a known _identifier\0 string VA, OR points
        // to a plain identifier\0 string (no leading '_').
        let name_in_map = name_strings.contains_key(&name_ptr);
        // Names starting with '_' are handled by name_strings.
        let plain_name = if name_in_map {
            None
        } else {
            fw.va_to_offset(name_ptr)
                .filter(|&name_off| data[name_off] != b'_')
                .and_then(|name_off| identifier_at(data, name_off))
        };
        if !name_in_map && plain_name.is_none() {
            continue;
        }
        // Criteria 2-6: getter and validator are firmware VAs, setter and
        // initializer are 0 or firmware VAs. The sym_type byte (bits 23:16)
        // of type_flags is 0, which tells the entry from a VXSYM one; the
        // rest of type_flags may be 0 too (untyped/default SMV entries).
        let va_or_zero = |v: u32| v == 0 || fw.contains_va(v);
        if !(fw.contains_va(getter)
            && (type_flags >> 16) as u8 == 0
            && fw.contains_va(validator)
            && va_or_zero(setter)
            && va_or_zero(initializer))
        {
            continue;
        }
        // Record plain name for output if this is a plain-identifier entry.
        if let Some(pname) = plain_name {
            plain_name_strings.insert(name_ptr, pname.to_string());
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

    // Step 3: filter name_strings to only strings actually referenced as name_ptr
    // values. BSS address fields can contain bytes that accidentally match the
    // _identifier\0 pattern (e.g. 0x00325f00 -> 00 5f 32 00 -> preceding-NUL + "_2\0"),
    // causing first_label_inside() to block VXSYM emission for the entry that contains
    // them. Keeping only referenced strings eliminates all such false positives.
    let referenced: BTreeSet<u32> = entries
        .values()
        .map(|e| e.name_ptr)
        .chain(smv_entries.values().map(|e| e.name_ptr))
        .collect();
    name_strings.retain(|va, _| referenced.contains(va));

    SymbolTable {
        symbols,
        entries,
        smv_entries,
        name_strings,
        plain_name_strings,
    }
}

/// True if a TEXT-typed symbol holds data rather than code: a vtable
/// (`_vt$Class`) or a C++ static data member (`_Class$member`, e.g.
/// `_7filebuf$openprot`). Destructors (`_$_Class`) and module initializers
/// (`_GLOBAL_$...`) also contain `$` but are code.
fn is_text_data_symbol(name: &str) -> bool {
    name.contains('$') && !name.starts_with("_$_") && !name.starts_with("_GLOBAL_$")
}

/// The NUL-terminated identifier at `off`, if the bytes before the NUL
/// form one.
fn identifier_at(data: &[u8], off: usize) -> Option<&str> {
    let bytes = data.get(off..)?;
    let ident = &bytes[..bytes.iter().position(|&b| b == 0)?];
    is_identifier(ident).then(|| std::str::from_utf8(ident).unwrap())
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

/// Dword-aligned offsets at which an `entry_len`-byte entry fits in `len`
/// bytes.
fn entry_starts(len: usize, entry_len: usize) -> impl Iterator<Item = usize> {
    (0..(len + 1).saturating_sub(entry_len)).step_by(4)
}
