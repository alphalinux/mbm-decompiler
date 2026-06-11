// SPDX-License-Identifier: GPL-3.0-or-later
//! Instruction → NASM string formatter.
//!
//! Uses iced-x86 NasmFormatter for instruction text, adds the size hints
//! (`strict`, `[byte 0+reg]`, ...) NASM needs to reproduce each encoding,
//! then substitutes symbolic label names for firmware VA immediates and
//! memory references.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;

use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, Mnemonic, NasmFormatter, OpKind};

use crate::vxworks::Symbol;
use crate::x86::{
    find_absolute_mem_ref, find_va_immediate, get_branch_target, is_call, is_conditional_branch,
    mem_operand_hint,
};

pub struct SymbolMap<'a> {
    pub by_va: &'a BTreeMap<u32, Symbol>,
    pub labels: &'a std::collections::HashMap<u32, String>,
    /// Auto-generated `L_0x...` labels: branch, call, immediate, memory
    /// operand and data pointer targets.
    pub auto_labels: &'a HashSet<u32>,
    /// VxWorks `_identifier\0` name strings: VA → identifier (without leading `_`).
    pub name_strings: &'a HashMap<u32, String>,
    /// Plain `identifier\0` name strings (no leading `_`) referenced by SMV entries.
    pub plain_name_strings: &'a HashMap<u32, String>,
}

impl<'a> SymbolMap<'a> {
    pub fn name_for(&self, va: u32) -> Option<String> {
        if let Some(l) = self.labels.get(&va) {
            return Some(sanitize_sym(l));
        }
        if let Some(s) = self.by_va.get(&va) {
            return Some(sanitize_sym(&s.name));
        }
        if let Some(n) = self.name_strings.get(&va) {
            return Some(format!("Lstr_{va:08x}_{}", sanitize_sym(n)));
        }
        if let Some(n) = self.plain_name_strings.get(&va) {
            return Some(format!("Lstr_{va:08x}_{}", sanitize_sym(n)));
        }
        if self.auto_labels.contains(&va) {
            return Some(label_for_va(va));
        }
        None
    }

    pub fn is_known_va(&self, va: u32) -> bool {
        self.by_va.contains_key(&va)
            || self.labels.contains_key(&va)
            || self.auto_labels.contains(&va)
            || self.name_strings.contains_key(&va)
            || self.plain_name_strings.contains_key(&va)
    }
}

/// Names that NASM rejects as bare symbol names: register names and NASM keywords.
const RESERVED_NAMES: &[&str] = &[
    // x86 register names
    "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "ax", "bx", "cx", "dx", "sp", "bp", "si", "di",
    "eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi", "cs", "ds", "es", "fs", "gs", "ss",
    "st", "ip", "eip", // NASM expression/address keywords
    "abs", "rel", "seg", "wrt", "strict",
    // NASM 3.x instruction mnemonics that conflict with VxWorks symbol names
    "udb",
];

/// Sanitize a VxWorks symbol name so NASM won't mistake it for a register or keyword.
pub fn sanitize_sym(name: &str) -> String {
    if RESERVED_NAMES.contains(&name) {
        format!("sym_{name}")
    } else {
        name.to_string()
    }
}

/// Format raw instruction bytes as NASM syntax using iced-x86 NasmFormatter.
///
/// `show_branch_size=true` ensures short branches get the `short` keyword
/// (e.g. `jle short label`) so NASM preserves the original 2-byte encoding.
///
/// NasmFormatter drops zero displacements from all memory operands, causing
/// NASM to select a shorter encoding than the original. We post-process:
///
/// - mod=01 disp8=0  (displ_size=1, disp=0): insert `byte 0+` so NASM keeps
///   the 3-byte mod=01 form. Skip EBP base; NASM already forces mod=01
///   there because mod=00 rm=5 encodes [disp32], not [ebp].
///
/// - mod=10 disp32=0 (displ_size=4, disp=0, base present): insert `dword 0+`
///   so NASM keeps the 6-byte mod=10 form. Skip base=None; that is absolute
///   [disp32] addressing (mod=00 rm=5), not a zero-displaced register ref.
fn format_with_nasm(bytes: &[u8], va: u64, bits: u32) -> String {
    let mut decoder = Decoder::with_ip(bits, bytes, va, DecoderOptions::NONE);
    let insn = decoder.decode();
    let mut formatter = NasmFormatter::new();
    formatter.options_mut().set_show_branch_size(true);
    formatter.options_mut().set_uppercase_hex(false);
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_show_useless_prefixes(true);
    let mut output = String::new();
    formatter.format(&insn, &mut output);

    if let Some(hint) = mem_operand_hint(&insn) {
        output = output.replacen('[', &format!("[{hint}"), 1);
    }

    // NASM 3.x ignores the `near` keyword for conditional branches and `jmp`
    // when the target is within short-branch range, silently using the 2-byte
    // (`75 xx` / `eb xx`) form instead. `strict near` forces the 6/5-byte
    // form regardless of distance.
    if output.contains(" near ") {
        output = output.replace(" near ", " strict near ");
    }

    // `jmp near` (opcode 0xe9): NasmFormatter omits the `near` keyword entirely
    // (unlike conditional branches which get `near`). Without a size hint,
    // NASM selects short (0xeb) when the target is within ±127 bytes.
    // Force `strict near` so NASM always emits the 5-byte 0xe9 form.
    if bytes.len() >= 5 && bytes[0] == 0xe9 && output.starts_with("jmp ") {
        output = format!("jmp strict near {}", &output["jmp ".len()..]);
    }

    // In 16-bit mode, a leading 67h (a32) prefix on a non-memory instruction is
    // redundant but must be reproduced for bit-identical output. NasmFormatter
    // drops it (there is no memory operand to hint at 32-bit addressing), so
    // prepend `a32` explicitly. Skip memory instructions: for those the 67h is
    // meaningful and NasmFormatter already handles the address-size change; NASM
    // would also reorder the segment-override byte, making the output non-identical.
    if bits == 16 {
        let single_67 = bytes.len() >= 2 && bytes[0] == 0x67 && bytes[1] != 0x67;
        if single_67 && !output.contains("a32") {
            let has_mem = (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory);
            if !has_mem {
                output = format!("a32 {output}");
            }
        }
    }

    output
}

/// Format a single instruction for NASM output.
///
/// Branch/call targets and firmware VA references are replaced with label names
/// where known. Branch size hints (`short`/`near`) come from NasmFormatter
/// and are preserved in the output so NASM assembles the original encoding.
pub fn format_instruction(insn: &Instruction, sym: &SymbolMap, bytes: &[u8], bits: u32) -> String {
    let nasm_text = format_with_nasm(bytes, insn.ip(), bits);

    let is_jmp = insn.mnemonic() == Mnemonic::Jmp;
    let is_cond = is_conditional_branch(insn);
    let is_call_insn = is_call(insn);

    // Direct branch/call: replace the hex target with a label name.
    // The iced-x86 output already contains 'short'/'near' hints where needed;
    // we just substitute the hex address in that string.
    if (is_jmp || is_cond || is_call_insn) && insn.op0_kind() != OpKind::Memory {
        if let Some(target) = get_branch_target(insn)
            && let Some(name) = sym.name_for(target)
        {
            let replaced = replace_hex_imm(&nasm_text, target, &name);
            // In 16-bit mode NasmFormatter shows the 16-bit segment offset
            // (e.g. 0x7168) while target is the full firmware VA (0x00107168).
            // If the full-VA replacement missed, retry with the low 16 bits.
            let replaced = if replaced == nasm_text && insn.op0_kind() == OpKind::NearBranch16 {
                replace_hex_imm(&nasm_text, insn.near_branch16() as u32, &name)
            } else {
                replaced
            };
            return format!("\t{}", align_operands(replaced.trim_start()));
        }
        return format!("\t{}", align_operands(nasm_text.trim_start()));
    }

    // Non-branch: substitute firmware VA immediates and memory references.
    let mut text = nasm_text;

    if let Some(va) = find_va_immediate(insn, |v| sym.is_known_va(v))
        && let Some(name) = sym.name_for(va)
    {
        text = replace_hex_imm(&text, va, &name);
    }
    if let Some(va) = find_absolute_mem_ref(insn, |v| sym.is_known_va(v))
        && let Some(name) = sym.name_for(va)
    {
        text = replace_hex_va(&text, va, &name);
    }

    format!("\t{}", align_operands(text.trim_start()))
}

/// Separate mnemonic from operands with a tab. With the caller's leading
/// tab, operands start at column 16 when the mnemonic is at most 7
/// characters.
fn align_operands(text: &str) -> String {
    match text.split_once(' ') {
        Some((mnemonic, operands)) => format!("{mnemonic}\t{operands}"),
        None => text.to_string(),
    }
}

/// Format a `dd` data word, substituting a symbol name if the value is a known VA.
pub fn format_data_word(_va: u32, value: u32, sym: &SymbolMap) -> String {
    if let Some(name) = sym.name_for(value) {
        return format!("\tdd\t{name}");
    }
    format!("\tdd\t{value:#010x}")
}

/// Canonical auto-generated label for an unlabeled VA.
pub fn label_for_va(va: u32) -> String {
    format!("L_{va:#010x}")
}

/// Escape raw bytes for a NASM `db` directive.
///
/// Produces a single NASM backtick string. `\\` and `` ` `` are escaped,
/// BEL, BS, HT, LF, VT, FF and CR use their C escapes, and other
/// non-printable bytes become `\xHH`.
pub fn escape_for_nasm(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() + 2);
    s.push('`');
    for &b in bytes {
        match b {
            0x07 => s.push_str("\\a"),
            0x08 => s.push_str("\\b"),
            b'\t' => s.push_str("\\t"),
            b'\n' => s.push_str("\\n"),
            0x0b => s.push_str("\\v"),
            0x0c => s.push_str("\\f"),
            b'\r' => s.push_str("\\r"),
            b'\\' => s.push_str("\\\\"),
            b'`' => s.push_str("\\`"),
            0x20..=0x7e => s.push(b as char),
            _ => {
                let _ = write!(s, "\\x{b:02x}");
            }
        }
    }
    s.push('`');
    s
}

/// Replace the first occurrence of a hex immediate value in `s` with
/// `replacement`, skipping occurrences inside `[...]` brackets.
/// Tries zero-padded 8-digit and short forms, both lower- and uppercase.
fn replace_hex_imm(s: &str, va: u32, replacement: &str) -> String {
    let lower = format!("{va:#010x}");
    let upper = format!("{va:#010X}");
    let short_lower = format!("{va:#x}");
    let short_upper = format!("{va:#X}");

    for needle in &[
        lower.as_str(),
        upper.as_str(),
        short_lower.as_str(),
        short_upper.as_str(),
    ] {
        if let Some(result) = replace_outside_brackets(s, needle, replacement) {
            return result;
        }
    }
    s.to_string()
}

/// Replace the first spelling of `va` in `op_str` with `replacement`,
/// bracketed or not.
fn replace_hex_va(op_str: &str, va: u32, replacement: &str) -> String {
    let lower = format!("{va:#010x}");
    let upper = format!("{va:#010X}");
    let short_lower = format!("{va:#x}");
    let short_upper = format!("{va:#X}");

    for needle in &[
        lower.as_str(),
        upper.as_str(),
        short_lower.as_str(),
        short_upper.as_str(),
    ] {
        if op_str.contains(needle) {
            return op_str.replacen(needle, replacement, 1);
        }
    }
    op_str.to_string()
}

/// Find and replace the first occurrence of `needle` in `s` that is NOT
/// inside `[...]` brackets. Returns `None` if no such occurrence exists.
fn replace_outside_brackets(s: &str, needle: &str, replacement: &str) -> Option<String> {
    let mut depth: i32 = 0;
    let chars = s.as_bytes();
    let nlen = needle.len();

    for i in 0..chars.len() {
        match chars[i] {
            b'[' => depth += 1,
            b']' => depth -= 1,
            _ => {}
        }
        if depth == 0 && s[i..].starts_with(needle) {
            return Some(format!("{}{}{}", &s[..i], replacement, &s[i + nlen..]));
        }
    }
    None
}
