// SPDX-License-Identifier: GPL-3.0-or-later
//! Instruction → NASM string formatter.
//!
//! Uses iced-x86 NasmFormatter for instruction text, adds the size hints
//! (`strict`, `[byte 0+reg]`, ...) NASM needs to reproduce each encoding,
//! then substitutes symbolic label names for firmware VA immediates and
//! memory references.

use std::collections::{BTreeMap, BTreeSet};

use capstone::prelude::*;
use iced_x86::{Decoder, DecoderOptions, Formatter, NasmFormatter, OpKind, Register};

use crate::vxworks::Symbol;
use crate::x86::{
    find_absolute_mem_ref, find_va_immediate, get_branch_target, is_call, is_conditional_branch,
};

pub struct SymbolMap<'a> {
    pub by_va: &'a BTreeMap<u32, Symbol>,
    pub labels: &'a std::collections::HashMap<u32, String>,
    /// Auto-generated `L_0x...` labels: branch, call, immediate, memory
    /// operand and data pointer targets.
    pub auto_labels: &'a BTreeSet<u32>,
    /// VxWorks `_identifier\0` name strings: VA → identifier (without leading `_`).
    pub name_strings: &'a BTreeMap<u32, String>,
}

impl<'a> SymbolMap<'a> {
    pub fn name_for(&self, va: u32) -> Option<String> {
        if let Some(l) = self.labels.get(&va) {
            return Some(sanitize_sym(l));
        }
        if let Some(s) = self.by_va.get(&va) {
            return Some(sanitize_sym(&s.name));
        }
        if self.auto_labels.contains(&va) {
            return Some(label_for_va(va));
        }
        if let Some(n) = self.name_strings.get(&va) {
            return Some(format!("Lstr_{va:08x}_{}", sanitize_sym(n)));
        }
        None
    }

    pub fn is_known_va(&self, va: u32) -> bool {
        self.by_va.contains_key(&va)
            || self.labels.contains_key(&va)
            || self.auto_labels.contains(&va)
            || self.name_strings.contains_key(&va)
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
fn format_with_nasm(bytes: &[u8], va: u64) -> String {
    let mut decoder = Decoder::with_ip(32, bytes, va, DecoderOptions::NONE);
    let insn = decoder.decode();
    let mut formatter = NasmFormatter::new();
    formatter.options_mut().set_show_branch_size(true);
    formatter.options_mut().set_uppercase_hex(false);
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_show_useless_prefixes(true);
    let mut output = String::new();
    formatter.format(&insn, &mut output);

    for i in 0..insn.op_count() {
        if insn.op_kind(i) == OpKind::Memory {
            let disp = insn.memory_displacement64();
            let displ_size = insn.memory_displ_size();
            let base = insn.memory_base();

            if disp == 0 {
                if displ_size == 1 && base != Register::EBP && base != Register::BP {
                    output = output.replacen("[", "[byte 0+", 1);
                } else if displ_size == 4 && base != Register::None {
                    output = output.replacen("[", "[dword 0+", 1);
                }
            }
            break;
        }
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

    output
}

/// Format a single instruction for NASM output.
///
/// Branch/call targets and firmware VA references are replaced with label names
/// where known. Branch size hints (`short`/`near`) come from NasmFormatter
/// and are preserved in the output so NASM assembles the original encoding.
pub fn format_instruction(
    cs: &Capstone,
    insn: &capstone::Insn,
    sym: &SymbolMap,
    bytes: &[u8],
) -> String {
    let nasm_text = format_with_nasm(bytes, insn.address());

    let is_jmp = insn.mnemonic().unwrap_or("") == "jmp";
    let is_cond = is_conditional_branch(insn);
    let is_call_insn = is_call(insn);

    // Direct branch/call: replace the hex target with a label name.
    // The iced-x86 output already contains 'short'/'near' hints where needed;
    // we just substitute the hex address in that string.
    if (is_jmp || is_cond || is_call_insn) && !insn.op_str().unwrap_or("").starts_with("dword") {
        if let Some(target) = get_branch_target(cs, insn) {
            if let Some(name) = sym.name_for(target) {
                let replaced = replace_hex_imm(&nasm_text, target, &name);
                return format!("\t{}", replaced.trim_start());
            }
        }
        return format!("\t{}", nasm_text.trim_start());
    }

    // Non-branch: substitute firmware VA immediates and memory references.
    let mut text = nasm_text;

    if let Some(va) = find_va_immediate(cs, insn, |v| sym.is_known_va(v)) {
        if let Some(name) = sym.name_for(va) {
            // In NASM, a bare symbol name in an immediate context is its address.
            // No OFFSET keyword needed (unlike GAS .intel_syntax).
            text = replace_hex_imm(&text, va, &name);
        }
    }
    if let Some(va) = find_absolute_mem_ref(cs, insn, |v| sym.is_known_va(v)) {
        if let Some(name) = sym.name_for(va) {
            text = replace_hex_va(&text, va, &name);
        }
    }

    format!("\t{}", text.trim_start())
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
/// Produces a comma-separated argument list: runs of printable ASCII become
/// `"..."` string literals; other bytes become `0xNN` numeric literals.
/// Double-quote characters are emitted outside string literals as `0x22`.
pub fn escape_for_nasm(bytes: &[u8]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut run = String::new();
    for &b in bytes {
        match b {
            b'"' => {
                if !run.is_empty() {
                    parts.push(format!("\"{}\"", run));
                    run.clear();
                }
                parts.push(format!("{b:#04x}"));
            }
            0x20..=0x7e => run.push(b as char),
            _ => {
                if !run.is_empty() {
                    parts.push(format!("\"{}\"", run));
                    run.clear();
                }
                parts.push(format!("{b:#04x}"));
            }
        }
    }
    if !run.is_empty() {
        parts.push(format!("\"{}\"", run));
    }
    parts.join(", ")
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
