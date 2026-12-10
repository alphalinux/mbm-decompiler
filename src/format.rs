// SPDX-License-Identifier: GPL-3.0-or-later
//! Instruction -> NASM string formatter.
//!
//! Uses iced-x86 NasmFormatter for instruction text, adds the size hints
//! (`strict`, `[byte 0+reg]`, ...) NASM needs to reproduce each encoding,
//! then substitutes symbolic label names for firmware VA immediates and
//! memory references.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;

use iced_x86::{Formatter, Instruction, NasmFormatter, OpKind};

use crate::vxworks::Symbol;
use crate::x86::{
    OpcodeHint, find_absolute_mem_ref, find_va_immediate, get_branch_target, has_lone_67,
    has_memory_operand, mem_operand_hint, opcode_hint,
};

pub struct SymbolMap<'a> {
    pub by_va: &'a BTreeMap<u32, Symbol>,
    pub labels: &'a HashMap<u32, String>,
    /// Auto-generated `L_0x...` labels: branch, call, immediate, memory
    /// operand and data pointer targets.
    pub auto_labels: &'a HashSet<u32>,
    /// VxWorks `_identifier\0` name strings: VA -> identifier (without leading `_`).
    pub name_strings: &'a HashMap<u32, String>,
    /// Plain `identifier\0` name strings (no leading `_`) referenced by SMV entries.
    pub plain_name_strings: &'a HashMap<u32, String>,
}

impl SymbolMap<'_> {
    pub fn name_for(&self, va: u32) -> Option<String> {
        if let Some(l) = self.labels.get(&va) {
            return Some(sanitize_sym(l));
        }
        if let Some(s) = self.by_va.get(&va) {
            return Some(sanitize_sym(&s.name));
        }
        if let Some(n) = self
            .name_strings
            .get(&va)
            .or_else(|| self.plain_name_strings.get(&va))
        {
            return Some(format!("Lstr_{va:08x}_{}", sanitize_sym(n)));
        }
        if self.auto_labels.contains(&va) {
            return Some(label_for_va(va));
        }
        None
    }

    /// `name_for(va)`, or `va` as zero-padded hex when it has no name.
    pub fn name_or_hex(&self, va: u32) -> String {
        self.name_for(va).unwrap_or_else(|| format!("{va:#010x}"))
    }

    /// `name_or_hex(va)`, but a bare `0` for a null pointer.
    pub fn name_or_zero(&self, va: u32) -> String {
        if va == 0 {
            "0".to_string()
        } else {
            self.name_or_hex(va)
        }
    }

    pub fn is_known_va(&self, va: u32) -> bool {
        self.is_named_va(va) || self.auto_labels.contains(&va)
    }

    /// Distance from `va` to the first symbol or label strictly inside the
    /// `len` bytes at `va`. A multi-byte directive must not swallow one.
    pub fn first_label_inside(&self, va: u32, len: usize) -> Option<usize> {
        (1..len).find(|&k| self.is_known_va(va + k as u32))
    }

    /// True if a symbol or named label falls strictly inside the `len` bytes
    /// at `va`. The table-row emitters ignore auto-labels, defining any
    /// inside the row with an `equ` in `Emitter::row`.
    pub fn has_named_label_inside(&self, va: u32, len: usize) -> bool {
        (1..len as u32).any(|k| self.is_named_va(va + k))
    }

    /// `is_known_va` without the auto-generated labels.
    pub fn is_named_va(&self, va: u32) -> bool {
        self.by_va.contains_key(&va)
            || self.labels.contains_key(&va)
            || self.name_strings.contains_key(&va)
            || self.plain_name_strings.contains_key(&va)
    }
}

/// Names that NASM rejects as bare symbol names: register names and NASM keywords.
#[rustfmt::skip]
const RESERVED_NAMES: &[&str] = &[
    // x86 register names
    "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "ax", "bx", "cx", "dx", "sp", "bp", "si", "di",
    "eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi", "cs", "ds", "es", "fs", "gs", "ss",
    "st", "ip", "eip",
    // NASM expression/address keywords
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

/// Format `insn` (decoded from `bytes`) with iced's NasmFormatter and,
/// unless `loose`, add what NASM needs to keep the original encoding: the
/// `mem_operand_hint` prefix, `strict near`, and `a32` for a lone 67h.
/// `show_branch_size` already gives short branches their `short`.
fn format_with_nasm(insn: &Instruction, bytes: &[u8], bits: u32, loose: bool) -> String {
    thread_local! {
        static FORMATTER: RefCell<NasmFormatter> = RefCell::new({
            let mut f = NasmFormatter::new();
            let o = f.options_mut();
            o.set_show_branch_size(true);
            o.set_uppercase_hex(false);
            o.set_hex_prefix("0x");
            o.set_hex_suffix("");
            o.set_show_useless_prefixes(true);
            f
        });
    }
    let mut output = String::new();
    FORMATTER.with_borrow_mut(|f| f.format(insn, &mut output));

    if !loose {
        if let Some(hint) = mem_operand_hint(insn)
            && let Some(open) = output.find('[')
        {
            // After any segment override: NASM rejects `[byte 0+cs:ebx]`.
            let at = open
                + output[open..]
                    .find(':')
                    .filter(|&c| c == 3)
                    .map_or(1, |c| c + 1);
            output.insert_str(at, hint);
        }

        // NASM uses the short form of a `near` Jcc or jmp whose target is in
        // range; `strict near` keeps the original rel32 encoding.
        output = output.replace(" near ", " strict near ");

        // NasmFormatter omits `near` on e9 jmp, so add it here.
        if bytes.len() >= 5 && bytes[0] == 0xe9 && output.starts_with("jmp ") {
            output = format!("jmp strict near {}", &output["jmp ".len()..]);
        }

        // A lone 67h on a 16-bit instruction without a memory operand is
        // redundant and NasmFormatter drops it; emit `a32` to keep the byte.
        // With a memory operand NasmFormatter already emits the address-size
        // change, and a forced a32 would make NASM reorder the segment
        // override.
        if bits == 16
            && has_lone_67(bytes)
            && !output.split([' ', ',']).any(|t| t == "a32")
            && !has_memory_operand(insn)
        {
            output = format!("a32 {output}");
        }

        if bits == 32
            && let Some(hint) = opcode_hint(bytes)
        {
            output = apply_opcode_hint(&output, hint);
        }
    }

    output
}

/// `text`, an instruction as NasmFormatter writes it, with `hint`
/// applied.
fn apply_opcode_hint(text: &str, hint: OpcodeHint) -> String {
    match hint {
        OpcodeHint::O16 => format!("o16 {text}"),
        OpcodeHint::StrictImm(strict) => {
            // The immediate is the last operand: after the last comma, or
            // the only operand of push.
            let Some(i) = text.rfind(',').or_else(|| text.find(' ')) else {
                return text.to_string();
            };
            let (head, imm) = text.split_at(i + 1);
            // NasmFormatter may already give the size, as in `push dword 0x10`.
            let sized = ["byte ", "word ", "dword "]
                .iter()
                .any(|s| imm.starts_with(s));
            if sized {
                format!("{head}strict {imm}")
            } else {
                format!("{head}{strict} {imm}")
            }
        }
        OpcodeHint::MovAbs => {
            let operands = text
                .strip_prefix("mov ")
                .unwrap_or(text)
                .replace(['[', ']'], "");
            let mnemonic = if text.contains("],") {
                "MOV_STORE_ABS"
            } else {
                "MOV_LOAD_ABS"
            };
            format!("{mnemonic} {operands}")
        }
    }
}

/// Format a single instruction for NASM output.
///
/// Branch/call targets and firmware VA references are replaced with label names
/// where known. Branch size hints (`short`/`near`) come from NasmFormatter
/// and are preserved in the output so NASM assembles the original encoding.
pub fn format_instruction(
    insn: &Instruction,
    sym: &SymbolMap,
    bytes: &[u8],
    bits: u32,
    loose: bool,
) -> String {
    let nasm_text = format_with_nasm(insn, bytes, bits, loose);

    // Direct branch/call: replace the hex target with a label name.
    let mut text = nasm_text;
    if let Some(target) = get_branch_target(insn) {
        if let Some(name) = sym.name_for(target) {
            let replaced = replace_hex_imm(&text, target, &name);
            // In 16-bit mode NasmFormatter shows the 16-bit segment offset
            // (e.g. 0x7168) while target is the full firmware VA (0x00107168).
            // If the full-VA replacement missed, retry with the low 16 bits.
            text = if replaced == text && insn.op0_kind() == OpKind::NearBranch16 {
                replace_hex_imm(&text, u32::from(insn.near_branch16()), &name)
            } else {
                replaced
            };
        }
    } else {
        // Substitute firmware VA memory references, then immediates. In
        // that order, a name holding the hex of the same VA (`B_0x...`)
        // cannot be matched again when both operands are that VA.
        if let Some(va) = find_absolute_mem_ref(insn, |v| sym.is_known_va(v))
            && let Some(name) = sym.name_for(va)
        {
            text = replace_hex_va(&text, va, &name);
        }
        if let Some(va) = find_va_immediate(insn, |v| sym.is_known_va(v))
            && let Some(name) = sym.name_for(va)
        {
            text = replace_hex_imm(&text, va, &name);
        }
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
/// Tries the zero-padded 8-digit form, then the short one.
fn replace_hex_imm(s: &str, va: u32, replacement: &str) -> String {
    for needle in &hex_needles(va) {
        if let Some(result) = replace_outside_brackets(s, needle, replacement) {
            return result;
        }
    }
    s.to_string()
}

/// Replace the first spelling of `va` in `op_str` with `replacement`,
/// bracketed or not.
fn replace_hex_va(op_str: &str, va: u32, replacement: &str) -> String {
    hex_needles(va)
        .iter()
        .find_map(|needle| replace_number(op_str, needle, replacement, |_| true))
        .unwrap_or_else(|| op_str.to_string())
}

/// Replace the first `needle` in `s` that starts a whole number (no hex
/// digit follows it) at a position `at_depth` accepts, given the `[...]`
/// nesting depth there.
fn replace_number(
    s: &str,
    needle: &str,
    replacement: &str,
    at_depth: impl Fn(i32) -> bool,
) -> Option<String> {
    let mut depth = 0;
    for (i, c) in s.bytes().enumerate() {
        match c {
            b'[' => depth += 1,
            b']' => depth -= 1,
            _ => {}
        }
        let end = i + needle.len();
        if at_depth(depth)
            && s.as_bytes()[i..].starts_with(needle.as_bytes())
            && !s.as_bytes().get(end).is_some_and(u8::is_ascii_hexdigit)
        {
            return Some(format!("{}{replacement}{}", &s[..i], &s[end..]));
        }
    }
    None
}

/// The spellings of `va` NasmFormatter may produce: zero-padded and short.
/// The formatter is configured for lowercase hex.
fn hex_needles(va: u32) -> [String; 2] {
    [format!("{va:#010x}"), format!("{va:#x}")]
}

/// Replace the first whole-number `needle` in `s` outside `[...]`.
fn replace_outside_brackets(s: &str, needle: &str, replacement: &str) -> Option<String> {
    replace_number(s, needle, replacement, |depth| depth == 0)
}

#[cfg(test)]
mod tests {
    use super::{replace_hex_va, replace_outside_brackets};

    #[test]
    fn replaces_whole_numbers_only() {
        assert_eq!(
            replace_hex_va("push 0x10a0001", 0x10a000, "L"),
            "push 0x10a0001"
        );
        assert_eq!(
            replace_hex_va("mov eax,[0x10a000]", 0x10a000, "L"),
            "mov eax,[L]"
        );
        assert_eq!(
            replace_outside_brackets("mov [0x10a000],0x10a000", "0x10a000", "L"),
            Some("mov [0x10a000],L".to_string())
        );
        assert_eq!(
            replace_outside_brackets("push 0x10a0001", "0x10a000", "L"),
            None
        );
    }
}
