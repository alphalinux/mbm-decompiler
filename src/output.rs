// SPDX-License-Identifier: GPL-3.0-or-later
//! Output generation: firmware.nasm, firmware.lds, Makefile.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as FmtWrite;
use std::path::Path;

use anyhow::{Context, Result};

use crate::annotations::Annotations;
use crate::discover::{build_insn_map, jump_table_base, padding_nop_len};
use crate::firmware::{Firmware, cstring_len, is_db_text_byte, is_str_byte, text_run_len};
use crate::format::{
    SymbolMap, escape_for_nasm, format_data_word, format_instruction, label_for_va, sanitize_sym,
};
use crate::vxworks::{SYM_TYPE_BSS, SmvEntry, Symbol, SymtabEntry};
use crate::x86::{
    decode_insn_bits, find_absolute_mem_ref, find_va_immediate, get_branch_target,
    is_bitop_reg_imm, is_call, is_conditional_branch, nasm_re_encodes_identically,
};

pub struct OutputContext<'a> {
    pub fw: &'a Firmware,
    pub symbols: &'a BTreeMap<u32, Symbol>,
    pub symtab_entries: &'a BTreeMap<usize, SymtabEntry>,
    pub smv_entries: &'a BTreeMap<usize, SmvEntry>,
    pub name_strings: &'a HashMap<u32, String>,
    pub plain_name_strings: &'a HashMap<u32, String>,
    pub code_offsets: &'a BTreeSet<usize>,
    pub bit16_code_offsets: &'a BTreeSet<usize>,
    pub annotations: &'a Annotations,
    pub auto_labels: &'a HashSet<u32>,
    /// VAs discovered by discover_uncovered_code that have no inbound reference
    /// (no symbol, no data pointer, no direct branch). Labels for these get a
    /// `; dead` suffix so check_classification.py can distinguish intentional
    /// unreachable entries from real dead-label bugs.
    pub dead_entries: &'a HashSet<u32>,
    /// When true, omit NASM encoding hints (strict, nosplit, byte/dword 0+)
    /// and always emit instructions as text rather than raw bytes.
    /// Output is more readable but not bit-identical on reassembly.
    pub loose_encoding: bool,
}

fn bits_for(off: usize, bit16: &BTreeSet<usize>) -> u32 {
    if bit16.contains(&off) { 16 } else { 32 }
}

/// Generate all output files into `out_dir`.
pub fn generate_output(asm_string: &str, out_dir: &Path, base_va: u32) -> Result<()> {
    std::fs::create_dir_all(out_dir).context("create output dir")?;

    let asm_path = out_dir.join("firmware.nasm");
    let lds_path = out_dir.join("firmware.lds");
    let mk_path = out_dir.join("Makefile");

    std::fs::write(&asm_path, asm_string)
        .with_context(|| format!("Writing {}", asm_path.display()))?;
    write_lds(&lds_path, base_va)?;
    write_makefile(&mk_path)?;

    println!("Generated: {}", asm_path.display());
    println!("Generated: {}", lds_path.display());
    println!("Generated: {}", mk_path.display());

    Ok(())
}

// ─── assembly ────────────────────────────────────────────────────────────────

/// Emit `slice` as `db`/`dd` directives, substituting any known firmware VA
/// appearing as a 4-byte little-endian value in the instruction bytes with a
/// `dd symbol` reference. Used for instructions that NASM would not
/// re-encode to the original firmware bytes, and for branches to targets
/// that have no label.
fn emit_raw_with_syms(
    slice: &[u8],
    insn: &iced_x86::Instruction,
    sym: &SymbolMap,
    comment: &str,
    out: &mut String,
) {
    let mem_va = find_absolute_mem_ref(insn, |v| sym.is_known_va(v));
    let imm_va = find_va_immediate(insn, |v| sym.is_known_va(v));
    let addr_va = mem_va.or(imm_va);

    let va_pos: Option<usize> = addr_va.and_then(|va| {
        let bytes = va.to_le_bytes();
        slice.windows(4).position(|w| w == bytes)
    });

    let mut first_line = true;
    let emit_comment = |line: &mut String, cmt: &str| {
        if !cmt.is_empty() {
            write!(line, "  ; {cmt}").unwrap();
        }
    };

    if let Some(pos) = va_pos {
        let va = addr_va.unwrap();
        let sym_name = sym.name_for(va).unwrap_or_else(|| format!("{va:#010x}"));

        if pos > 0 {
            let hex: Vec<String> = slice[..pos].iter().map(|b| format!("{b:#04x}")).collect();
            let mut line = format!("\tdb\t{}", hex.join(", "));
            if first_line {
                emit_comment(&mut line, comment);
                first_line = false;
            }
            writeln!(out, "{line}").unwrap();
        }
        {
            let mut line = format!("\tdd\t{sym_name}");
            if first_line {
                emit_comment(&mut line, comment);
                first_line = false;
            }
            writeln!(out, "{line}").unwrap();
        }
        if pos + 4 < slice.len() {
            let hex: Vec<String> = slice[pos + 4..]
                .iter()
                .map(|b| format!("{b:#04x}"))
                .collect();
            let mut line = format!("\tdb\t{}", hex.join(", "));
            if first_line {
                emit_comment(&mut line, comment);
            }
            writeln!(out, "{line}").unwrap();
        }
    } else {
        let hex: Vec<String> = slice.iter().map(|b| format!("{b:#04x}")).collect();
        let mut line = format!("\tdb\t{}", hex.join(", "));
        emit_comment(&mut line, comment);
        writeln!(out, "{line}").unwrap();
    }
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

/// Read `N` consecutive little-endian dwords starting at `off`.
fn read_dwords<const N: usize>(b: &[u8], off: usize) -> [u32; N] {
    std::array::from_fn(|i| read_u32_le(b, off + i * 4))
}

/// Emit `name equ va` for each symbol under a `; heading` comment, names
/// padded to one column. Emits nothing when `syms` is empty.
fn emit_equ_block(out: &mut String, heading: &str, syms: Vec<(u32, &str)>) {
    if syms.is_empty() {
        return;
    }
    let names: Vec<String> = syms.iter().map(|&(_, n)| sanitize_sym(n)).collect();
    let col = names.iter().map(String::len).max().unwrap_or(0) + 1;
    writeln!(out, "; {heading}").unwrap();
    for ((va, _), name) in syms.iter().zip(&names) {
        writeln!(out, "{name:<col$}equ {va:#010x}").unwrap();
    }
    writeln!(out).unwrap();
}

pub fn build_asm_string(ctx: &OutputContext) -> String {
    let mut out = String::with_capacity(64 * 1024 * 1024);

    let sym_map = SymbolMap {
        by_va: ctx.symbols,
        labels: &ctx.annotations.labels,
        auto_labels: ctx.auto_labels,
        name_strings: ctx.name_strings,
        plain_name_strings: ctx.plain_name_strings,
    };

    // symtab_entries is already keyed by content offset; use it directly.
    let symtab_by_off = ctx.symtab_entries;
    let smv_by_off = ctx.smv_entries;

    let callers = collect_callers(ctx);

    // Reverse name→VA map used by the table-size expression emitter.
    let name_to_va: std::collections::HashMap<&str, u32> = ctx
        .symbols
        .iter()
        .map(|(&va, sym)| (sym.name.as_str(), va))
        .collect();

    writeln!(out, "; vim: ft=nasm").unwrap();
    writeln!(out, "; firmware.nasm: generated by mbm-decompiler").unwrap();
    writeln!(
        out,
        "; Do not edit: regenerate with `cargo run -- <firmware.bin>`"
    )
    .unwrap();
    writeln!(out).unwrap();
    writeln!(out, "BITS 32").unwrap();
    writeln!(out).unwrap();
    // VxWorks symbol table entry macro: 16-byte struct (name_ptr, value, type_word, last).
    writeln!(out, "VXSYM_TEXT\tequ 0x00050000").unwrap();
    writeln!(out, "VXSYM_DATA\tequ 0x00070000").unwrap();
    writeln!(out, "VXSYM_BSS\tequ 0x00090000").unwrap();
    writeln!(out, "%macro VXSYM 4").unwrap();
    writeln!(out, "\tdd\t%1").unwrap();
    writeln!(out, "\tdd\t%2").unwrap();
    writeln!(out, "\tdd\t%3").unwrap();
    writeln!(out, "\tdd\t%4").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // SMV: Software Management Variable entry (24-byte struct).
    writeln!(
        out,
        "; SMV: Software Management Variable entry (24-byte struct)"
    )
    .unwrap();
    writeln!(out, "%macro SMV 6").unwrap();
    writeln!(out, "\tdd\t%1").unwrap();
    writeln!(out, "\tdd\t%2").unwrap();
    writeln!(out, "\tdd\t%3").unwrap();
    writeln!(out, "\tdd\t%4").unwrap();
    writeln!(out, "\tdd\t%5").unwrap();
    writeln!(out, "\tdd\t%6").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // Diab Data alignment NOPs. Using macros makes the intent clear and allows
    // grep/analysis tools to identify padding without decoding bytes.
    // NOP4/NOP7 additionally require macros because their redundant SIB byte
    // (index=ESP/none) cannot be expressed in standard NASM syntax.
    writeln!(out, "%macro NOP2 0").unwrap();
    writeln!(out, "\tdb\t0x8d, 0x36").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out, "%macro NOP3 0").unwrap();
    writeln!(out, "\tdb\t0x8d, 0x76, 0x00").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out, "%macro NOP4 0").unwrap();
    writeln!(out, "\tdb\t0x8d, 0x74, 0x26, 0x00").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out, "%macro NOP6 0").unwrap();
    writeln!(out, "\tdb\t0x8d, 0xb6, 0x00, 0x00, 0x00, 0x00").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out, "%macro NOP7 0").unwrap();
    writeln!(out, "\tdb\t0x8d, 0xb4, 0x26, 0x00, 0x00, 0x00, 0x00").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out, "%macro NOP_JMP 1").unwrap();
    writeln!(out, "\tjmp short %%nop_end").unwrap();
    writeln!(out, "\ttimes %1 nop").unwrap();
    writeln!(out, "%%nop_end:").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out, "%macro STUB_FUNC 0").unwrap();
    writeln!(out, "\tpush\tebp").unwrap();
    writeln!(out, "\tmov\tebp, esp").unwrap();
    writeln!(out, "\tmov\tesp, ebp").unwrap();
    writeln!(out, "\tpop\tebp").unwrap();
    writeln!(out, "\tret").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // EXT80: Diab software-FP 80-bit extended-precision constant triplet.
    // Memory layout: mant_lo (4B, bits 31:0), mant_hi (4B, bits 63:32,
    // integer bit at bit31), exp_word (4B, (sign<<31)|biased_exp, bias 16383).
    writeln!(out, "%macro EXT80 3").unwrap();
    writeln!(out, "\tdd\t%1\t\t\t; significand low (bits 31:0)").unwrap();
    writeln!(
        out,
        "\tdd\t%2\t\t\t; significand high (bits 63:32, integer bit at bit31)"
    )
    .unwrap();
    writeln!(out, "\tdd\t%3\t\t\t; (sign<<31)|biased_exp (bias 16383)").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // VC_ENTRY: one row of a vc_table_N structure (4 small-value dwords, terminated by -1×4).
    writeln!(out, "%macro VC_ENTRY 4").unwrap();
    writeln!(out, "\tdd\t%1, %2, %3, %4").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // EMU387_ENTRY: one row of the emu387 instruction emulator dispatch table {handler, opcode, flags, mask}.
    writeln!(out, "%macro EMU387_ENTRY 4").unwrap();
    writeln!(out, "\tdd\t%1, %2, %3, %4").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // EMU387_SENTINEL: 4-dword null terminator at the end of the emu387 dispatch table.
    writeln!(out, "%macro EMU387_SENTINEL 0").unwrap();
    writeln!(out, "\tdd\t0, 0, 0, 0").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // CTYPE_ENTRY: one row of the __ctype parameter-type dispatch table {descriptor, type_id, proc}.
    writeln!(out, "%macro CTYPE_ENTRY 3").unwrap();
    writeln!(out, "\tdd\t%1, %2, %3").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // PPP_ENTRY: one row of the VxWorks struct protent table {protocol_id, init, input, protrej, printpkt, name_ptr}.
    writeln!(out, "%macro PPP_ENTRY 6").unwrap();
    writeln!(out, "\tdd\t%1, %2, %3, %4, %5, %6").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // CMD_ENTRY: one row of a CLI command table {name_ptr, flags, cmd, usg, help, extra}.
    writeln!(out, "%macro CMD_ENTRY 6").unwrap();
    writeln!(out, "\tdd\t%1, %2, %3, %4, %5, %6").unwrap();
    writeln!(out, "%endmacro").unwrap();
    // CMD_SENTINEL: 6-dword null terminator at the end of a CMD_ENTRY table.
    writeln!(out, "%macro CMD_SENTINEL 0").unwrap();
    writeln!(out, "\ttimes 6 dd\t0x00000000").unwrap();
    writeln!(out, "%endmacro").unwrap();
    // CMD_GROUP: one row of a CLI command group table {name_ptr, flags, usg, subtable_ptr, d4, d5}.
    writeln!(out, "%macro CMD_GROUP 6").unwrap();
    writeln!(out, "\tdd\t%1, %2, %3, %4, %5, %6").unwrap();
    writeln!(out, "%endmacro").unwrap();
    // DIAG_ENTRY: one row of diagtbl {group, id, func, period, enabled}.
    writeln!(out, "%macro DIAG_ENTRY 5").unwrap();
    writeln!(out, "\tdd\t%1, %2, %3, %4, %5").unwrap();
    writeln!(out, "%endmacro").unwrap();
    // DIAG_SENTINEL: 5-dword null terminator at the end of a DIAG_ENTRY table.
    writeln!(out, "%macro DIAG_SENTINEL 0").unwrap();
    writeln!(out, "\ttimes 5 dd\t0x00000000").unwrap();
    writeln!(out, "%endmacro").unwrap();
    // STAT_ENTRY: one row of statTbl {0, name_ptr, stat_code, 0}.
    writeln!(out, "%macro STAT_ENTRY 2").unwrap();
    writeln!(out, "\tdd\t0, %1, %2, 0").unwrap();
    writeln!(out, "%endmacro").unwrap();
    // MBM_ENTRY: one row of mbm_table/blank_table {id, enabled, type, value, d4, d5}.
    writeln!(out, "%macro MBM_ENTRY 6").unwrap();
    writeln!(out, "\tdd\t%1, %2, %3, %4, %5, %6").unwrap();
    writeln!(out, "%endmacro").unwrap();
    // DIAG_PARAM: one row of diag_param_labels {group, id, name, count,
    // params[8], link}, given as group, id, name, the used params, link.
    // The count is the number of params given; the unused slots are zero.
    writeln!(out, "%macro DIAG_PARAM 4-12").unwrap();
    writeln!(out, "\tdd\t%1, %2, %3, %0 - 4").unwrap();
    writeln!(out, "\t%rotate 3").unwrap();
    writeln!(out, "\t%rep %0 - 4").unwrap();
    writeln!(out, "\tdd\t%1").unwrap();
    writeln!(out, "\t%rotate 1").unwrap();
    writeln!(out, "\t%endrep").unwrap();
    writeln!(out, "\ttimes 12 - %0 dd 0").unwrap();
    writeln!(out, "\tdd\t%1").unwrap();
    writeln!(out, "%endmacro").unwrap();
    // DIAG_PARAM_DEFAULT: catch-all entry: group=id=count=link=0, all 8 param slots identical.
    writeln!(out, "%macro DIAG_PARAM_DEFAULT 2").unwrap();
    writeln!(out, "\tdd\t0, 0, %1, 0, %2, %2, %2, %2, %2, %2, %2, %2, 0").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // VTABLE_ENTRY: one slot of a C++ virtual function table {vbase_offset, func}.
    writeln!(out, "%macro VTABLE_ENTRY 2").unwrap();
    writeln!(out, "\tdd\t%1, %2").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // SDR_ENTRY: 32-byte Sdrr record with a printable name.
    // {magic, d1, d2, d3, name_str}: name padded to 16 bytes with NUL.
    writeln!(out, "%macro SDR_ENTRY 5").unwrap();
    writeln!(out, "\tdd\t%1").unwrap();
    writeln!(out, "\tdd\t%2, %3, %4").unwrap();
    writeln!(out, "%%s:").unwrap();
    writeln!(out, "\tdb\t%5, 0").unwrap();
    writeln!(out, "\ttimes 16-($ - %%s) db 0").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // SDR_ENTRY_RAW: 32-byte Sdrr record without a printable name.
    // {magic, d1, d2, d3, val}: val is the first dword of the name field;
    // the remaining 12 bytes of the name field are all zeros.
    writeln!(out, "%macro SDR_ENTRY_RAW 5").unwrap();
    writeln!(out, "\tdd\t%1").unwrap();
    writeln!(out, "\tdd\t%2, %3, %4").unwrap();
    writeln!(out, "\tdd\t%5").unwrap();
    writeln!(out, "\ttimes 12 db 0").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // LM80_ENTRY: 64-byte Sdrr full-sensor record (magic 0x01015aa5).
    // {d1..d11, name_str}: 11 data dwords then 16-byte null-padded name.
    writeln!(out, "%macro LM80_ENTRY 12").unwrap();
    writeln!(out, "\tdd\t0x01015aa5").unwrap();
    writeln!(out, "\tdd\t%1, %2, %3, %4, %5, %6, %7, %8, %9, %10, %11").unwrap();
    writeln!(out, "%%s:").unwrap();
    writeln!(out, "\tdb\t%12, 0").unwrap();
    writeln!(out, "\ttimes 16-($ - %%s) db 0").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // FRU_ENTRY: one row of a FRU descriptor table {name_ptr, fru_code}.
    writeln!(out, "%macro FRU_ENTRY 2").unwrap();
    writeln!(out, "\tdd\t%1, %2").unwrap();
    writeln!(out, "%endmacro").unwrap();
    // FRU_SENTINEL: {0, code} terminator after the last FRU_ENTRY.
    writeln!(out, "%macro FRU_SENTINEL 1").unwrap();
    writeln!(out, "\tdd\t0x00000000, %1").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // PMUS_ENTRY: one row of pmuscmdtbl {command_code, handler, reserved},
    // with reserved zero.
    writeln!(out, "%macro PMUS_ENTRY 2").unwrap();
    writeln!(out, "\tdd\t%1, %2, 0").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // FL_DIR_ENTRY: one 32-byte row of flDirLayout
    // {base_offset, name[20], type, size_mask}.
    writeln!(out, "%macro FL_DIR_ENTRY 4").unwrap();
    writeln!(out, "\tdd\t%1").unwrap();
    writeln!(out, "%%n:").unwrap();
    writeln!(out, "\tdb\t%4, 0").unwrap();
    writeln!(out, "\ttimes 20-($ - %%n) db 0").unwrap();
    writeln!(out, "\tdd\t%2, %3").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // DISPATCH_ENTRY: 2-dword row of dumppkt_group_dispatch_tbl {group_id, handler}.
    writeln!(out, "%macro DISPATCH_ENTRY 2").unwrap();
    writeln!(out, "\tdd\t%1, %2").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // DBELEMENT_ENTRY: 5-dword row of dbElementLkup {id, f2, f3, f4, handler}.
    writeln!(out, "%macro DBELEMENT_ENTRY 5").unwrap();
    writeln!(out, "\tdd\t%1, %2, %3, %4, %5").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // PCO_CMD_ENTRY: 3-dword row of PcoCmdTbl {cmd_code, handler, 0}.
    writeln!(out, "%macro PCO_CMD_ENTRY 2").unwrap();
    writeln!(out, "\tdd\t%1, %2, 0").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // PCO_CMD_SENTINEL: all-zero terminator at end of PcoCmdTbl.
    writeln!(out, "%macro PCO_CMD_SENTINEL 0").unwrap();
    writeln!(out, "\tdd\t0, 0, 0").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // OCP_ENTRY: 3-dword row of ocp_initialized table {type_code, 0, handler}.
    writeln!(out, "%macro OCP_ENTRY 2").unwrap();
    writeln!(out, "\tdd\t%1, 0, %2").unwrap();
    writeln!(out, "%endmacro").unwrap();
    writeln!(out).unwrap();
    // BSS symbols live in RAM (outside firmware image); define as absolute equates
    // so VXSYM entries and data dd references can use their names.
    let bss_syms = (ctx.symbols.values())
        .filter(|s| s.sym_type == SYM_TYPE_BSS)
        .map(|s| (s.va, s.name.as_str()));
    emit_equ_block(
        &mut out,
        "BSS symbols (RAM addresses, outside firmware image)",
        bss_syms.collect(),
    );

    // Annotation labels outside the firmware VA range (e.g. BSS/RAM variables)
    // are substituted into code but need an `equ` definition to be resolved.
    let mut ext_labels: Vec<(u32, &str)> = (ctx.annotations.labels.iter())
        .filter(|&(&va, _)| !ctx.fw.contains_va(va))
        .map(|(&va, name)| (va, name.as_str()))
        .collect();
    ext_labels.sort_unstable();
    emit_equ_block(
        &mut out,
        "Annotation labels outside firmware image (RAM addresses)",
        ext_labels,
    );

    writeln!(out, "section .text align=1").unwrap();
    writeln!(out).unwrap();

    // Build the instruction-length map for code offsets.
    let insn_map = build_insn_map(ctx.fw, ctx.code_offsets, ctx.bit16_code_offsets);
    let (fpu_f64_addrs, fpu_f32_addrs) = collect_fpu_float_targets(&insn_map, ctx);

    let content = &ctx.fw.content;
    let len = content.len();
    let mut off = 0usize;
    let mut last_was_code = false;
    let mut current_bits: u32 = 32;
    // Tracks the raw VxWorks symbol name of the most recently emitted global label.
    // Used to gate VC_ENTRY emission to vc_table_* regions.
    let mut current_sym_name = String::new();
    let mut current_sym_start_va = 0u32;
    // True only when the current vc_table_* symbol contains a 0xffffffff×4 sentinel row.
    // Prevents uniform-value padding blocks from being misidentified as VC_ENTRY rows.
    let mut current_sym_has_vc_sentinel = false;
    // True when the previous data emission was a float triplet, which allows the last
    // triplet in a run to be annotated without requiring a lookahead.
    let mut in_float_run = false;
    let mut last_was_cmd_row = false;
    let mut last_was_diag_entry = false;
    let mut last_was_emu387_entry = false;
    let mut last_was_fru_entry = false;

    while off < len {
        let va = ctx.fw.offset_to_va(off);

        if let Some(sym) = ctx.symbols.get(&va) {
            let raw_name = ctx.annotations.function_name(va, &sym.name);
            let name = sanitize_sym(raw_name);
            current_sym_name = sym.name.clone();
            current_sym_start_va = va;
            // Scan the symbol extent for a 0xffffffff×4 sentinel to validate vc_table_* regions.
            current_sym_has_vc_sentinel = if current_sym_name.starts_with("vc_table") {
                let sym_start_off = off;
                let sym_end_off = ctx
                    .symbols
                    .range((std::ops::Bound::Excluded(va), std::ops::Bound::Unbounded))
                    .next()
                    .and_then(|(&next_va, _)| ctx.fw.va_to_offset(next_va))
                    .unwrap_or(len);
                let sentinel = [0xffu8; 16];
                (sym_start_off..sym_end_off.saturating_sub(15))
                    .step_by(4)
                    .any(|o| content[o..o + 16] == sentinel)
            } else {
                false
            };
            writeln!(out).unwrap();

            if let Some(desc) = ctx
                .annotations
                .functions
                .get(&va)
                .and_then(|f| f.description.as_deref())
            {
                writeln!(out, "; {name}: {desc}").unwrap();
            } else {
                writeln!(out, "; {name} [{va:#010x}]").unwrap();
            }

            // Cross-reference comment: list call sites (up to 6, then "+N more").
            // Show the enclosing function name when available.
            if let Some(sites) = callers.get(&va) {
                const MAX_SHOWN: usize = 6;
                let shown: Vec<String> = sites
                    .iter()
                    .take(MAX_SHOWN)
                    .map(|&cva| {
                        // Walk backwards to find the nearest named function.
                        match ctx.symbols.range(..=cva).next_back() {
                            Some((&fva, s)) => {
                                let fname =
                                    sanitize_sym(ctx.annotations.function_name(fva, &s.name));
                                format!("{fname}+{:#x}", cva - fva)
                            }
                            None => format!("{cva:#010x}"),
                        }
                    })
                    .collect();
                let tail = if sites.len() > MAX_SHOWN {
                    format!(" (+{} more)", sites.len() - MAX_SHOWN)
                } else {
                    String::new()
                };
                writeln!(out, "; xref: {}{}", shown.join(", "), tail).unwrap();
            }

            writeln!(out, "global\t{name}").unwrap();
            writeln!(out, "{name}:").unwrap();
        } else if sym_map.auto_labels.contains(&va) {
            // Branch target: use annotation label if present, else auto-generate.
            let name = sym_map.name_for(va).unwrap_or_else(|| label_for_va(va));
            if ctx.dead_entries.contains(&va) {
                writeln!(out, "{}:  ; dead", name).unwrap();
            } else {
                writeln!(out, "{}:", name).unwrap();
            }
        } else if ctx.annotations.labels.contains_key(&va) {
            // Annotation-label-only VA (not a VxWorks symbol, not an auto label):
            // still needs its definition emitted.
            let name = sanitize_sym(ctx.annotations.labels.get(&va).unwrap());
            writeln!(out, "{}:", name).unwrap();
        } else if sym_map.name_strings.contains_key(&va)
            || sym_map.plain_name_strings.contains_key(&va)
        {
            // Name string label: emit here so the label is defined even when
            // has_label_inside prevents the .asciz emitter from running.
            let lbl = sym_map.name_for(va).unwrap();
            writeln!(out, "{}:", lbl).unwrap();
        }

        // ── Annotation comment ─────────────────────────────────────────────
        if let Some(cmt) = ctx.annotations.comment(va) {
            writeln!(out, "\t; {cmt}").unwrap();
        }

        if let Some(&insn_len) = insn_map.get(&off) {
            let bits = bits_for(off, ctx.bit16_code_offsets);
            if bits != current_bits {
                writeln!(out, "\nBITS {bits}").unwrap();
                current_bits = bits;
            }
            // Code: disassemble and emit, unless a label falls inside the instruction's
            // bytes; that would make the label unreachable.
            if !has_label_inside(off, insn_len, ctx, &sym_map) {
                let slice = &content[off..off + insn_len];
                let insn = decode_insn_bits(slice, va, bits);
                if !insn.is_invalid() {
                    // LEA ESI alignment NOPs: emit via NOPn macro. padding_nop_len also
                    // matches 0x90 and jmp-over-NOP runs, which stay as they are.
                    if slice[0] == 0x8d && padding_nop_len(slice) == insn_len {
                        writeln!(out, "\tNOP{insn_len}").unwrap();
                        off += insn_len;
                        last_was_code = true;
                        continue;
                    }
                    // NOP_JMP: `jmp short +N` where all N bytes after the jump
                    // are 0x90 NOPs already in code_offsets (gap-filled).
                    // Dead labels (from discover_uncovered_code with no inbound ref)
                    // inside the span are allowed; they are absorbed by the macro.
                    if let [0xeb, n] = slice {
                        let n = *n as usize;
                        let total = 2 + n;
                        let has_live_label_inside = (1..total).any(|k| {
                            let va = ctx.fw.offset_to_va(off) + k as u32;
                            (ctx.symbols.contains_key(&va)
                                || ctx.annotations.labels.contains_key(&va)
                                || sym_map.is_known_va(va))
                                && !ctx.dead_entries.contains(&va)
                        });
                        if n > 0
                            && off + total <= content.len()
                            && !has_live_label_inside
                            && content[off + 2..off + total].iter().all(|&b| b == 0x90)
                            && (off + 2..off + total).all(|o| insn_map.contains_key(&o))
                        {
                            writeln!(out, "\tNOP_JMP {n}").unwrap();
                            off += total;
                            last_was_code = true;
                            continue;
                        }
                    }
                    let formatted =
                        format_instruction(&insn, &sym_map, slice, bits, ctx.loose_encoding);
                    let raw_hex: String = slice
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(" ");
                    // If a branch/call target has no label, NASM emits an
                    // R_386_PC8/PC32 relocation against the NULL symbol, which
                    // the linker cannot resolve. Force raw bytes in that case.
                    let force_raw = !ctx.loose_encoding
                        && (insn.mnemonic() == iced_x86::Mnemonic::Jmp
                            || is_conditional_branch(&insn)
                            || is_call(&insn))
                        && get_branch_target(&insn).is_some_and(|t| sym_map.name_for(t).is_none());
                    if ctx.loose_encoding
                        || (!force_raw && nasm_re_encodes_identically(slice, va, bits))
                    {
                        // Align the hex comment at tab-stop column 56.
                        // Compute visual column by simulating 8-stop tab expansion.
                        let vis: usize = formatted.chars().fold(0, |col, c| {
                            if c == '\t' {
                                ((col / 8) + 1) * 8
                            } else {
                                col + 1
                            }
                        });
                        let tabs = 7usize.saturating_sub(vis / 8).max(1);
                        writeln!(out, "{formatted}{}\t; {raw_hex}", "\t".repeat(tabs - 1)).unwrap();
                    } else {
                        // NASM would re-encode differently (shorter, prefix-swap,
                        // opcode alias, etc.). Emit original bytes verbatim.
                        let cmt = format!("{}  [{}]", formatted.trim(), raw_hex);
                        emit_raw_with_syms(slice, &insn, &sym_map, &cmt, &mut out);
                    }
                    off += insn_len;
                    last_was_code = true;
                    continue;
                }
            }
            // Label inside instruction: emit ALL insn_len bytes as db, injecting
            // intermediate labels at the exact byte positions. This guarantees the
            // outer instruction contributes exactly insn_len bytes; if we fell back
            // to the byte-at-a-time loop the inner BFS instruction might extend past
            // the outer boundary, consuming bytes from the next instruction.
            for k in 0..insn_len {
                let inner_va = ctx.fw.offset_to_va(off + k);
                if k > 0 {
                    // The label at k=0 was already emitted by the top-of-loop block.
                    if let Some(s) = ctx.symbols.get(&inner_va) {
                        let raw_name = ctx.annotations.function_name(inner_va, &s.name);
                        let name = sanitize_sym(raw_name);
                        writeln!(out, "\nglobal\t{name}").unwrap();
                        writeln!(out, "{name}:").unwrap();
                    } else if let Some(lname) = ctx.annotations.labels.get(&inner_va) {
                        writeln!(out, "{}:", sanitize_sym(lname)).unwrap();
                    } else if sym_map.auto_labels.contains(&inner_va) {
                        writeln!(out, "{}:", label_for_va(inner_va)).unwrap();
                    }
                    if let Some(cmt) = ctx.annotations.comment(inner_va) {
                        writeln!(out, "\t; {cmt}").unwrap();
                    }
                }
                emit_byte(content[off + k], &mut out);
            }
            off += insn_len;
            last_was_code = true;
            continue;
        } else {
            if last_was_code && !ctx.symbols.contains_key(&va) {
                writeln!(out, "; data").unwrap();
            }
            last_was_code = false;
            // Capture then reset float-run state. Reset here so stale `true`
            // cannot persist across an intervening code section or across
            // NOP/zero/VC_ENTRY `continue` paths. The captured value
            // is passed to the triplet check so consecutive triplets are still
            // recognized as a run.
            let prev_in_float_run = in_float_run;
            in_float_run = false;

            // SMV entry: 24-byte software management variable record.
            if let Some(entry) = smv_by_off.get(&off)
                && off + 24 <= len
                && !has_label_inside(off, 24, ctx, &sym_map)
            {
                let name_ptr_arg = sym_map
                    .name_for(entry.name_ptr)
                    .unwrap_or_else(|| format!("{:#010x}", entry.name_ptr));
                let getter_arg = sym_map
                    .name_for(entry.getter)
                    .unwrap_or_else(|| format!("{:#010x}", entry.getter));
                let type_arg = format!("{:#010x}", entry.type_flags);
                let validator_arg = sym_map
                    .name_for(entry.validator)
                    .unwrap_or_else(|| format!("{:#010x}", entry.validator));
                let setter_arg = sym_map
                    .name_for(entry.setter)
                    .unwrap_or_else(|| format!("{:#010x}", entry.setter));
                let init_arg = if entry.initializer == 0 {
                    "0".to_string()
                } else {
                    sym_map
                        .name_for(entry.initializer)
                        .unwrap_or_else(|| format!("{:#010x}", entry.initializer))
                };
                writeln!(out, "\tSMV\t{name_ptr_arg}, {getter_arg}, {type_arg}, {validator_arg}, {setter_arg}, {init_arg}").unwrap();
                off += 24;
                continue;
            }

            // Symtab entry: 16-byte VxWorks symbol record.
            if let Some(entry) = symtab_by_off.get(&off)
                && off + 16 <= len
                && !has_label_inside(off, 16, ctx, &sym_map)
            {
                let type_arg = match entry.type_word {
                    0x0005_0000 => "VXSYM_TEXT".to_string(),
                    0x0007_0000 => "VXSYM_DATA".to_string(),
                    0x0009_0000 => "VXSYM_BSS".to_string(),
                    other => format!("{other:#010x}"),
                };
                let name_ptr_arg = sym_map
                    .name_for(entry.name_ptr)
                    .unwrap_or_else(|| format!("{:#010x}", entry.name_ptr));
                let value_name = sym_map
                    .name_for(entry.value)
                    .unwrap_or_else(|| format!("{:#010x}", entry.value));
                let last_arg = if entry.last_word == 0 {
                    "0".to_string()
                } else {
                    sym_map
                        .name_for(entry.last_word)
                        .unwrap_or_else(|| format!("{:#010x}", entry.last_word))
                };
                writeln!(
                    out,
                    "\tVXSYM\t{name_ptr_arg}, {value_name}, {type_arg}, {last_arg}"
                )
                .unwrap();
                off += 16;
                continue;
            }
            // _identifier\0 string: emit as .asciz with a VA-unique label.
            // Skip if any label falls inside the string bytes; those intermediate
            // bytes need individual labels that .asciz would silently swallow.
            if let Some(name) = ctx.name_strings.get(&va) {
                let str_len = name.len() + 2; // '_' + name + NUL
                // Label was already emitted at top of loop; only emit .asciz when
                // no other label falls inside the string bytes.
                if off + str_len <= len && !has_label_inside(off, str_len, ctx, &sym_map) {
                    writeln!(out, "\tdb\t\"_{name}\", 0").unwrap();
                    off += str_len;
                    continue;
                }
            }
            // Plain identifier\0 string (no leading '_') referenced by SMV entries.
            if let Some(name) = ctx.plain_name_strings.get(&va) {
                let str_len = name.len() + 1; // name + NUL
                if off + str_len <= len && !has_label_inside(off, str_len, ctx, &sym_map) {
                    writeln!(out, "\tdb\t\"{name}\", 0").unwrap();
                    off += str_len;
                    continue;
                }
            }
            // Table-size expression: when this is the first dword of a symbol
            // whose name is <base>Size / <base>Cnt / <base>Count / <base>Len /
            // <base>Length / <base>Num, <base> precedes it, and the value
            // divides (this_va - base_va) into a byte count or a power-of-two row
            // size of at least 4, emit a NASM expression instead of a raw literal
            // so the size stays live.
            if va == current_sym_start_va
                && off.is_multiple_of(4)
                && off + 4 <= len
                && !has_label_inside(off, 4, ctx, &sym_map)
            {
                let word = read_u32_le(content, off);
                let size_expr = ["Size", "Cnt", "Count", "Len", "Length", "Num"]
                    .iter()
                    .find_map(|&suffix| {
                        let base = current_sym_name.strip_suffix(suffix)?;
                        let &base_va = name_to_va.get(base)?;
                        let diff = va.checked_sub(base_va).filter(|&d| d != 0)?;
                        let div = diff.checked_div(word)?;
                        if diff % word == 0 && (div == 1 || div >= 4 && div.is_power_of_two()) {
                            // Name the labels as emitted, not the raw VxWorks
                            // names, which an annotation or sanitize_sym may
                            // have changed.
                            let label =
                                |va, raw| sanitize_sym(ctx.annotations.function_name(va, raw));
                            let this = label(current_sym_start_va, &current_sym_name);
                            let base = label(base_va, base);
                            Some(if div == 1 {
                                format!("({this} - {base})")
                            } else {
                                format!("({this} - {base}) / {div}")
                            })
                        } else {
                            None
                        }
                    });
                if let Some(expr) = size_expr {
                    writeln!(out, "\tdd\t{expr}").unwrap();
                    off += 4;
                    continue;
                }
            }

            // C string literal: when code references this VA as a pointer (e.g.
            // `push OFFSET addr` before printf), and the bytes form a valid
            // printable C string, emit as db "...", 0.
            // For labeled VAs (referenced by code): minimum 2 chars.
            // For unlabeled VAs embedded in data: minimum 4 chars to reduce
            // false positives from short byte coincidences.
            // Suppress C-string detection when the 4 bytes at this aligned offset
            // form a valid firmware VA; those are function/data pointers, not strings.
            let looks_like_ptr = off.is_multiple_of(4)
                && off + 4 <= len
                && !has_label_inside(off, 4, ctx, &sym_map)
                && {
                    let w = read_u32_le(content, off);
                    ctx.fw.contains_va(w)
                };
            // Struct-table symbols use fixed-width macro rows; bytes that look
            // like short strings are field values, not embedded string literals.
            let in_struct_table = off.is_multiple_of(4)
                && matches!(
                    current_sym_name.as_str(),
                    "dumppkt_group_dispatch_tbl"
                        | "dbElementLkup"
                        | "PcoCmdTbl"
                        | "ocp_initialized"
                );
            // A VA with a VxWorks symbol, auto label, or annotation label is
            // high-confidence: a short printable+NUL run there is a string
            // (e.g. facility tags FAC_SMG="SMG", FAC_PMUS="SRV", or a bare "\n"
            // printf fragment), so allow a single char.
            let va_is_labeled = sym_map.auto_labels.contains(&va)
                || ctx.annotations.labels.contains_key(&va)
                || ctx.symbols.contains_key(&va);
            // In a null-terminated string pool the byte immediately before the
            // current offset is 0x00 (end of a prior string), so short entries
            // like "%d" are unambiguously strings, not data coincidences.
            let prev_is_nul = off > 0 && content[off - 1] == 0x00;
            let min_str_len = if va_is_labeled {
                1
            } else if prev_is_nul {
                2
            } else {
                4
            };
            if !looks_like_ptr && !in_struct_table {
                if let Some(str_total_len) = cstring_len(content, off, min_str_len, is_db_text_byte)
                    && off + str_total_len <= len
                {
                    // Find first interior label that should split this string.
                    let base_va = ctx.fw.offset_to_va(off);
                    let split =
                        (1..str_total_len as u32).find(|&k| sym_map.is_known_va(base_va + k));
                    if let Some(k) = split {
                        // Emit bytes up to the split label without a NUL terminator.
                        let s = escape_for_nasm(&content[off..off + k as usize]);
                        writeln!(out, "\tdb\t{s}").unwrap();
                        off += k as usize;
                    } else {
                        let s = escape_for_nasm(&content[off..off + str_total_len - 1]);
                        writeln!(out, "\tdb\t{s}, 0").unwrap();
                        off += str_total_len;
                    }
                    continue;
                }
                // Non-NUL-terminated string: emit as a bare db string when the
                // printable run is long enough to be unambiguously a string.
                // Minimum 12 chars to keep false-positive risk low.
                let str_len = text_run_len(content, off, is_db_text_byte);
                if str_len >= 12 {
                    let base_va = ctx.fw.offset_to_va(off);
                    let split = (1..str_len as u32).find(|&k| sym_map.is_known_va(base_va + k));
                    let emit_len = split.map(|k| k as usize).unwrap_or(str_len);
                    let s = escape_for_nasm(&content[off..off + emit_len]);
                    writeln!(out, "\tdb\t{s}").unwrap();
                    off += emit_len;
                    continue;
                }
            }

            // VC_ENTRY: 4-dword row of a vc_table_N structure.
            // Each dword is a small value (< 0x1000) or the row terminator (0xffffffff).
            // Only emit inside vc_table_* symbol regions to avoid false positives.
            if current_sym_name.starts_with("vc_table")
                && current_sym_has_vc_sentinel
                && off.is_multiple_of(4)
                && off + 16 <= len
                && !insn_map.contains_key(&(off + 4))
                && !insn_map.contains_key(&(off + 8))
                && !insn_map.contains_key(&(off + 12))
                && !has_label_inside(off, 16, ctx, &sym_map)
            {
                let d: [u32; 4] = read_dwords(content, off);
                if d.iter().all(|&w| w == 0xffffffff || w < 0x1000) {
                    let args = d.map(|w| {
                        if w == 0xffffffff {
                            "-1".to_string()
                        } else {
                            w.to_string()
                        }
                    });
                    writeln!(
                        out,
                        "\tVC_ENTRY\t{}, {}, {}, {}",
                        args[0], args[1], args[2], args[3]
                    )
                    .unwrap();
                    off += 16;
                    continue;
                }
            }

            // EMU387_ENTRY: 4-dword row of the emu387 instruction emulator dispatch table.
            // Layout: {mnemonic_ptr, opcode, flags, mask}
            // d[0] → 2-12 char alphanumeric NUL-terminated mnemonic (e.g. "AAD\0", "FSTP\0").
            // d[1] → opcode in (0, 0x1000); d[2] top nibble non-zero; d[3] non-zero.
            // d[2] flag bits vary by entry class (bit 28–31 used); no single bit is universal.
            if off % 4 == 0 && off + 16 <= len && !has_named_label_inside(off, 16, ctx) {
                let d: [u32; 4] = read_dwords(content, off);
                let is_mnemonic = ctx.fw.va_to_offset(d[0]).map_or(false, |str_off| {
                    let bytes = &content[str_off..];
                    match bytes.iter().position(|&b| b == 0) {
                        Some(n) if n >= 2 && n <= 12 => bytes[..n]
                            .iter()
                            .all(|&b| b.is_ascii_alphanumeric() || b == b' '),
                        _ => false,
                    }
                });
                let is_emul_entry = is_mnemonic
                    && d[1] > 0
                    && d[1] < 0x1000
                    && (d[2] & 0xf0000000 != 0)
                    && d[3] != 0;
                if is_emul_entry {
                    let handler = sym_map
                        .name_for(d[0])
                        .unwrap_or_else(|| format!("{:#010x}", d[0]));
                    writeln!(
                        out,
                        "\tEMU387_ENTRY\t{handler}, {:#010x}, {:#010x}, {:#010x}",
                        d[1], d[2], d[3]
                    )
                    .unwrap();
                    last_was_emu387_entry = true;
                    off += 16;
                    continue;
                }
            }

            // CTYPE_ENTRY: 3-dword row of the __ctype parameter-type dispatch table.
            // Layout: {descriptor_ptr, type_id, proc_func}
            // d[0] → firmware VA (descriptor); d[2] → named proc_* handler function.
            if off.is_multiple_of(4) && off + 12 <= len && !has_label_inside(off, 12, ctx, &sym_map)
            {
                let d: [u32; 3] = read_dwords(content, off);
                let d2_name = sym_map.name_for(d[2]);
                let is_ctype_entry = ctx.fw.contains_va(d[0])
                    && ctx.fw.contains_va(d[2])
                    && d2_name.as_deref().is_some_and(|n| n.starts_with("proc_"));
                if is_ctype_entry {
                    let d0 = sym_map
                        .name_for(d[0])
                        .unwrap_or_else(|| format!("{:#010x}", d[0]));
                    writeln!(
                        out,
                        "\tCTYPE_ENTRY\t{d0}, {:#010x}, {}",
                        d[1],
                        d2_name.unwrap()
                    )
                    .unwrap();
                    off += 12;
                    continue;
                }
            }

            // PPP_ENTRY: 6-dword struct protent row {protocol_id, init, input, protrej, printpkt, name_ptr}.
            // d[0] → protocol_id (0 < x < 0x10000); d[1..4] → named TEXT handlers; d[5] → name string VA.
            if off.is_multiple_of(4) && off + 24 <= len && !has_named_label_inside(off, 24, ctx) {
                let d: [u32; 6] = read_dwords(content, off);
                let is_ppp_entry = d[0] > 0
                    && d[0] < 0x10000
                    && (1..5).all(|i| ctx.symbols.contains_key(&d[i]))
                    && ctx.fw.contains_va(d[5]);
                if is_ppp_entry {
                    let base_va = ctx.fw.offset_to_va(off);
                    emit_inner_label_equs(
                        &mut out,
                        &sym_map,
                        base_va,
                        24,
                        &current_sym_name,
                        current_sym_start_va,
                    );
                    let name = sym_map
                        .name_for(d[5])
                        .unwrap_or_else(|| format!("{:#010x}", d[5]));
                    let funcs: Vec<String> = (1..5)
                        .map(|i| {
                            sym_map
                                .name_for(d[i])
                                .unwrap_or_else(|| format!("{:#010x}", d[i]))
                        })
                        .collect();
                    writeln!(
                        out,
                        "\tPPP_ENTRY\t{:#010x}, {}, {}",
                        d[0],
                        funcs.join(", "),
                        name
                    )
                    .unwrap();
                    off += 24;
                    continue;
                }
            }

            // CMD_ENTRY: 6-dword CLI command table row {name_ptr, access_flags, cmd, usg, help, extra}.
            // d[2] → cmd_* handler; d[3] → usg_* usage string; d[4] → help_* help handler.
            // These rows emit no interior equs, so reject any label inside.
            if off.is_multiple_of(4) && off + 24 <= len && !has_label_inside(off, 24, ctx, &sym_map)
            {
                let d: [u32; 6] = read_dwords(content, off);
                let n2 = sym_map.name_for(d[2]);
                let n3 = sym_map.name_for(d[3]);
                let n4 = sym_map.name_for(d[4]);
                let is_cmd_entry = ctx.fw.contains_va(d[0])
                    && n2.as_deref().is_some_and(|n| n.starts_with("cmd_"))
                    && n3.as_deref().is_some_and(|n| n.starts_with("usg_"))
                    && n4.as_deref().is_some_and(|n| n.starts_with("help_"));
                if is_cmd_entry {
                    let d0 = sym_map
                        .name_for(d[0])
                        .unwrap_or_else(|| format!("{:#010x}", d[0]));
                    writeln!(
                        out,
                        "\tCMD_ENTRY\t{d0}, {:#010x}, {}, {}, {}, {:#010x}",
                        d[1],
                        n2.unwrap(),
                        n3.unwrap(),
                        n4.unwrap(),
                        d[5]
                    )
                    .unwrap();
                    last_was_cmd_row = true;
                    off += 24;
                    continue;
                }
            }

            // CMD_GROUP: 6-dword CLI command group table row {name_ptr, flags, usg, subtable_ptr, d4, d5}.
            // d[2] → usg_* usage string; d[3] → pointer to CMD_ENTRY subtable.
            // These rows emit no interior equs, so reject any label inside.
            if off.is_multiple_of(4) && off + 24 <= len && !has_label_inside(off, 24, ctx, &sym_map)
            {
                let d: [u32; 6] = read_dwords(content, off);
                let n2 = sym_map.name_for(d[2]);
                let is_cmd_group = ctx.fw.contains_va(d[0])
                    && n2.as_deref().is_some_and(|n| n.starts_with("usg_"))
                    && ctx.fw.contains_va(d[3]);
                if is_cmd_group {
                    let d0 = sym_map
                        .name_for(d[0])
                        .unwrap_or_else(|| format!("{:#010x}", d[0]));
                    let d3 = sym_map
                        .name_for(d[3])
                        .unwrap_or_else(|| format!("{:#010x}", d[3]));
                    writeln!(
                        out,
                        "\tCMD_GROUP\t{d0}, {:#010x}, {}, {d3}, {:#010x}, {:#010x}",
                        d[1],
                        n2.unwrap(),
                        d[4],
                        d[5]
                    )
                    .unwrap();
                    last_was_cmd_row = true;
                    off += 24;
                    continue;
                }
            }

            // VTABLE_ENTRY: 2-dword C++ virtual function table slot {vbase_offset, func}.
            // Only emit within _vt$* symbol regions where d[1] is a named function and
            // d[0] is a small offset (<0x10000); this covers both zero and non-zero vbase
            // adjustments used by multiple-inheritance vtables.
            if current_sym_name.starts_with("_vt$")
                && off.is_multiple_of(4)
                && off + 8 <= len
                && !has_label_inside(off, 8, ctx, &sym_map)
            {
                let d0 = read_u32_le(content, off);
                let d1 = read_u32_le(content, off + 4);
                if d0 < 0x10000
                    && let Some(d1_name) = sym_map.name_for(d1)
                {
                    writeln!(out, "\tVTABLE_ENTRY\t{d0:#010x}, {d1_name}").unwrap();
                    off += 8;
                    continue;
                }
            }

            // FRU_SENTINEL: {0, code} terminator after the last FRU_ENTRY, with
            // 0 < code < 0x10000.
            if last_was_fru_entry
                && current_sym_name.starts_with("FRUS_")
                && off.is_multiple_of(4)
                && off + 8 <= len
            {
                let d0 = read_u32_le(content, off);
                let d1 = read_u32_le(content, off + 4);
                if d0 == 0 && d1 > 0 && d1 < 0x10000 {
                    writeln!(out, "\tFRU_SENTINEL\t{d1:#010x}").unwrap();
                    last_was_fru_entry = false;
                    off += 8;
                    continue;
                }
            }

            // FRU_ENTRY: 2-dword FRU descriptor table row {name_ptr, fru_code}.
            // Only emit within FRUS_* symbol regions.
            if current_sym_name.starts_with("FRUS_")
                && off.is_multiple_of(4)
                && off + 8 <= len
                && !has_label_inside(off, 8, ctx, &sym_map)
            {
                let d0 = read_u32_le(content, off);
                let d1 = read_u32_le(content, off + 4);
                if ctx.fw.contains_va(d0) && d1 < 0x10000 {
                    let d0_name = sym_map
                        .name_for(d0)
                        .unwrap_or_else(|| format!("{:#010x}", d0));
                    writeln!(out, "\tFRU_ENTRY\t{d0_name}, {d1:#010x}").unwrap();
                    last_was_fru_entry = true;
                    off += 8;
                    continue;
                }
            }

            // PMUS_ENTRY: 3-dword pmus command table row {command_code, handler, reserved}.
            // Only emit within pmuscmdtbl: d[0] is a large command code, d[1] is a named handler,
            // d[2] is reserved (0). Interior auto-labels in d[0] (split db bytes) use equ offsets.
            if current_sym_name == "pmuscmdtbl"
                && off.is_multiple_of(4)
                && off + 12 <= len
                && !has_named_label_inside(off, 12, ctx)
            {
                let d: [u32; 3] = read_dwords(content, off);
                if d[0] > 0x10000 && ctx.symbols.contains_key(&d[1]) && d[2] == 0 {
                    let base_va = ctx.fw.offset_to_va(off);
                    emit_inner_label_equs(
                        &mut out,
                        &sym_map,
                        base_va,
                        12,
                        &current_sym_name,
                        current_sym_start_va,
                    );
                    let handler = sym_map
                        .name_for(d[1])
                        .unwrap_or_else(|| format!("{:#010x}", d[1]));
                    writeln!(out, "\tPMUS_ENTRY\t{:#010x}, {}", d[0], handler).unwrap();
                    off += 12;
                    continue;
                }
            }

            // SDR_ENTRY / SDR_ENTRY_RAW: 32-byte Sdrr records.
            // Known named types (valid printable name): → SDR_ENTRY.
            // Known unnamed types (raw dword + 12 zero bytes): → SDR_ENTRY_RAW.
            if off.is_multiple_of(4) && off + 32 <= len && !has_named_label_inside(off, 32, ctx) {
                let magic = read_u32_le(content, off);
                if matches!(magic, 0x11015aa5 | 0x12015aa5 | 0xc0015aa5) {
                    let d1 = read_u32_le(content, off + 4);
                    let d2 = read_u32_le(content, off + 8);
                    let d3 = read_u32_le(content, off + 12);
                    let name_field = &content[off + 16..off + 32];
                    let valid_name = name_field.iter().position(|&b| b == 0).is_some_and(|nul| {
                        name_field[..nul]
                            .iter()
                            .all(|&b| (0x20..=0x7e).contains(&b))
                            && name_field[nul + 1..].iter().all(|&b| b == 0)
                    });
                    // Unnamed: first 4 bytes are a raw value, bytes 4..16 all zero.
                    let valid_raw = !valid_name && name_field[4..].iter().all(|&b| b == 0);
                    if valid_name || valid_raw {
                        let base_va = ctx.fw.offset_to_va(off);
                        emit_inner_label_equs(
                            &mut out,
                            &sym_map,
                            base_va,
                            32,
                            &current_sym_name,
                            current_sym_start_va,
                        );
                        if valid_name {
                            let nul = name_field.iter().position(|&b| b == 0).unwrap();
                            let name = escape_for_nasm(&name_field[..nul]);
                            writeln!(out, "\tSDR_ENTRY\t{magic:#010x}, {d1:#010x}, {d2:#010x}, {d3:#010x}, {name}").unwrap();
                        } else {
                            let val = read_u32_le(name_field, 0);
                            writeln!(out, "\tSDR_ENTRY_RAW\t{magic:#010x}, {d1:#010x}, {d2:#010x}, {d3:#010x}, {val:#010x}").unwrap();
                        }
                        off += 32;
                        continue;
                    }
                }
            }

            // LM80_ENTRY: 64-byte Sdrr full-sensor record (magic 0x01015aa5).
            // Layout: dd magic; dd d1..d11; 16-byte null-padded name.
            if off.is_multiple_of(4) && off + 64 <= len && !has_named_label_inside(off, 64, ctx) {
                let magic = read_u32_le(content, off);
                if magic == 0x01015aa5 {
                    let name_field = &content[off + 48..off + 64];
                    let valid_name = name_field.iter().position(|&b| b == 0).is_some_and(|nul| {
                        name_field[..nul]
                            .iter()
                            .all(|&b| (0x20..=0x7e).contains(&b))
                            && name_field[nul + 1..].iter().all(|&b| b == 0)
                    });
                    if valid_name {
                        let base_va = ctx.fw.offset_to_va(off);
                        emit_inner_label_equs(
                            &mut out,
                            &sym_map,
                            base_va,
                            64,
                            &current_sym_name,
                            current_sym_start_va,
                        );
                        let dwords: Vec<u32> =
                            (1..12).map(|i| read_u32_le(content, off + i * 4)).collect();
                        let nul = name_field.iter().position(|&b| b == 0).unwrap();
                        let name = escape_for_nasm(&name_field[..nul]);
                        write!(out, "\tLM80_ENTRY\t").unwrap();
                        for d in &dwords {
                            write!(out, "{d:#010x}, ").unwrap();
                        }
                        writeln!(out, "{name}").unwrap();
                        off += 64;
                        continue;
                    }
                }
            }

            // FL_DIR_ENTRY: 32-byte flash partition descriptor in flDirLayout.
            // Layout: dd base_offset; 20B null-padded name; dd type; dd size_mask.
            if current_sym_name == "flDirLayout"
                && off.is_multiple_of(4)
                && off + 32 <= len
                && !has_named_label_inside(off, 32, ctx)
            {
                let base_offset = read_u32_le(content, off);
                let name_field = &content[off + 4..off + 24];
                let valid_name = name_field[0] > 0x20
                    && name_field[0] <= 0x7e
                    && name_field.iter().position(|&b| b == 0).is_some_and(|nul| {
                        name_field[..nul].iter().all(|&b| b > 0x20 && b <= 0x7e)
                            && name_field[nul + 1..].iter().all(|&b| b == 0)
                    });
                if valid_name {
                    let type_ = read_u32_le(content, off + 24);
                    let size_mask = read_u32_le(content, off + 28);
                    let base_va = ctx.fw.offset_to_va(off);
                    emit_inner_label_equs(
                        &mut out,
                        &sym_map,
                        base_va,
                        32,
                        &current_sym_name,
                        current_sym_start_va,
                    );
                    let nul = name_field.iter().position(|&b| b == 0).unwrap();
                    let name = escape_for_nasm(&name_field[..nul]);
                    writeln!(out, "\tFL_DIR_ENTRY\t{base_offset:#010x}, {type_:#010x}, {size_mask:#010x}, {name}").unwrap();
                    off += 32;
                    continue;
                }
            }

            // DIAG_ENTRY: 5-dword diagnostic table row {group, id, func, period, enabled}.
            if current_sym_name == "diagtbl"
                && off.is_multiple_of(4)
                && off + 20 <= len
                && !has_named_label_inside(off, 20, ctx)
            {
                let d: [u32; 5] = read_dwords(content, off);
                if ctx.fw.contains_va(d[2]) && d[0] < 0x10000 && d[1] < 0x10000 && d[4] <= 1 {
                    // Interior auto-labels (e.g. code that reads individual fields) can't be
                    // emitted as position markers inside the macro; define them as equ offsets.
                    let base_va = ctx.fw.offset_to_va(off);
                    emit_inner_label_equs(
                        &mut out,
                        &sym_map,
                        base_va,
                        20,
                        &current_sym_name,
                        current_sym_start_va,
                    );
                    let func = sym_map
                        .name_for(d[2])
                        .unwrap_or_else(|| format!("{:#010x}", d[2]));
                    writeln!(
                        out,
                        "\tDIAG_ENTRY\t{:#010x}, {:#010x}, {}, {:#010x}, {:#010x}",
                        d[0], d[1], func, d[3], d[4]
                    )
                    .unwrap();
                    last_was_diag_entry = true;
                    off += 20;
                    continue;
                }
            }

            // DISPATCH_ENTRY: 2-dword dispatch row {group_id, handler}.
            if current_sym_name == "dumppkt_group_dispatch_tbl"
                && off.is_multiple_of(4)
                && off + 8 <= len
                && !has_named_label_inside(off, 8, ctx)
            {
                let d: [u32; 2] = read_dwords(content, off);
                if d[0] < 0x100 && ctx.fw.contains_va(d[1]) {
                    let base_va = ctx.fw.offset_to_va(off);
                    emit_inner_label_equs(
                        &mut out,
                        &sym_map,
                        base_va,
                        8,
                        &current_sym_name,
                        current_sym_start_va,
                    );
                    let handler = sym_map
                        .name_for(d[1])
                        .unwrap_or_else(|| format!("{:#010x}", d[1]));
                    writeln!(out, "\tDISPATCH_ENTRY\t{:#010x}, {}", d[0], handler).unwrap();
                    off += 8;
                    continue;
                }
            }

            // DBELEMENT_ENTRY: 5-dword element lookup row {id, f2, f3, f4, handler}.
            if current_sym_name == "dbElementLkup"
                && off.is_multiple_of(4)
                && off + 20 <= len
                && !has_named_label_inside(off, 20, ctx)
            {
                let d: [u32; 5] = read_dwords(content, off);
                if d[0] <= 0x20 && d[1] <= 4 && d[2] <= 1 && d[3] <= 2 && ctx.fw.contains_va(d[4]) {
                    let base_va = ctx.fw.offset_to_va(off);
                    emit_inner_label_equs(
                        &mut out,
                        &sym_map,
                        base_va,
                        20,
                        &current_sym_name,
                        current_sym_start_va,
                    );
                    let handler = sym_map
                        .name_for(d[4])
                        .unwrap_or_else(|| format!("{:#010x}", d[4]));
                    writeln!(
                        out,
                        "\tDBELEMENT_ENTRY\t{:#010x}, {:#010x}, {:#010x}, {:#010x}, {}",
                        d[0], d[1], d[2], d[3], handler
                    )
                    .unwrap();
                    off += 20;
                    continue;
                }
            }

            // PCO_CMD_ENTRY / PCO_CMD_SENTINEL: 3-dword PCO command table row or terminator.
            if current_sym_name == "PcoCmdTbl"
                && off.is_multiple_of(4)
                && off + 12 <= len
                && !has_named_label_inside(off, 12, ctx)
            {
                let d: [u32; 3] = read_dwords(content, off);
                if d[0] == 0 && d[1] == 0 && d[2] == 0 {
                    writeln!(out, "\tPCO_CMD_SENTINEL").unwrap();
                    off += 12;
                    continue;
                }
                if d[0] > 0x10000 && ctx.fw.contains_va(d[1]) && d[2] == 0 {
                    let base_va = ctx.fw.offset_to_va(off);
                    emit_inner_label_equs(
                        &mut out,
                        &sym_map,
                        base_va,
                        12,
                        &current_sym_name,
                        current_sym_start_va,
                    );
                    let handler = sym_map
                        .name_for(d[1])
                        .unwrap_or_else(|| format!("{:#010x}", d[1]));
                    writeln!(out, "\tPCO_CMD_ENTRY\t{:#010x}, {}", d[0], handler).unwrap();
                    off += 12;
                    continue;
                }
            }

            // OCP_ENTRY: 3-dword OCP type dispatch row {type_code, 0, handler}.
            if current_sym_name == "ocp_initialized"
                && off.is_multiple_of(4)
                && off + 12 <= len
                && !has_named_label_inside(off, 12, ctx)
            {
                let d: [u32; 3] = read_dwords(content, off);
                if d[0] >> 24 == 0x02 && d[1] == 0 && ctx.fw.contains_va(d[2]) {
                    let base_va = ctx.fw.offset_to_va(off);
                    emit_inner_label_equs(
                        &mut out,
                        &sym_map,
                        base_va,
                        12,
                        &current_sym_name,
                        current_sym_start_va,
                    );
                    let type_code = format!("{:#010x}", d[0]);
                    let handler = sym_map
                        .name_for(d[2])
                        .unwrap_or_else(|| format!("{:#010x}", d[2]));
                    writeln!(out, "\tOCP_ENTRY\t{}, {}", type_code, handler).unwrap();
                    off += 12;
                    continue;
                }
            }

            // STAT_ENTRY: 4-dword statistics table row {0, name_ptr, stat_code, 0}.
            if current_sym_name == "statTbl"
                && off.is_multiple_of(4)
                && off + 16 <= len
                && !has_named_label_inside(off, 16, ctx)
            {
                let d: [u32; 4] = read_dwords(content, off);
                if d[0] == 0 && ctx.fw.contains_va(d[1]) && d[2] != 0 && d[3] == 0 {
                    let base_va = ctx.fw.offset_to_va(off);
                    emit_inner_label_equs(
                        &mut out,
                        &sym_map,
                        base_va,
                        16,
                        &current_sym_name,
                        current_sym_start_va,
                    );
                    let name = sym_map
                        .name_for(d[1])
                        .unwrap_or_else(|| format!("{:#010x}", d[1]));
                    writeln!(out, "\tSTAT_ENTRY\t{}, {:#010x}", name, d[2]).unwrap();
                    off += 16;
                    // The table has no terminator row; mark its end where a symbol follows.
                    if ctx.symbols.contains_key(&ctx.fw.offset_to_va(off)) {
                        writeln!(out, "\t; end of statTbl").unwrap();
                    }
                    continue;
                }
            }

            // MBM_ENTRY: 6-dword MBM parameter row {id, enabled, type, value, d4, d5}.
            if (current_sym_name == "mbm_table" || current_sym_name == "blank_table")
                && off.is_multiple_of(4)
                && off + 24 <= len
                && !has_named_label_inside(off, 24, ctx)
            {
                let d: [u32; 6] = read_dwords(content, off);
                if d[0] < 0x10000 {
                    let base_va = ctx.fw.offset_to_va(off);
                    emit_inner_label_equs(
                        &mut out,
                        &sym_map,
                        base_va,
                        24,
                        &current_sym_name,
                        current_sym_start_va,
                    );
                    writeln!(
                        out,
                        "\tMBM_ENTRY\t{:#010x}, {:#010x}, {:#010x}, {:#010x}, {:#010x}, {:#010x}",
                        d[0], d[1], d[2], d[3], d[4], d[5]
                    )
                    .unwrap();
                    off += 24;
                    continue;
                }
            }

            // DIAG_PARAM: 13-dword diag_param_labels row {group, id, name, count, params[0..7], link}.
            // DIAG_PARAM takes the first count params; trailing param slots must be zero.
            if current_sym_name == "diag_param_labels"
                && off.is_multiple_of(4)
                && off + 52 <= len
                && !has_named_label_inside(off, 52, ctx)
            {
                let d: [u32; 13] = read_dwords(content, off);
                let count = d[3] as usize;
                if d[0] < 0x10000
                    && count <= 8
                    && ctx.fw.contains_va(d[2])
                    && (count..8).all(|i| d[4 + i] == 0)
                {
                    let base_va = ctx.fw.offset_to_va(off);
                    emit_inner_label_equs(
                        &mut out,
                        &sym_map,
                        base_va,
                        52,
                        &current_sym_name,
                        current_sym_start_va,
                    );
                    let name = sym_map
                        .name_for(d[2])
                        .unwrap_or_else(|| format!("{:#010x}", d[2]));
                    let link = sym_map
                        .name_for(d[12])
                        .unwrap_or_else(|| format!("{:#010x}", d[12]));
                    if count == 0 {
                        writeln!(
                            out,
                            "\tDIAG_PARAM\t{:#010x}, {:#010x}, {}, {}",
                            d[0], d[1], name, link
                        )
                        .unwrap();
                    } else {
                        let params: Vec<String> = (0..count)
                            .map(|i| {
                                sym_map
                                    .name_for(d[4 + i])
                                    .unwrap_or_else(|| format!("{:#010x}", d[4 + i]))
                            })
                            .collect();
                        writeln!(
                            out,
                            "\tDIAG_PARAM\t{:#010x}, {:#010x}, {}, {}, {}",
                            d[0],
                            d[1],
                            name,
                            params.join(", "),
                            link
                        )
                        .unwrap();
                    }
                    off += 52;
                    continue;
                }
            }

            // DIAG_PARAM_DEFAULT: catch-all entry: group=id=count=link=0, all 8 param slots identical.
            if current_sym_name == "diag_param_labels"
                && off.is_multiple_of(4)
                && off + 52 <= len
                && !has_named_label_inside(off, 52, ctx)
            {
                let d: [u32; 13] = read_dwords(content, off);
                if d[0] == 0
                    && d[1] == 0
                    && d[3] == 0
                    && d[12] == 0
                    && d[4] != 0
                    && (4..12).all(|i| d[i] == d[4])
                {
                    let base_va = ctx.fw.offset_to_va(off);
                    emit_inner_label_equs(
                        &mut out,
                        &sym_map,
                        base_va,
                        52,
                        &current_sym_name,
                        current_sym_start_va,
                    );
                    let name = sym_map
                        .name_for(d[2])
                        .unwrap_or_else(|| format!("{:#010x}", d[2]));
                    let handler = sym_map
                        .name_for(d[4])
                        .unwrap_or_else(|| format!("{:#010x}", d[4]));
                    writeln!(out, "\tDIAG_PARAM_DEFAULT\t{}, {}", name, handler).unwrap();
                    off += 52;
                    continue;
                }
            }

            // Misaligned firmware-VA pointer: 4 bytes at the current offset (not
            // 4-byte aligned) form a labeled VA. This occurs with switch tables
            // whose base address is not dword-aligned (e.g. `jmp dword [reg*4 +
            // base]` where base & 3 != 0). collect_data_pointer_targets only
            // scans dword-aligned offsets, so the entries are missed; however
            // collect_branch_targets walks the table from its actual base offset
            // and adds the targets to auto_labels. Emit as `dd L_0x...` so the
            // label is referenced and the generated code-after-term label survives.
            if !off.is_multiple_of(4) && off + 4 <= len && !has_label_inside(off, 4, ctx, &sym_map)
            {
                let word = read_u32_le(content, off);
                if sym_map.is_known_va(word) {
                    writeln!(out, "{}", format_data_word(va, word, &sym_map)).unwrap();
                    off += 4;
                    continue;
                }
            }

            // Alignment NOP patterns in data regions (gap-filling didn't reach these).
            {
                // NOP1 run: 0x90 × N. Compress to `times N nop` when N > 1.
                // Skip when the 0x90 is a data byte rather than a padding NOP:
                // the low byte of a firmware VA pointer, or the start of a
                // dword the dd emitter accepts.
                if content[off] == 0x90
                    && !(off.is_multiple_of(4)
                        && off + 4 <= len
                        && ctx.fw.contains_va(read_u32_le(content, off)))
                    && !dword_fits_dd(off, ctx, &sym_map)
                {
                    let mut z = 1usize;
                    loop {
                        let next = off + z;
                        if next >= len || content[next] != 0x90 {
                            break;
                        }
                        if insn_map.contains_key(&next) {
                            break;
                        }
                        let nva = ctx.fw.offset_to_va(next);
                        if sym_map.is_known_va(nva) {
                            break;
                        }
                        if symtab_by_off.contains_key(&next) {
                            break;
                        }
                        z += 1;
                    }
                    if z == 1 {
                        writeln!(out, "\tnop").unwrap();
                    } else {
                        writeln!(out, "\ttimes {z} nop").unwrap();
                    }
                    off += z;
                    continue;
                }
                // STUB_FUNC: push ebp / mov ebp,esp / mov esp,ebp / pop ebp / ret
                const STUB_FUNC_BYTES: &[u8] = &[0x55, 0x89, 0xe5, 0x89, 0xec, 0x5d, 0xc3];
                if off + 7 <= len
                    && content[off..off + 7] == *STUB_FUNC_BYTES
                    && !has_label_inside(off, 7, ctx, &sym_map)
                {
                    writeln!(out, "\tSTUB_FUNC").unwrap();
                    off += 7;
                    continue;
                }

                // LEA ESI alignment NOPs: emit via NOPn macro. padding_nop_len also
                // matches 0x90 and jmp-over-NOP runs, which stay as they are.
                if content[off] == 0x8d {
                    let n = padding_nop_len(&content[off..]);
                    if n > 0 && !has_label_inside(off, n, ctx, &sym_map) {
                        writeln!(out, "\tNOP{n}").unwrap();
                        off += n;
                        continue;
                    }
                }
                // jmp-over-NOP: `eb N` followed by N 0x90 bytes.
                if let [0xeb, n, ..] = &content[off..] {
                    let n = *n as usize;
                    let total = 2 + n;
                    if n > 0
                        && off + total <= len
                        && content[off + 2..off + total].iter().all(|&b| b == 0x90)
                        && !has_label_inside(off, total, ctx, &sym_map)
                    {
                        writeln!(out, "\tNOP_JMP {n}").unwrap();
                        off += total;
                        continue;
                    }
                }
            }

            // CMD_SENTINEL: 6 zero dwords terminating a CMD_ENTRY table.
            if last_was_cmd_row {
                last_was_cmd_row = false;
                if off.is_multiple_of(4)
                    && off + 24 <= len
                    && content[off..off + 24].iter().all(|&b| b == 0)
                    && !has_named_label_inside(off, 24, ctx)
                {
                    writeln!(out, "\tCMD_SENTINEL").unwrap();
                    off += 24;
                    continue;
                }
            }

            // EMU387_SENTINEL: 4 zero dwords terminating the emu387 dispatch table.
            if last_was_emu387_entry {
                last_was_emu387_entry = false;
                if off.is_multiple_of(4)
                    && off + 16 <= len
                    && content[off..off + 16].iter().all(|&b| b == 0)
                    && !has_named_label_inside(off, 16, ctx)
                {
                    writeln!(out, "\tEMU387_SENTINEL").unwrap();
                    off += 16;
                    continue;
                }
            }

            // DIAG_SENTINEL: 5 zero dwords terminating a DIAG_ENTRY table.
            if last_was_diag_entry {
                last_was_diag_entry = false;
                if off.is_multiple_of(4)
                    && off + 20 <= len
                    && content[off..off + 20].iter().all(|&b| b == 0)
                    && !has_named_label_inside(off, 20, ctx)
                {
                    writeln!(out, "\tDIAG_SENTINEL").unwrap();
                    off += 20;
                    continue;
                }
            }

            // FPU float constants: addresses referenced by `fld qword` or `fld dword`
            // instructions. Emit before the zero-padding handler so the zero scanner
            // cannot consume the low-order zero bytes of the mantissa as padding.
            if fpu_f64_addrs.contains(&va)
                && off + 8 <= len
                && !has_label_inside(off, 8, ctx, &sym_map)
            {
                let bits_val = u64::from_le_bytes(content[off..off + 8].try_into().unwrap());
                writeln!(out, "\tdq\t{}", f64_literal(bits_val)).unwrap();
                off += 8;
                continue;
            }
            if fpu_f32_addrs.contains(&va)
                && off + 4 <= len
                && !has_label_inside(off, 4, ctx, &sym_map)
            {
                let bits_val = read_u32_le(content, off);
                writeln!(out, "\tdd\t{}", f32_literal(bits_val)).unwrap();
                off += 4;
                continue;
            }

            // 80-bit extended-precision float triplet (Diab software-FP library layout:
            // dword0=mant_lo (bits 31:0), dword1=mant_hi (bits 63:32, integer bit at
            // bit31), dword2=exp_word ((sign<<31)|(biased_exp & 0x7fff)).
            // Checked before the zero-padding handler so entries with ml=0 are not
            // consumed as zero-padding runs.
            // Guard: require at least 2 consecutive matching triplets (lookahead) unless
            // we are already inside a confirmed float run; this prevents false positives on
            // isolated triplet-shaped data.
            {
                // Read a candidate (mant_lo, mant_hi, exp_word) triplet at `base`.
                let read_triplet = |base: usize| -> Option<(u32, u32, u32)> {
                    if !base.is_multiple_of(4) || base + 12 > len {
                        return None;
                    }
                    if insn_map.contains_key(&(base + 4)) || insn_map.contains_key(&(base + 8)) {
                        return None;
                    }
                    Some((
                        read_u32_le(content, base),
                        read_u32_le(content, base + 4),
                        read_u32_le(content, base + 8),
                    ))
                };
                // Normal triplet: biased-exp in range, integer bit set in mh.
                // Bits 30:15 of exp_word must be zero; bit 31 is the sign bit;
                // bits 14:0 are the 15-bit biased exponent (bias 16383).
                // [0x3c01, 0x43fe] is the f64 normal exponent range (~2.2e-308 to
                // ~1.8e308), so the value comment is never 0.
                let is_normal = |(ml, mh, ew): (u32, u32, u32)| -> bool {
                    let biased = ew & 0x7fff;
                    ew & 0x7fff8000 == 0
                        && (0x3c01..=0x43fe).contains(&biased)
                        && mh & 0x80000000 != 0
                        && !ctx.fw.contains_va(mh)
                        && !ctx.fw.contains_va(ml)
                };
                // Zero sentinel: the 0.0 entry between the negative and positive
                // halves of a Diab table, encoded as (0, 0, 0x00010000). Bit 16 of
                // exp_word fails the normal guard, so match it exactly. It starts a
                // run only when a normal triplet follows, not another sentinel.
                let next_normal = read_triplet(off + 12).is_some_and(is_normal);
                if let Some(t @ (ml, mh, ew)) = read_triplet(off)
                    && (is_normal(t) || t == (0, 0, 0x0001_0000))
                    && !has_label_inside(off, 12, ctx, &sym_map)
                    && (prev_in_float_run || next_normal)
                {
                    let fval = ext80_to_f64(ew, mh, ml);
                    writeln!(
                        out,
                        "\tEXT80\t0x{ml:08x}, 0x{mh:08x}, 0x{ew:08x}\t; ≈ {fval}"
                    )
                    .unwrap();
                    off += 12;
                    in_float_run = true;
                    continue;
                }
            }

            // Zero-padding run: compress N consecutive 0x00 bytes to `times N db 0x00`.
            if content[off] == 0x00 {
                let mut z = 1usize;
                loop {
                    let next = off + z;
                    if next >= len || content[next] != 0x00 {
                        break;
                    }
                    if insn_map.contains_key(&next) {
                        break;
                    }
                    let nva = ctx.fw.offset_to_va(next);
                    if sym_map.is_known_va(nva) {
                        break;
                    }
                    if symtab_by_off.contains_key(&next) {
                        break;
                    }
                    // Stop before FPU float constant targets; their low bytes may be
                    // 0x00 but they are not part of a zero-padding run.
                    if fpu_f64_addrs.contains(&nva) || fpu_f32_addrs.contains(&nva) {
                        break;
                    }
                    // Stop before a 4-byte-aligned dword that is a firmware VA pointer;
                    // its low byte may be 0x00 but it is not part of the zero run.
                    if next.is_multiple_of(4) && next + 4 <= len {
                        let w = read_u32_le(content, next);
                        if ctx.fw.contains_va(w) {
                            break;
                        }
                    }
                    z += 1;
                }
                if z >= 4 {
                    if off.is_multiple_of(4) {
                        // Emit aligned portion as dd 0x00000000, remainder as db.
                        let dwords = z / 4;
                        let rem = z % 4;
                        if dwords == 1 {
                            writeln!(out, "\tdd\t0x00000000").unwrap();
                        } else {
                            writeln!(out, "\ttimes {dwords} dd\t0x00000000").unwrap();
                        }
                        if rem == 1 {
                            writeln!(out, "\tdb\t0x00").unwrap();
                        } else if rem > 1 {
                            writeln!(out, "\ttimes {rem} db\t0x00").unwrap();
                        }
                    } else {
                        writeln!(out, "\ttimes {z} db\t0x00").unwrap();
                    }
                    off += z;
                    continue;
                }
                // Single leading null at a 4-byte-aligned position followed by
                // a printable run that extends past the 4-byte boundary: emit
                // the null as a bare db so the next iteration sees the string.
                // Without this, the generic dd emitter swallows \0+printable
                // bytes as an opaque word (e.g. \0Unk → dd 0x6b6e5500) and
                // splits the string (e.g. "Unknown" → dd + "nown...").
                if z == 1
                    && off.is_multiple_of(4)
                    && text_run_len(content, off + 1, is_db_text_byte) >= 4
                {
                    writeln!(out, "\tdb\t0x00").unwrap();
                    off += 1;
                    continue;
                }
            }

            // Data: emit as dd if the dword qualifies.
            if dword_fits_dd(off, ctx, &sym_map) {
                let word = read_u32_le(content, off);
                writeln!(out, "{}", format_data_word(va, word, &sym_map)).unwrap();
                off += 4;
            } else {
                // Batch consecutive single-byte data up to 8 per line.
                let mut batch = vec![content[off]];
                let mut k = 1usize;
                while k < 8 {
                    let next_off = off + k;
                    if next_off >= len {
                        break;
                    }
                    if insn_map.contains_key(&next_off) {
                        break;
                    }
                    let next_va = ctx.fw.offset_to_va(next_off);
                    if sym_map.is_known_va(next_va) || ctx.annotations.comment(next_va).is_some() {
                        break;
                    }
                    if symtab_by_off.contains_key(&next_off) {
                        break;
                    }
                    // Don't eat bytes that qualify as a dd word.
                    if next_off.is_multiple_of(4)
                        && next_off + 4 <= len
                        && !has_label_inside(next_off, 4, ctx, &sym_map)
                    {
                        break;
                    }
                    // Don't eat bytes that start a NOP pattern.
                    let nsl = &content[next_off..len.min(next_off + 7)];
                    let nl = padding_nop_len(nsl);
                    if nl > 0 && !has_label_inside(next_off, nl, ctx, &sym_map) {
                        break;
                    }
                    batch.push(content[next_off]);
                    k += 1;
                }
                let hex: Vec<String> = batch.iter().map(|b| format!("{b:#04x}")).collect();
                writeln!(out, "\tdb\t{}", hex.join(", ")).unwrap();
                off += batch.len();
            }
        }
    }

    out
}

/// Scan an ASM string and return the set of auto-label VAs that are actually
/// *referenced* (appear somewhere other than their own definition line).
/// Definition lines have the form `L_0x<hex>:` at the start; all other
/// occurrences are references.
pub fn referenced_auto_labels(asm: &str) -> HashSet<u32> {
    /// The leading hex digits of `s`, and the rest.
    fn split_hex(s: &str) -> (&str, &str) {
        s.split_at(s.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(s.len()))
    }
    let mut refs: HashSet<u32> = HashSet::new();
    for line in asm.lines() {
        // Skip definition lines: `L_0x<hex>:` (optional trailing whitespace/comment)
        if let Some((hex, rest)) = line.trim_start().strip_prefix("L_0x").map(split_hex)
            && !hex.is_empty()
            && rest.starts_with(':')
        {
            continue;
        }
        // Extract every L_0x<hex> token from this line (before any `;` comment).
        let code = line.split(';').next().unwrap_or(line);
        for (pos, _) in code.match_indices("L_0x") {
            let (hex, _) = split_hex(&code[pos + 4..]);
            if let Ok(va) = u32::from_str_radix(hex, 16) {
                refs.insert(va);
            }
        }
    }
    refs
}

/// Fast structural scan: returns the subset of `ctx.auto_labels` that would be
/// referenced in the output. Prunes auto-labels without building the whole
/// output string, as `build_asm_string` + `referenced_auto_labels` would.
///
/// Conservative: scans every code instruction for branch/VA targets and every
/// 4-byte-aligned non-code word for pointer references. May keep labels the
/// full string scan would drop. What it misses (interior targets, pointers in
/// misaligned tables) are code targets that `must_keep` retains.
pub fn collect_referenced_auto_labels(ctx: &OutputContext) -> HashSet<u32> {
    let content = &ctx.fw.content;
    let insn_map = build_insn_map(ctx.fw, ctx.code_offsets, ctx.bit16_code_offsets);
    let is_code = build_is_code_bitmap(ctx);
    let auto = ctx.auto_labels;
    let mut refs: HashSet<u32> = HashSet::new();

    // Return true if `va` is an instruction-interior or string-interior false
    // positive. Branch targets reach auto_labels without the interior checks;
    // don't count them as references.
    let is_suppressed = |va: u32| -> bool {
        ctx.fw
            .va_to_offset(va)
            .map(|t_off| {
                target_is_string_interior(content, &is_code, t_off)
                    || target_is_insn_interior(content, ctx.fw, ctx.code_offsets, &is_code, t_off)
            })
            .unwrap_or(false)
    };

    // Code instructions: branch targets, VA immediates, absolute mem-refs.
    for (&off, &ilen) in &insn_map {
        if off + ilen > content.len() {
            continue;
        }
        let va = ctx.fw.offset_to_va(off);
        let bits = bits_for(off, ctx.bit16_code_offsets);
        let insn = decode_insn_bits(&content[off..off + ilen], va, bits);
        if insn.is_invalid() {
            continue;
        }
        if let Some(t) = get_branch_target(&insn)
            && auto.contains(&t)
            && !is_suppressed(t)
        {
            refs.insert(t);
        }
        if !is_bitop_reg_imm(&insn)
            && let Some(imm) = find_va_immediate(&insn, |v| ctx.fw.contains_va(v))
            && auto.contains(&imm)
            && !is_suppressed(imm)
        {
            refs.insert(imm);
        }
        if let Some(mem) = find_absolute_mem_ref(&insn, |v| ctx.fw.contains_va(v))
            && auto.contains(&mem)
            && !is_suppressed(mem)
        {
            refs.insert(mem);
        }
    }

    // Data words: every 4-byte-aligned offset that does not start an instruction.
    let mut off = 0usize;
    while off + 4 <= content.len() {
        if !insn_map.contains_key(&off) {
            let word = read_u32_le(content, off);
            if auto.contains(&word) {
                refs.insert(word);
            }
        }
        off += 4;
    }

    refs
}

/// Define each auto-label that falls inside a `size`-byte macro row starting
/// at `base_va`, relative to the enclosing symbol. Call just before emitting
/// the row.
fn emit_inner_label_equs(
    out: &mut String,
    sym_map: &SymbolMap,
    base_va: u32,
    size: u32,
    sym_name: &str,
    sym_start_va: u32,
) {
    for inner_va in base_va + 1..base_va + size {
        if sym_map.auto_labels.contains(&inner_va) {
            let label = label_for_va(inner_va);
            writeln!(out, "{label} equ {sym_name} + {}", inner_va - sym_start_va).unwrap();
        }
    }
}

/// True if the dword at `off` can be emitted as one `dd`: 4-byte aligned, 4
/// bytes available, and no symbol/label boundary inside. A pointer-valued
/// dword qualifies even if a byte is 0x90/0x8d. Other dwords are
/// rejected only when a NOP at interior position k extends to/past the dword
/// boundary (k + nl >= 4); that NOP is handled by the next iteration (e.g.
/// NOP_JMP). A lone 0x90 at k=1 or k=2 that does not reach the boundary is
/// just a data byte and belongs inside the dd.
fn dword_fits_dd(off: usize, ctx: &OutputContext, sym_map: &SymbolMap) -> bool {
    let content = &ctx.fw.content;
    let len = content.len();
    if !off.is_multiple_of(4) || off + 4 > len || has_label_inside(off, 4, ctx, sym_map) {
        return false;
    }
    ctx.fw.contains_va(read_u32_le(content, off))
        || !(1usize..4).any(|k| {
            let nl = padding_nop_len(&content[off + k..]);
            nl > 0 && k + nl >= 4 && !has_label_inside(off + k, nl, ctx, sym_map)
        })
}

fn emit_byte(b: u8, out: &mut String) {
    writeln!(out, "\tdb\t{b:#04x}").unwrap();
}

/// Scan code instructions and return two sets of firmware VAs:
/// - f64_addrs: targets of `fld qword [abs]` (IEEE 754 double, 8 bytes)
/// - f32_addrs: targets of `fld dword [abs]` (IEEE 754 single, 4 bytes)
fn collect_fpu_float_targets(
    insn_map: &BTreeMap<usize, usize>,
    ctx: &OutputContext,
) -> (HashSet<u32>, HashSet<u32>) {
    let content = &ctx.fw.content;
    let mut f64_addrs = HashSet::new();
    let mut f32_addrs = HashSet::new();
    for (&off, &ilen) in insn_map {
        if off + ilen > content.len() {
            continue;
        }
        let va = ctx.fw.offset_to_va(off);
        let bits = bits_for(off, ctx.bit16_code_offsets);
        let insn = decode_insn_bits(&content[off..off + ilen], va, bits);
        if insn.is_invalid() {
            continue;
        }
        if insn.mnemonic() != iced_x86::Mnemonic::Fld {
            continue;
        }
        let Some(mem_va) = find_absolute_mem_ref(&insn, |v| ctx.fw.contains_va(v)) else {
            continue;
        };
        match insn.memory_size() {
            iced_x86::MemorySize::Float64 => {
                f64_addrs.insert(mem_va);
            }
            iced_x86::MemorySize::Float32 => {
                f32_addrs.insert(mem_va);
            }
            _ => {}
        }
    }
    (f64_addrs, f32_addrs)
}

/// Format a finite float as a NASM literal, with a decimal point so NASM reads
/// a float rather than an integer (`4096.0`, not `4096`). `Display` writes
/// the shortest decimal that rounds back to the same value, and never an
/// exponent, so a missing `.` means an integral value.
fn float_literal(v: impl std::fmt::Display) -> String {
    let s = v.to_string();
    if s.contains('.') { s } else { format!("{s}.0") }
}

/// NASM literal for an IEEE 754 double. NaN and infinity have no decimal
/// spelling NASM accepts, so those are emitted as a hex integer.
fn f64_literal(bits: u64) -> String {
    let v = f64::from_bits(bits);
    if v.is_finite() {
        float_literal(v)
    } else {
        format!("0x{bits:016x}")
    }
}

/// NASM literal for an IEEE 754 single; see `f64_literal`. The shortest
/// spelling for an f32 may be a rounded integer (2^30 is `1073741800`), so
/// the exact value as an f64 wins when it is no longer (`1073741824`).
fn f32_literal(bits: u32) -> String {
    let v = f32::from_bits(bits);
    if !v.is_finite() {
        return format!("0x{bits:08x}");
    }
    let (short, exact) = (float_literal(v), float_literal(v as f64));
    if exact.len() <= short.len() {
        exact
    } else {
        short
    }
}

/// Convert a 3-dword 80-bit extended-precision float (in memory: mant_lo,
/// mant_hi, exp_word) to f64 for display in comments. Callers pass
/// only normal values with a biased exponent in [0x3c01, 0x43fe] or the zero
/// sentinel (zero mantissa), so denormals, infinities and NaNs never occur.
fn ext80_to_f64(exp_word: u32, mant_hi: u32, mant_lo: u32) -> f64 {
    // sign is at bit 31 of exp_word (Diab format: (sign<<31)|biased_exp)
    let sign = (exp_word >> 31) & 1;
    let biased_exp = (exp_word & 0x7fff) as i32;
    let mantissa = ((mant_hi as u64) << 32) | (mant_lo as u64);
    let frac = (mantissa as f64) * (2.0f64).powi(-63);
    let val = frac * (2.0f64).powi(biased_exp - 16383);
    if sign == 1 { -val } else { val }
}

/// Like `has_label_inside` but ignores auto-labels; it only blocks on named
/// VxWorks symbols and annotation labels. Used by EMU387_ENTRY so that
/// spurious auto-label references inside an entry don't prevent macro emission.
fn has_named_label_inside(off: usize, len: usize, ctx: &OutputContext) -> bool {
    for k in 1..len {
        let inner_va = ctx.fw.offset_to_va(off) + k as u32;
        if ctx.symbols.contains_key(&inner_va)
            || ctx.annotations.labels.contains_key(&inner_va)
            || ctx.name_strings.contains_key(&inner_va)
            || ctx.plain_name_strings.contains_key(&inner_va)
        {
            return true;
        }
    }
    false
}

/// True if any symbol or label VA falls strictly inside `off+1 .. off+len`.
/// Prevents a multi-byte directive from swallowing an unaligned label boundary.
fn has_label_inside(off: usize, len: usize, ctx: &OutputContext, sym_map: &SymbolMap) -> bool {
    for k in 1..len {
        let inner_va = ctx.fw.offset_to_va(off) + k as u32;
        if ctx.symbols.contains_key(&inner_va)
            || ctx.annotations.labels.contains_key(&inner_va)
            || sym_map.is_known_va(inner_va)
        {
            return true;
        }
    }
    false
}

/// Set of code-offset starts that begin *inside* an earlier instruction's byte
/// span: overlapping decodes produced when BFS followed a bogus branch into
/// instruction interior (e.g. a `jecxz` decoded at the `0xe3` byte inside a
/// `jmp rel32`). The emitter tiles each code run from its earliest start and
/// skips interior bytes, so these shadowed starts are never emitted; any branch
/// target or auto-label derived from them is bogus and would split a real
/// instruction into `db` bytes. Computed by greedy left-to-right tiling, which
/// matches the emitter's own walk within a code run.
pub fn shadowed_code_starts(ctx: &OutputContext) -> HashSet<usize> {
    let len = ctx.fw.content.len();
    let mut shadow = HashSet::new();
    let mut end = 0usize;
    for &off in ctx.code_offsets {
        if off >= len {
            continue;
        }
        if off < end {
            shadow.insert(off);
            continue;
        }
        let bits = bits_for(off, ctx.bit16_code_offsets);
        let insn = decode_insn_bits(&ctx.fw.content[off..], ctx.fw.offset_to_va(off), bits);
        if insn.is_invalid() || insn.len() == 0 {
            continue;
        }
        end = off + insn.len();
    }
    shadow
}

/// Build a byte-indexed bitmap: `true` for every byte belonging to any
/// instruction (start or interior) in `ctx.code_offsets`.
fn build_is_code_bitmap(ctx: &OutputContext) -> Vec<bool> {
    let content = &ctx.fw.content;
    let len = content.len();
    let mut is_code = vec![false; len];
    for &off in ctx.code_offsets {
        if off >= len {
            continue;
        }
        let bits = if ctx.bit16_code_offsets.contains(&off) {
            16
        } else {
            32
        };
        let insn = decode_insn_bits(&content[off..], ctx.fw.offset_to_va(off), bits);
        if insn.is_invalid() || insn.len() == 0 {
            continue;
        }
        is_code[off..off + insn.len()].fill(true);
    }
    is_code
}

/// True if the firmware content offset `t_off` falls inside a C-string.
///
/// Requires two consecutive "string-like" context bytes before the target:
///   (a) byte at t_off-1 is printable ASCII and not a code byte
///   (b) byte at t_off-2 is also printable ASCII, OR is a NUL terminator
///
/// Two-byte requirement blocks instruction encodings where only one byte
/// happens to be printable (e.g. NOP2 `8d 36`: t_off-2=0x8d is not printable).
fn target_is_string_interior(content: &[u8], is_code: &[bool], t_off: usize) -> bool {
    t_off >= 2
        && !is_code[t_off - 1]
        && is_str_byte(content[t_off - 1])
        && (is_str_byte(content[t_off - 2]) || content[t_off - 2] == 0x00)
}

/// True if `t_off` appears to fall inside a multi-byte instruction.
///
/// Tries decoding from 1..=4 bytes before `t_off` (stopping at any recognized
/// code boundary). If any such decode produces a valid instruction whose byte
/// span covers `t_off`, the target is in the interior of that instruction and
/// should be suppressed.
fn target_is_insn_interior(
    content: &[u8],
    fw: &Firmware,
    code_offsets: &std::collections::BTreeSet<usize>,
    is_code: &[bool],
    t_off: usize,
) -> bool {
    if code_offsets.contains(&t_off) {
        return false;
    }
    if t_off < is_code.len() && is_code[t_off] {
        return true;
    }
    // In string/data regions the byte before the target is printable ASCII or NUL
    // (C-string terminator). Lookback decodes are unreliable there (e.g. 0x00
    // decodes as `add`), so bail out and leave string-boundary labels alone.
    if t_off >= 1 && (is_str_byte(content[t_off - 1]) || content[t_off - 1] == 0x00) {
        return false;
    }
    for lookback in 1..=4usize {
        if t_off < lookback {
            break;
        }
        let start = t_off - lookback;
        if code_offsets.contains(&start) {
            break;
        }
        if start < is_code.len() && is_code[start] {
            // `start` is an interior byte of a recognized instruction.
            // Decoding from there gives garbage; skip this lookback distance
            // (the loop will break when it reaches the instruction's start byte).
            continue;
        }
        let insn = decode_insn_bits(&content[start..], fw.offset_to_va(start), 32);
        if !insn.is_invalid() && insn.len() > lookback {
            // Require the byte immediately before the candidate instruction start
            // to itself be inside a recognized instruction. This confirms we are
            // right after real code and not in the middle of arbitrary data bytes
            // (e.g. 0xdeadbeef) that happen to decode as a spanning instruction.
            if start > 0 && is_code[start - 1] {
                return true;
            }
        }
    }
    false
}

/// Walk all code offsets, disassemble, and collect firmware VAs that need
/// auto-generated labels:
/// - direct branch/call targets
/// - firmware VA immediates in non-branch instructions (push, mov, cmp, etc.)
/// - firmware VA memory references [abs32]
fn collect_branch_targets(ctx: &OutputContext, sym_map: &SymbolMap) -> HashSet<u32> {
    let content = &ctx.fw.content;
    let is_code = build_is_code_bitmap(ctx);
    let shadowed = shadowed_code_starts(ctx);
    let mut targets = HashSet::new();

    for &off in ctx.code_offsets {
        if off >= ctx.fw.content.len() {
            continue;
        }
        // Skip overlapping/shadowed starts: the emitter never emits them, so
        // their branch/immediate operands must not create labels.
        if shadowed.contains(&off) {
            continue;
        }
        let va = ctx.fw.offset_to_va(off);
        let bits = bits_for(off, ctx.bit16_code_offsets);
        let insn = decode_insn_bits(&ctx.fw.content[off..], va, bits);
        if insn.is_invalid() {
            continue;
        }

        if insn.mnemonic() == iced_x86::Mnemonic::Jmp
            || is_conditional_branch(&insn)
            || is_call(&insn)
        {
            if let Some(target) = get_branch_target(&insn) {
                if ctx.fw.contains_va(target) && !sym_map.is_known_va(target) {
                    targets.insert(target);
                }
            } else {
                // Indirect branch (e.g. `jmp [eax*4 + table]`): label the base.
                if let Some(target) = find_absolute_mem_ref(&insn, |v| ctx.fw.contains_va(v))
                    && !sym_map.is_known_va(target)
                {
                    targets.insert(target);
                }
                // For `jmp/call dword [reg*4 + base]` dispatch tables, also label
                // each entry in the table. The table may be misaligned (base not a
                // multiple of 4), so collect_data_pointer_targets (4-byte-aligned
                // scan) misses the entries entirely. Mirror the same scan BFS
                // performs in discover_code so labels are generated for all targets.
                // Applies to both `jmp` switch tables and `call [cs:reg*4+base]`
                // function dispatch tables (segment override is transparent in flat
                // 32-bit memory model).
                if (insn.mnemonic() == iced_x86::Mnemonic::Jmp || is_call(&insn))
                    && let Some(base_va) = jump_table_base(&insn)
                    && let Some(mut tbl_off) = ctx.fw.va_to_offset(base_va)
                {
                    while tbl_off + 4 <= content.len() {
                        let entry = read_u32_le(content, tbl_off);
                        if !ctx.fw.contains_va(entry) {
                            break;
                        }
                        let suppress = ctx
                            .fw
                            .va_to_offset(entry)
                            .map(|t_off| {
                                target_is_string_interior(content, &is_code, t_off)
                                    || target_is_insn_interior(
                                        content,
                                        ctx.fw,
                                        ctx.code_offsets,
                                        &is_code,
                                        t_off,
                                    )
                            })
                            .unwrap_or(false);
                        if !suppress && !sym_map.is_known_va(entry) {
                            targets.insert(entry);
                        }
                        tbl_off += 4;
                    }
                }
            }
        } else {
            // Non-branch: label any firmware VA used as an immediate or memory ref.
            // xor/and/or reg,imm32 use immediates as bit-masks, never as pointers.
            // All other instructions (including mov reg,imm32) use the string-interior
            // filter below to suppress numeric constants that coincidentally fall in
            // the firmware VA range (e.g. arithmetic operands inside string data).
            if !is_bitop_reg_imm(&insn)
                && let Some(target) = find_va_immediate(&insn, |v| ctx.fw.contains_va(v))
                && !sym_map.is_known_va(target)
            {
                let suppress = ctx
                    .fw
                    .va_to_offset(target)
                    .map(|t_off| {
                        target_is_string_interior(content, &is_code, t_off)
                            || target_is_insn_interior(
                                content,
                                ctx.fw,
                                ctx.code_offsets,
                                &is_code,
                                t_off,
                            )
                    })
                    .unwrap_or(false);
                if !suppress {
                    targets.insert(target);
                }
            }
            if let Some(target) = find_absolute_mem_ref(&insn, |v| ctx.fw.contains_va(v))
                && !sym_map.is_known_va(target)
            {
                let suppress = ctx
                    .fw
                    .va_to_offset(target)
                    .map(|t_off| {
                        target_is_string_interior(content, &is_code, t_off)
                            || target_is_insn_interior(
                                content,
                                ctx.fw,
                                ctx.code_offsets,
                                &is_code,
                                t_off,
                            )
                    })
                    .unwrap_or(false);
                if !suppress {
                    targets.insert(target);
                }
            }
        }
    }

    targets
}

/// Walk all data (non-code) 4-byte-aligned offsets; for each word that is a
/// firmware VA not already in `sym_map`, insert it into `targets`. Covers
/// function-pointer tables, vtable entries, and other data-embedded code refs.
fn collect_data_pointer_targets(
    ctx: &OutputContext,
    sym_map: &SymbolMap,
    targets: &mut HashSet<u32>,
) {
    let content = &ctx.fw.content;
    let len = content.len();

    // Build a byte-indexed coverage bitmap: true for every byte that belongs to
    // any instruction (start or interior). The loop below advances in 4-byte
    // steps, so without this a 4-byte window starting at an interior byte of a
    // multi-byte instruction would be read as a data pointer, producing spurious
    // auto-labels for coincidental VA-shaped values inside instruction encodings.
    let is_code = build_is_code_bitmap(ctx);

    let mut off = 0;
    while off + 4 <= len {
        if !(off..off + 4).any(|b| is_code[b]) {
            let word = read_u32_le(content, off);
            if ctx.fw.contains_va(word) {
                // Also suppress if the source bytes are inside a string literal
                // (e.g. "%8s  \0" contains bytes 73 20 20 00 = VA 0x00202073).
                let src_in_string = target_is_string_interior(content, &is_code, off);
                let suppress = src_in_string
                    || ctx
                        .fw
                        .va_to_offset(word)
                        .map(|t_off| {
                            target_is_string_interior(content, &is_code, t_off)
                                || target_is_insn_interior(
                                    content,
                                    ctx.fw,
                                    ctx.code_offsets,
                                    &is_code,
                                    t_off,
                                )
                        })
                        .unwrap_or(false);
                if !suppress && !sym_map.is_known_va(word) && !targets.contains(&word) {
                    targets.insert(word);
                }
            } else {
                // Not a firmware VA; skip cstring spans to avoid treating their
                // printable bytes as pointer targets on subsequent 4-byte steps.
                if let Some(str_len) = cstring_len(content, off, 2, is_db_text_byte) {
                    off += (str_len + 3) & !3;
                    continue;
                }
            }
        }
        off += 4;
    }
}

/// Compute the full set of firmware VAs that need auto-generated labels.
/// Combines branch/call/immediate targets from code and data-pointer targets
/// from data regions. Ignores `ctx.auto_labels`.
///
/// Returns `(labels, must_keep)` where `must_keep` is the subset of
/// `collect_branch_targets` results (branch/call targets, VA immediates,
/// absolute memory references) that must never be pruned, even if they
/// appear unreferenced. A branch target can become unreferenced
/// when a label falls inside its source instruction (splitting it into db
/// bytes), which suppresses the `L_0x…` reference, but the label must still
/// be defined so NASM resolves it without emitting an R_386_PC8 relocation.
pub fn compute_auto_labels(ctx: &OutputContext) -> (HashSet<u32>, HashSet<u32>) {
    let bootstrap_map = SymbolMap {
        by_va: ctx.symbols,
        labels: &ctx.annotations.labels,
        auto_labels: &HashSet::new(),
        name_strings: ctx.name_strings,
        plain_name_strings: ctx.plain_name_strings,
    };
    let branch_targets = collect_branch_targets(ctx, &bootstrap_map);
    let mut labels = branch_targets.clone();
    collect_data_pointer_targets(ctx, &bootstrap_map, &mut labels);

    // Remove labels at any interior byte of VXSYM (16-byte) and SMV (24-byte)
    // entries. False-positive auto-labels can land on any byte inside an
    // entry, not just field boundaries; any interior label blocks the macro
    // emitter.
    //
    // Also remove labels at the START of an entry that were not also direct
    // branch/call targets. These arise when a data-pointer scan added the VA,
    // but the data word that pointed here is consumed by the VXSYM/SMV macro
    // emitter; the resulting `dd L_0x...` reference never appears in the output,
    // leaving the auto-label orphaned.
    let entries = (ctx.symtab_entries.keys().map(|&o| (o, 16)))
        .chain(ctx.smv_entries.keys().map(|&o| (o, 24)));
    for (entry_off, size) in entries {
        let start_va = ctx.fw.offset_to_va(entry_off);
        if !branch_targets.contains(&start_va) {
            labels.remove(&start_va);
        }
        for delta in 1..size {
            labels.remove(&(start_va + delta));
        }
    }

    // Remove labels that fall inside (not at the start of) a code instruction,
    // unless they are also direct branch targets.
    //
    // A label at instruction_offset+1..+len-1 splits the instruction into
    // individual db bytes, preventing branch-target operands from being emitted
    // symbolically, which causes those targets to look unreferenced in the
    // pruning pass and be incorrectly pruned.
    //
    // Branch targets are exempted: if a VA is simultaneously inside some
    // instruction span AND the target of a direct branch, the label must be
    // kept. Such contradictions arise when BFS disassembles string constants
    // (e.g. symbol-table entries typed as TEXT) and produces overlapping fake
    // instruction boundaries; removing the branch target would leave `je short
    // 0x0011ebc1` (bare hex) in the output, which NASM/ld cannot relocate.
    let insn_map = build_insn_map(ctx.fw, ctx.code_offsets, ctx.bit16_code_offsets);
    for (&off, &len) in &insn_map {
        for delta in 1..len {
            let va = ctx.fw.offset_to_va(off + delta);
            if !branch_targets.contains(&va) {
                labels.remove(&va);
            }
        }
    }

    // The must-keep set: branch targets that survived all pruning passes above.
    let must_keep: HashSet<u32> = branch_targets
        .iter()
        .copied()
        .filter(|va| labels.contains(va))
        .collect();

    (labels, must_keep)
}

/// Return the subset of `ctx.auto_labels` that land inside a recognized
/// instruction's byte span (instruction-interior false positives).
///
/// Catches direct branch targets and indirect-branch memory operands, which
/// `compute_auto_labels` keeps without running `target_is_insn_interior` on
/// them.
pub fn insn_interior_labels(ctx: &OutputContext) -> HashSet<u32> {
    let is_code = build_is_code_bitmap(ctx);
    let content = &ctx.fw.content;
    ctx.auto_labels
        .iter()
        .copied()
        .filter(|&va| {
            ctx.fw
                .va_to_offset(va)
                .map(|t_off| {
                    target_is_insn_interior(content, ctx.fw, ctx.code_offsets, &is_code, t_off)
                })
                .unwrap_or(false)
        })
        .collect()
}

/// Walk all code offsets and build a reverse call map:
/// target_va → ascending list of caller VAs (call instructions only).
/// Used to emit `; xref:` cross-reference comments at function labels.
fn collect_callers(ctx: &OutputContext) -> HashMap<u32, Vec<u32>> {
    let mut callers: HashMap<u32, Vec<u32>> = HashMap::new();
    for &off in ctx.code_offsets {
        if off >= ctx.fw.content.len() {
            continue;
        }
        let va = ctx.fw.offset_to_va(off);
        let bits = bits_for(off, ctx.bit16_code_offsets);
        let insn = decode_insn_bits(&ctx.fw.content[off..], va, bits);
        if insn.is_invalid() || !is_call(&insn) {
            continue;
        }
        if let Some(target) = get_branch_target(&insn)
            && ctx.fw.contains_va(target)
        {
            callers.entry(target).or_default().push(va);
        }
    }
    // code_offsets is ordered, so each caller list is already ascending.
    callers
}

// ─── linker script ───────────────────────────────────────────────────────────

fn write_lds(path: &Path, base_va: u32) -> Result<()> {
    let lds = format!(
        r#"/* firmware.lds: generated by mbm-decompiler */
OUTPUT_FORMAT("elf32-i386")
OUTPUT_ARCH(i386)

SECTIONS {{
    . = {:#010x};
    .text : {{
        *(.text)
    }}
}}
"#,
        base_va
    );
    std::fs::write(path, lds).with_context(|| format!("Writing {}", path.display()))
}

// ─── Makefile ─────────────────────────────────────────────────────────────────

fn write_makefile(path: &Path) -> Result<()> {
    // The decompiler runs from the project root, where `tools/` lives. Use an
    // absolute path so the Makefile works wherever the output directory is.
    let tools_path = std::env::current_dir()
        .context("Reading current directory")?
        .join("tools/add_header.py");
    let tools_path = tools_path.display();

    let mk = format!(
        r#"# Makefile: generated by mbm-decompiler
# Usage:
#   make                assemble and link firmware_content.bin
#   make check          verify firmware.bin is bit-identical to original
#   make firmware.bin   build patched firmware image
#   make clean          remove generated build artifacts

NASM     := nasm
LD       := ld
OBJCOPY  := objcopy
PYTHON   := python3

FIRMWARE_ORIG ?= ../mbm_v2_7_7.bin

firmware_content.bin: firmware.o firmware.lds
	$(LD) -m elf_i386 -T firmware.lds -o firmware.elf firmware.o
	$(OBJCOPY) -O binary --only-section=.text firmware.elf $@
	@echo "Content: $$(stat -c%s $@) bytes"

firmware.o: firmware.nasm
	$(NASM) -f elf32 -o $@ $<

firmware.bin: firmware_content.bin
	$(PYTHON) {tools_path} $(FIRMWARE_ORIG) firmware_content.bin $@

check: firmware.bin
	@if cmp -s firmware.bin $(FIRMWARE_ORIG); then \
		echo "PASS: bit-identical to $(FIRMWARE_ORIG)"; \
	else \
		echo "FAIL: differs from $(FIRMWARE_ORIG)"; \
		cmp firmware.bin $(FIRMWARE_ORIG) | head -5; \
		exit 1; \
	fi

clean:
	rm -f firmware.o firmware.elf firmware_content.bin firmware.bin

.PHONY: check clean
"#
    );
    std::fs::write(path, mk).with_context(|| format!("Writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::{f32_literal, f64_literal};

    #[test]
    fn float_literals() {
        assert_eq!(f32_literal(0.1f32.to_bits()), "0.1");
        assert_eq!(f32_literal(0x4e80_0000), "1073741824.0");
        assert_eq!(f32_literal(f32::INFINITY.to_bits()), "0x7f800000");
        assert_eq!(f64_literal(4096f64.to_bits()), "4096.0");
        assert_eq!(f64_literal(f64::NAN.to_bits()), "0x7ff8000000000000");
    }
}
