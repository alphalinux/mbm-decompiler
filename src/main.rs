// SPDX-License-Identifier: GPL-3.0-or-later
//! MBM firmware disassembler.
//!
//! Disassembles a VxWorks x86-32 MBM firmware image into NASM source
//! that can be reassembled into a bit-identical binary.

use anyhow::Result;
use clap::Parser;
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

mod annotations;
mod csr;
mod discover;
mod firmware;
mod format;
mod output;
mod vxworks;
mod x86;

use firmware::Firmware;
use output::{
    OutputContext, build_asm_string, collect_referenced_auto_labels, compute_auto_labels,
    generate_output, insn_interior_labels, referenced_auto_labels, shadowed_code_starts,
};
use x86::decode_insn_bits;

#[derive(Parser)]
#[command(name = "mbm-decompiler")]
#[command(about = "Disassemble MBM VxWorks firmware to reassemblable NASM source")]
struct Args {
    /// Path to the MBM firmware image (e.g. mbm_v2_7_7.bin)
    firmware: PathBuf,

    /// Output directory for generated files
    #[arg(short, long, default_value = "output")]
    output: PathBuf,

    /// Directory containing annotation JSON files
    #[arg(short, long, default_value = "annotations")]
    annotations: PathBuf,

    /// Emit readable instructions without bit-identical encoding hints
    /// (no strict/nosplit/byte-0+/dword-0+, raw bytes become mnemonics).
    /// Output will not reassemble to the original binary.
    #[arg(long)]
    loose: bool,

    /// Base virtual address of the first byte of executable content.
    /// MBM default: 0x1070f8.
    /// CMM3: 0x03fa0000.
    #[arg(
        long,
        default_value_t = firmware::MBM_BASE_VA,
        hide_default_value = true,
        value_parser = parse_u32_arg
    )]
    base_va: u32,
}

/// A command-line number: hex with a `0x` prefix, decimal without.
fn parse_u32_arg(s: &str) -> Result<u32, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        s.parse::<u32>().map_err(|e| e.to_string())
    }
}

fn main() -> Result<()> {
    let args = Args::parse();

    let fw = Firmware::load(&args.firmware, args.base_va)?;
    println!(
        "Loaded: {} ({} bytes content)",
        args.firmware.display(),
        fw.content.len()
    );

    let (symbols, symtab_entries, smv_entries, name_strings, plain_name_strings) =
        vxworks::parse_symbol_table(&fw);
    println!("Symbols: {}", symbols.len());

    let annotations = annotations::Annotations::load_from_dir(&args.annotations)?;

    // Only use TEXT/code symbols as entry points; data symbols would cause
    // BFS to disassemble data regions, corrupting instruction boundaries.
    let entry_points = symbols
        .iter()
        .filter(|(_, s)| {
            s.sym_type == vxworks::SYM_TYPE_TEXT && !vxworks::is_text_data_symbol(&s.name)
        })
        .filter(|(va, _)| {
            fw.va_to_offset(**va)
                .is_some_and(|off| !discover::text_symbol_looks_like_data(&fw, off))
        })
        .map(|(&va, _)| va);
    // `.text` ends where the first initialized-data symbol begins.
    let text_end_va = symbols
        .iter()
        .filter(|(va, s)| s.sym_type == vxworks::SYM_TYPE_DATA && fw.contains_va(**va))
        .map(|(&va, _)| va)
        .min()
        .unwrap_or_else(|| fw.offset_to_va(fw.content.len()));
    let mut code_offsets = discover::discover_code(&fw, entry_points, text_end_va, 32);

    // Discover 16-bit code offsets from annotated entry points.
    let bit16_entry_points = annotations.bit16_entries.iter().copied();
    let bit16_code_offsets = discover::discover_code(&fw, bit16_entry_points, text_end_va, 16);
    println!("16-bit code offsets: {}", bit16_code_offsets.len());
    code_offsets.extend(&bit16_code_offsets);

    // Functions reachable only through pointers in data: scan uncovered spans
    // for instruction sequences, then follow branches from what turns up.
    //
    // Build a set of firmware content offsets that must never be classified as
    // code: VxWorks name-string bytes. ASCII symbol name bytes decode as 8+
    // valid x86 instructions (e.g. `_ctable_verbose` → arpl/insb/jcc/…) and
    // the heuristic would misclassify them without this guard.
    let mut protected_offsets: HashSet<usize> = HashSet::new();
    for (&va, name) in &name_strings {
        // Format: underscore + name + NUL
        if let Some(off) = fw.va_to_offset(va) {
            for k in 0..(1 + name.len() + 1) {
                protected_offsets.insert(off + k);
            }
        }
    }
    for (&va, name) in &plain_name_strings {
        // Format: name + NUL
        if let Some(off) = fw.va_to_offset(va) {
            for k in 0..(name.len() + 1) {
                protected_offsets.insert(off + k);
            }
        }
    }
    // Protect C-string literals referenced as data pointers anywhere in the
    // firmware. Log-message strings like "in InTTx, writing char out to fifo\n"
    // reside in uncovered regions whose bytes decode as 8+ valid x86 instructions
    // (printable ASCII maps to arithmetic/branch opcodes), causing
    // discover_uncovered_code to misclassify them as unreachable code.
    // Scan every 4-byte window for firmware-range values that point to
    // null-terminated printable-ASCII strings (at least 2 chars before the NUL).
    for off in 0..fw.content.len().saturating_sub(3) {
        let word = u32::from_le_bytes(fw.content[off..off + 4].try_into().unwrap());
        if let Some(str_off) = fw.va_to_offset(word) {
            let str_bytes = &fw.content[str_off..];
            let mut char_count = 0usize;
            let mut is_cstring = true;
            for &b in str_bytes {
                if b == 0 {
                    break;
                }
                if b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b) {
                    char_count += 1;
                } else {
                    is_cstring = false;
                    break;
                }
            }
            if is_cstring && char_count >= 2 {
                for k in 0..=(char_count) {
                    protected_offsets.insert(str_off + k);
                }
            }
        }
    }
    // Protect any run of ≥ 8 consecutive printable-ASCII bytes (including
    // \t\r\n), regardless of the terminator. Such byte sequences (e.g.
    // "Copyright 1984-1996 Wind River Systems, Inc.") decode as 8+ valid x86
    // instructions and would otherwise be misclassified as unreachable code.
    {
        const MIN_STRING_LEN: usize = 8;
        let mut str_start = 0usize;
        let mut in_string = false;
        let content = &fw.content;
        for off in 0..=content.len() {
            let b = if off < content.len() {
                content[off]
            } else {
                0x00
            };
            let is_str_byte = b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b);
            if is_str_byte {
                if !in_string {
                    str_start = off;
                    in_string = true;
                }
            } else {
                if in_string {
                    let str_len = off - str_start;
                    if str_len >= MIN_STRING_LEN {
                        // Protect the string bytes; also protect a trailing NUL.
                        let end = if b == 0x00 { off + 1 } else { off };
                        for k in str_start..end {
                            protected_offsets.insert(k);
                        }
                    }
                }
                in_string = false;
            }
        }
    }
    // Protect runs of ≥ 3 consecutive 4-byte-aligned firmware VA values.
    // Such arrays (switch/dispatch jump tables) decode as short "instructions"
    // (clc, pop ss, adc al, …) but are data; classifying them as code causes
    // wrong instruction boundaries and size mismatches in the output.
    {
        let content = &fw.content;
        let mut i = 0usize;
        while i + 4 <= content.len() {
            let word = u32::from_le_bytes(content[i..i + 4].try_into().unwrap());
            if fw.contains_va(word) {
                let run_start = i;
                let mut j = i + 4;
                while j + 4 <= content.len() {
                    let w2 = u32::from_le_bytes(content[j..j + 4].try_into().unwrap());
                    if fw.contains_va(w2) {
                        j += 4;
                    } else {
                        break;
                    }
                }
                // A switch's `jmp [reg*4 + table]` ends in the table's own VA, and
                // padding to the table may be the 4-byte NOP `8d 74 26 00`, which
                // reads as a VA too. Neither is a table entry: keep them out.
                let mut start = run_start;
                while start < j {
                    let v = u32::from_le_bytes(content[start..start + 4].try_into().unwrap());
                    let into_run = (fw.offset_to_va(start + 4)..fw.offset_to_va(j)).contains(&v);
                    if !into_run && discover::padding_nop_len(&content[start..start + 4]) != 4 {
                        break;
                    }
                    start += 4;
                }
                if (j - start) / 4 >= 3 {
                    for k in start..j {
                        protected_offsets.insert(k);
                    }
                }
                i = j;
            } else {
                i += 4;
            }
        }
    }
    // Protect runs of ≥ 8 consecutive 2-byte LE values with a constant
    // non-zero high byte (e.g. 0xe000, 0xe001, …, 0xe0ff). Such tables
    // decode as valid x86 sequences (loopne, add variants, …) but are
    // structured data, not code. A run of one repeated byte is
    // padding (0x90, 0xcc), which is left alone. Pairs are read at both
    // byte alignments.
    {
        let content = &fw.content;
        for phase in 0..2 {
            let mut pairs = content[phase..]
                .as_chunks::<2>()
                .0
                .iter()
                .enumerate()
                .peekable();
            while let Some((start, pair)) = pairs.next() {
                let hi = pair[1];
                if hi == 0 {
                    continue;
                }
                let mut end = start + 1;
                let mut uniform = pair[0] == hi;
                while let Some((_, next)) = pairs.next_if(|(_, q)| q[1] == hi) {
                    uniform &= next[0] == hi;
                    end += 1;
                }
                if end - start >= 8 && !uniform {
                    for k in phase + 2 * start..phase + 2 * end {
                        protected_offsets.insert(k);
                    }
                }
            }
        }
    }
    // Protect VxWorks symbol table entries (16-byte VXSYM records).
    // The name_ptr field bytes often decode as valid x86 instructions
    // (e.g. 0x23 0xff = `and edi,edi`); discover_uncovered_code would
    // misclassify whole entries as unreachable code without this guard.
    for (&off, _) in &symtab_entries {
        for k in 0..16 {
            protected_offsets.insert(off + k);
        }
    }
    // Protect emu387 instruction emulator dispatch table entries (16-byte EMU387_ENTRY records).
    // Layout: {mnemonic_ptr, opcode, flags, mask}. The flags dword (e.g.
    // 0x40000000 = bytes 00 00 00 40) and mask dword decode as valid
    // instructions; without protection discover_uncovered_code classifies
    // the entry as code and blocks the EMU387_ENTRY macro emitter.
    {
        let content = &fw.content;
        let mut off = 0usize;
        while off + 16 <= content.len() {
            let d0 = u32::from_le_bytes(content[off..off + 4].try_into().unwrap());
            let d1 = u32::from_le_bytes(content[off + 4..off + 8].try_into().unwrap());
            let d2 = u32::from_le_bytes(content[off + 8..off + 12].try_into().unwrap());
            let d3 = u32::from_le_bytes(content[off + 12..off + 16].try_into().unwrap());
            // d[0] points to a short alphanumeric mnemonic string (e.g. "UD2\0").
            let is_mnemonic = fw.va_to_offset(d0).map_or(false, |str_off| {
                let bytes = &fw.content[str_off..];
                match bytes.iter().position(|&b| b == 0) {
                    Some(n) if n >= 2 && n <= 12 => bytes[..n]
                        .iter()
                        .all(|&b| b.is_ascii_alphanumeric() || b == b' '),
                    _ => false,
                }
            });
            if is_mnemonic && d1 > 0 && d1 < 0x1000 && (d2 & 0xf0000000 != 0) && d3 != 0 {
                for k in 0..16 {
                    protected_offsets.insert(off + k);
                }
            }
            off += 4;
        }
    }
    // Protect non-TEXT data symbol regions, _vt$* vtable regions, and C++
    // static data members (_ClassName$memberName). All of these have bytes
    // that decode as 8+ valid x86 instructions but are not real code.
    // Protect each such symbol's region [sym_va, next_sym_va).
    {
        let sym_vas: Vec<u32> = symbols.keys().copied().collect();
        for (i, &va) in sym_vas.iter().enumerate() {
            let sym = &symbols[&va];
            if sym.sym_type == vxworks::SYM_TYPE_TEXT && !vxworks::is_text_data_symbol(&sym.name) {
                continue;
            }
            let Some(start_off) = fw.va_to_offset(va) else {
                continue;
            };
            let end_off = sym_vas
                .get(i + 1)
                .and_then(|&next_va| fw.va_to_offset(next_va))
                .unwrap_or(fw.content.len());
            protected_offsets.extend(start_off..end_off);
        }
    }
    let uncovered_entries = discover::discover_uncovered_code(
        &fw,
        &mut code_offsets,
        &bit16_code_offsets,
        &protected_offsets,
    );
    println!(
        "Unreachable code entry points found: {}",
        uncovered_entries.len()
    );
    let uncovered_entry_vas: HashSet<u32> = uncovered_entries.iter().copied().collect();
    // The scan is linear; BFS reaches the shared epilogues it jumps to.
    code_offsets.extend(discover::discover_code(
        &fw,
        uncovered_entries,
        text_end_va,
        32,
    ));

    // Extend code coverage into inter-function alignment-NOP gaps.
    // Boundaries are: named symbols, already-discovered code offsets, and
    // auto-label targets (VA-immediates, data pointers); the last category
    // is the one that catches NOP padding before non-branch label sites.
    let mut boundary_offsets: BTreeSet<usize> = symbols
        .keys()
        .filter_map(|&va| fw.va_to_offset(va))
        .collect();
    boundary_offsets.extend(&code_offsets);

    // Bootstrap auto-labels from the pre-fill code_offsets; they serve only as
    // gap-fill boundaries and are recomputed after the fill.
    let empty_labels: HashSet<u32> = HashSet::new();
    let empty_dead: HashSet<u32> = HashSet::new();
    let bootstrap_ctx = OutputContext {
        fw: &fw,
        symbols: &symbols,
        symtab_entries: &symtab_entries,
        smv_entries: &smv_entries,
        name_strings: &name_strings,
        plain_name_strings: &plain_name_strings,
        code_offsets: &code_offsets,
        bit16_code_offsets: &bit16_code_offsets,
        annotations: &annotations,
        auto_labels: &empty_labels,
        dead_entries: &empty_dead,
        loose_encoding: args.loose,
    };
    let (bootstrap_labels, _) = compute_auto_labels(&bootstrap_ctx);
    for &va in &bootstrap_labels {
        if let Some(off) = fw.va_to_offset(va) {
            boundary_offsets.insert(off);
        }
    }

    discover::fill_padding_gaps(
        &fw,
        &mut code_offsets,
        &boundary_offsets,
        &bit16_code_offsets,
    );

    println!("Code offsets discovered: {}", code_offsets.len());

    let data_bytes = fw.content.len()
        - code_offsets
            .iter()
            .filter_map(|&off| {
                if off >= fw.content.len() {
                    return None;
                }
                let bits = if bit16_code_offsets.contains(&off) {
                    16
                } else {
                    32
                };
                let insn = decode_insn_bits(&fw.content[off..], fw.offset_to_va(off), bits);
                if insn.is_invalid() || insn.len() == 0 {
                    None
                } else {
                    Some(insn.len())
                }
            })
            .sum::<usize>();
    println!(
        "Data / uncovered bytes: {}  ({:.1}%)",
        data_bytes,
        100.0 * data_bytes as f64 / fw.content.len() as f64
    );

    // ── Prune auto-labels: remove orphans ────────────────────────────────
    // Every context below differs from `base` only in its label sets.
    let base = OutputContext {
        fw: &fw,
        symbols: &symbols,
        symtab_entries: &symtab_entries,
        smv_entries: &smv_entries,
        name_strings: &name_strings,
        plain_name_strings: &plain_name_strings,
        code_offsets: &code_offsets,
        bit16_code_offsets: &bit16_code_offsets,
        annotations: &annotations,
        auto_labels: &empty_labels,
        dead_entries: &empty_dead,
        loose_encoding: args.loose,
    };
    // Recompute auto-labels and must_keep with the FINAL code_offsets (after
    // fill_padding_gaps). The bootstrap pass above ran before alignment-NOP
    // padding was in code_offsets, so a bogus instruction decoded inside padding
    // (or overlapping a real instruction) had no NOP anchor and could be trusted
    // as a branch, creating an instruction-splitting must_keep label. With the
    // padding present, shadowed_code_starts tiles those overlaps away.
    let (mut auto_labels, must_keep) = compute_auto_labels(&base);
    // A fast structural scan (no string building) finds which labels are
    // referenced. It reports candidate targets filtered by membership in
    // auto_labels, so one pass is a fixed point.
    let referenced = collect_referenced_auto_labels(&OutputContext {
        auto_labels: &auto_labels,
        ..base
    });
    auto_labels.retain(|va| referenced.contains(va) || must_keep.contains(va));
    // Strip labels that the lookback decode in target_is_insn_interior places
    // inside an instruction. Direct branch targets and indirect-branch memory
    // operands skip that check in compute_auto_labels and land in must_keep,
    // so they can survive above.
    let interior = insn_interior_labels(&OutputContext {
        auto_labels: &auto_labels,
        ..base
    });
    auto_labels.retain(|va| !interior.contains(va));

    // Uncovered entries with no inbound branch reference get a `; dead` comment on
    // their label so the checker distinguishes them from real dead-label bugs.
    // Skip entries whose offsets are "shadowed" (covered by an earlier instruction's
    // byte span in the emitter's linear pass) because adding a label there splits
    // the instruction into db bytes and causes cascading errors.
    let shadowed = shadowed_code_starts(&base);
    let mut dead_entries: HashSet<u32> = uncovered_entry_vas
        .iter()
        .copied()
        .filter(|va| {
            !auto_labels.contains(va)
                && fw
                    .va_to_offset(*va)
                    .map(|off| !shadowed.contains(&off))
                    .unwrap_or(false)
        })
        .collect();
    auto_labels.extend(dead_entries.iter().copied());

    // Post-pass: the pruning pass keeps labels matched by raw data words
    // that are interior to another instruction's byte span (because
    // target_is_insn_interior returns false for code_offsets entries). These
    // produce db-splits and zero symbolic references. Fix in three steps:
    //
    //  1. Build a first NASM pass to find which labels ARE referenced
    //     symbolically (e.g. by dispatch-table `dd L_0x...` entries).
    //  2. Interior labels with no symbolic reference → remove from auto_labels
    //     entirely (the covering instruction reassembles identically without them).
    //  3. Boundary labels with no symbolic reference → annotate "; dead".
    let first_asm = build_asm_string(&OutputContext {
        auto_labels: &auto_labels,
        dead_entries: &dead_entries,
        ..base
    });
    let sym_refs = referenced_auto_labels(&first_asm);

    // Step 2: drop interior labels with no symbolic reference; a must_keep
    // one is reachable only from dead or raw-byte code.
    let insn_map_final = discover::build_insn_map(&fw, &code_offsets, &bit16_code_offsets);
    let mut changed = false;
    for (&off, &len) in &insn_map_final {
        for delta in 1..len {
            let va = fw.offset_to_va(off + delta);
            if !sym_refs.contains(&va) && auto_labels.remove(&va) {
                changed = true;
            }
        }
    }

    // Step 3: mark unreferenced boundary labels "; dead".
    let orphaned: HashSet<u32> = auto_labels
        .iter()
        .copied()
        .filter(|va| !sym_refs.contains(va) && !dead_entries.contains(va))
        .collect();
    if !orphaned.is_empty() {
        dead_entries.extend(orphaned);
        changed = true;
    }

    let asm_string = if changed {
        build_asm_string(&OutputContext {
            auto_labels: &auto_labels,
            dead_entries: &dead_entries,
            ..base
        })
    } else {
        first_asm
    };

    // ── Generate output ───────────────────────────────────────────────────
    generate_output(&asm_string, &args.output, &args.firmware, fw.base_va)?;

    println!("\nDone. Build with:  cd {} && make", args.output.display());
    println!(
        "Verify with:       cd {} && make check",
        args.output.display()
    );

    Ok(())
}
