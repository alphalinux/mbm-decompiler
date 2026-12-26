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
mod constants;
mod csr;
mod discover;
mod firmware;
mod format;
mod ioport;
mod labels;
mod mmcr;
mod output;
mod sdr;
mod vxworks;
mod x86;

use annotations::Annotations;
use discover::CodeMap;
use firmware::Firmware;
use labels::{
    collect_referenced_auto_labels, compute_auto_labels, insn_interior_labels,
    referenced_auto_labels,
};
use output::{OutputContext, build_asm_string, generate_output};
use vxworks::SymbolTable;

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
    if let Some(hex) = annotations::strip_hex_prefix(s) {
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

    let symtab = vxworks::parse_symbol_table(&fw);
    println!(
        "Symbol table: {} symbols ({} entries, {} SMV entries, {} name strings, {} plain SMV names)",
        symtab.symbols.len(),
        symtab.entries.len(),
        symtab.smv_entries.len(),
        symtab.name_strings.len(),
        symtab.plain_name_strings.len()
    );

    let mut annotations = Annotations::load_from_dir(&args.annotations)?;
    annotations.add_default_labels(mmcr::mmcr_labels());

    let found = discover(&fw, &symtab, &annotations, args.loose);
    let code = CodeMap::new(&fw, &found.code_offsets, &found.bit16_code_offsets);
    constants::check_annotations(&fw, &code.insns, &annotations.constants)?;
    annotations.add_default_labels(labels::ram_variable_labels(&fw, &symtab, &code));
    let data_bytes = code.is_code.iter().filter(|&&c| !c).count();
    println!(
        "Data / uncovered bytes: {}  ({:.1}%)",
        data_bytes,
        100.0 * data_bytes as f64 / fw.content.len() as f64
    );

    let base = OutputContext::new(
        &fw,
        &symtab,
        found.text_end_va,
        &code,
        &annotations,
        args.loose,
    );
    let asm_string = finalize_labels(&base, &found.uncovered_entries);

    generate_output(&asm_string, &args.output, &args.firmware, fw.base_va)?;

    println!("\nDone. Build with:  cd {} && make", args.output.display());
    println!(
        "Verify with:       cd {} && make check",
        args.output.display()
    );

    Ok(())
}

/// What `discover` found to be code.
struct Discovery {
    /// End of `.text`: where the first initialized-data symbol begins.
    text_end_va: u32,
    code_offsets: BTreeSet<usize>,
    bit16_code_offsets: BTreeSet<usize>,
    /// Entry points that discover_uncovered_code recovered.
    uncovered_entries: Vec<u32>,
}

/// Find the code: by control flow from the TEXT symbols and the annotated
/// 16-bit entries, then unreachable functions in the uncovered spans, then
/// the alignment padding between functions.
fn discover(
    fw: &Firmware,
    symtab: &SymbolTable,
    annotations: &Annotations,
    loose: bool,
) -> Discovery {
    let symbols = &symtab.symbols;

    // Only use TEXT/code symbols as entry points; data symbols would cause
    // BFS to disassemble data regions, corrupting instruction boundaries.
    let entry_points = symbols
        .iter()
        .filter(|(_, s)| s.is_code())
        .filter(|(va, _)| {
            fw.va_to_offset(**va)
                .is_some_and(|off| !discover::text_symbol_looks_like_data(fw, off))
        })
        .map(|(&va, _)| va);
    // `.text` ends where the first initialized-data symbol begins.
    let text_end_va = symbols
        .iter()
        .filter(|(va, s)| s.sym_type == vxworks::SYM_TYPE_DATA && fw.contains_va(**va))
        .map(|(&va, _)| va)
        .min()
        .unwrap_or_else(|| fw.offset_to_va(fw.content.len()));
    let mut code_offsets = discover::discover_code(fw, entry_points, text_end_va, 32);

    // Discover 16-bit code offsets from annotated entry points.
    let bit16_entry_points = annotations.bit16_entries.iter().copied();
    let bit16_code_offsets = discover::discover_code(fw, bit16_entry_points, text_end_va, 16);
    println!("16-bit code offsets: {}", bit16_code_offsets.len());
    code_offsets.extend(&bit16_code_offsets);

    // Functions reachable only through pointers in data: scan uncovered spans
    // for instruction sequences, then follow branches from what turns up.
    let protected_offsets = discover::protected_offsets(fw, symtab);
    let uncovered_entries = discover::discover_uncovered_code(
        fw,
        &mut code_offsets,
        &bit16_code_offsets,
        &protected_offsets,
    );
    println!(
        "Unreachable code entry points found: {}",
        uncovered_entries.len()
    );
    // The scan is linear; BFS reaches the shared epilogues it jumps to.
    code_offsets.extend(discover::discover_code(
        fw,
        uncovered_entries.iter().copied(),
        text_end_va,
        32,
    ));

    let code = follow_function_pointers(fw, &mut code_offsets, &bit16_code_offsets, text_end_va);
    let ctx = OutputContext::new(fw, symtab, text_end_va, &code, annotations, loose);
    fill_padding(&ctx, &mut code_offsets, &bit16_code_offsets);

    println!("Code offsets discovered: {}", code_offsets.len());

    Discovery {
        text_end_va,
        code_offsets,
        bit16_code_offsets,
        uncovered_entries,
    }
}

/// Follow function pointers into code that neither control flow nor the
/// linear scan reached, until no new ones turn up. Returns the code map of
/// the final `code_offsets`.
fn follow_function_pointers(
    fw: &Firmware,
    code_offsets: &mut BTreeSet<usize>,
    bit16_code_offsets: &BTreeSet<usize>,
    text_end_va: u32,
) -> CodeMap {
    let mut pointed_entries = 0;
    let code = loop {
        let code = CodeMap::new(fw, code_offsets, bit16_code_offsets);
        let entries = discover::pointed_to_functions(fw, &code, bit16_code_offsets, text_end_va);
        if entries.is_empty() {
            break code;
        }
        pointed_entries += entries.len();
        let before = code_offsets.len();
        code_offsets.extend(discover::discover_code(fw, entries, text_end_va, 32));
        // An entry that decodes to nothing new would come back every pass.
        if code_offsets.len() == before {
            break code;
        }
    };
    println!("Function pointer entry points found: {pointed_entries}");
    code
}

/// Extend code coverage into the alignment NOPs between functions. A gap
/// ends at a named symbol, a code offset or an auto-label target (a VA
/// immediate or data pointer); the last is what stops the fill before NOP
/// padding at a label that nothing branches to. The auto-labels come from
/// `ctx`, the code before the fill, and are recomputed after it.
fn fill_padding(
    ctx: &OutputContext,
    code_offsets: &mut BTreeSet<usize>,
    bit16_code_offsets: &BTreeSet<usize>,
) {
    let fw = ctx.fw;
    let (bootstrap_labels, _) = compute_auto_labels(ctx);
    let boundary_offsets: BTreeSet<usize> = (ctx.symtab.symbols.keys())
        .chain(&bootstrap_labels)
        .filter_map(|&va| fw.va_to_offset(va))
        .chain(code_offsets.iter().copied())
        .collect();
    discover::fill_padding_gaps(fw, code_offsets, &boundary_offsets, bit16_code_offsets);
}

/// Settle the auto-labels and dead-entry marks for the final code map and
/// return the NASM source built with them. `base` has no labels yet.
fn finalize_labels(base: &OutputContext, uncovered_entries: &[u32]) -> String {
    let fw = base.fw;
    let code = base.code;
    // Recompute with the final code map: the padding fill_padding_gaps added
    // lets CodeMap::shadowed tile away bogus decodes inside padding, which
    // would otherwise pass for branches and split instructions with must_keep
    // labels.
    let (mut auto_labels, must_keep) = compute_auto_labels(base);
    // A fast structural scan (no string building) finds which labels are
    // referenced. It reports candidate targets filtered by membership in
    // auto_labels, so one pass is a fixed point.
    let referenced = collect_referenced_auto_labels(&base.with_auto_labels(&auto_labels));
    auto_labels.retain(|va| referenced.contains(va) || must_keep.contains(va));
    // Strip labels that the lookback decode in target_is_insn_interior places
    // inside an instruction. Direct branch targets and indirect-branch memory
    // operands skip that check in compute_auto_labels and land in must_keep,
    // so they can survive above.
    let interior = insn_interior_labels(&base.with_auto_labels(&auto_labels));
    auto_labels.retain(|va| !interior.contains(va));

    // Uncovered entries with no inbound branch reference get a `; dead` comment on
    // their label so the checker distinguishes them from real dead-label bugs.
    // Skip entries whose offsets are "shadowed" (covered by an earlier instruction's
    // byte span in the emitter's linear pass) because adding a label there splits
    // the instruction into db bytes and causes cascading errors.
    let mut dead_entries: HashSet<u32> = uncovered_entries
        .iter()
        .copied()
        .filter(|va| {
            !auto_labels.contains(va)
                && fw
                    .va_to_offset(*va)
                    .is_some_and(|off| !code.shadowed.contains(&off))
        })
        .collect();
    auto_labels.extend(dead_entries.iter().copied());

    // Post-pass: the pruning pass keeps labels matched by raw data words
    // that are interior to another instruction's byte span (because
    // target_is_insn_interior returns false at a known instruction start).
    // These produce db-splits and zero symbolic references. Fix in three
    // steps:
    //
    //  1. Build a first NASM pass to find which labels ARE referenced
    //     symbolically (e.g. by dispatch-table `dd L_0x...` entries).
    //  2. Interior labels with no symbolic reference -> remove from auto_labels
    //     entirely (the covering instruction reassembles identically without them).
    //  3. Boundary labels with no symbolic reference -> annotate "; dead".

    // Step 1: find the labels the first pass references.
    let first_asm = build_asm_string(&base.with_labels(&auto_labels, &dead_entries));
    let sym_refs = referenced_auto_labels(&first_asm);

    // Step 2: drop interior labels with no symbolic reference; a must_keep
    // one is reachable only from dead or raw-byte code.
    let mut changed = false;
    for off in code.interior_offsets() {
        let va = fw.offset_to_va(off);
        if !sym_refs.contains(&va) && auto_labels.remove(&va) {
            changed = true;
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

    if changed {
        build_asm_string(&base.with_labels(&auto_labels, &dead_entries))
    } else {
        first_asm
    }
}
