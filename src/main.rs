// SPDX-License-Identifier: GPL-3.0-or-later
//! MBM firmware disassembler.
//!
//! Disassembles a VxWorks x86-32 MBM firmware image into NASM source
//! that can be reassembled into a bit-identical binary.

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;

mod annotations;
mod discover;
mod firmware;
mod format;
mod output;
mod vxworks;
mod x86;

use firmware::Firmware;
use output::{OutputContext, compute_auto_labels, generate_output};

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
}

fn main() -> Result<()> {
    let args = Args::parse();

    let fw = Firmware::load(&args.firmware)?;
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
        .filter(|(_, s)| s.sym_type == vxworks::SYM_TYPE_TEXT)
        .filter(|(_, s)| !s.name.starts_with("_vt$"))
        .map(|(&va, _)| va);
    let mut code_offsets = discover::discover_code(&fw, entry_points, 32);

    // Discover 16-bit code offsets from annotated entry points.
    let bit16_entry_points = annotations.bit16_entries.iter().copied();
    let bit16_code_offsets = discover::discover_code(&fw, bit16_entry_points, 16);
    println!("16-bit code offsets: {}", bit16_code_offsets.len());
    code_offsets.extend(&bit16_code_offsets);

    // Extend code coverage into inter-function alignment-NOP gaps.
    // Boundaries are: named symbols, already-discovered code offsets, and
    // auto-label targets (VA-immediates, data pointers); the last category
    // is the one that catches NOP padding before non-branch label sites.
    let mut boundary_offsets: std::collections::BTreeSet<usize> = symbols
        .keys()
        .filter_map(|&va| fw.va_to_offset(va))
        .collect();
    boundary_offsets.extend(&code_offsets);

    // Pre-compute auto-labels using initial code_offsets so their offsets can
    // serve as gap-fill boundaries. NOP instructions added by gap-fill don't
    // reference any VAs, so the set is stable across the fill.
    let empty_labels = std::collections::BTreeSet::new();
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
    };
    let auto_labels = compute_auto_labels(&bootstrap_ctx);
    for &va in &auto_labels {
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
        - discover::build_insn_map(&fw, &code_offsets, &bit16_code_offsets)
            .values()
            .sum::<usize>();
    println!(
        "Data / uncovered bytes: {}  ({:.1}%)",
        data_bytes,
        100.0 * data_bytes as f64 / fw.content.len() as f64
    );

    // ── Generate output ───────────────────────────────────────────────────
    let ctx = OutputContext {
        fw: &fw,
        symbols: &symbols,
        symtab_entries: &symtab_entries,
        smv_entries: &smv_entries,
        name_strings: &name_strings,
        plain_name_strings: &plain_name_strings,
        code_offsets: &code_offsets,
        bit16_code_offsets: &bit16_code_offsets,
        annotations: &annotations,
        auto_labels: &auto_labels,
    };

    generate_output(&ctx, &args.output)?;

    println!("\nDone. Build with:  cd {} && make", args.output.display());
    println!(
        "Verify with:       cd {} && make check FIRMWARE_ORIG=<path>",
        args.output.display()
    );

    Ok(())
}
