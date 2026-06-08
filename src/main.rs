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
use output::{OutputContext, generate_output};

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

    let (symbols, symtab_entries, name_strings) = vxworks::parse_symbol_table(&fw);
    println!("Symbols: {}", symbols.len());

    let annotations = annotations::Annotations::load_from_dir(&args.annotations)?;

    // ── Initialize Capstone ───────────────────────────────────────────────
    let cs = x86::create_capstone()?;

    // Only use TEXT/code symbols as entry points; data symbols would cause
    // BFS to disassemble data regions, corrupting instruction boundaries.
    let entry_points = symbols
        .iter()
        .filter(|(_, s)| s.sym_type == vxworks::SYM_TYPE_TEXT)
        .filter(|(_, s)| !s.name.starts_with("_vt$"))
        .map(|(&va, _)| va);
    let code_offsets = discover::discover_code(&cs, &fw, entry_points);
    println!("Code offsets discovered: {}", code_offsets.len());

    let data_bytes = fw.content.len()
        - discover::build_insn_map(&cs, &fw, &code_offsets)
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
        name_strings: &name_strings,
        code_offsets: &code_offsets,
        annotations: &annotations,
        cs: &cs,
    };

    generate_output(&ctx, &args.output)?;

    println!("\nDone. Build with:  cd {} && make", args.output.display());
    println!(
        "Verify with:       cd {} && make check FIRMWARE_ORIG=<path>",
        args.output.display()
    );

    Ok(())
}
