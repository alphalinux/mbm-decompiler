// SPDX-License-Identifier: GPL-3.0-or-later
//! Auto-label analysis: which firmware VAs get an `L_0x...` label, and
//! which of those the emitted NASM references.

use std::collections::{BTreeSet, HashSet};

use crate::discover::{CodeMap, jump_table_base, jump_table_entries};
use crate::firmware::{Firmware, cstring_len, is_db_text_byte, is_str_byte, read_u32_le};
use crate::format::SymbolMap;
use crate::output::OutputContext;
use crate::vxworks::{SYM_TYPE_BSS, SymbolTable};
use crate::x86::{
    find_absolute_mem_ref, find_va_immediate, get_branch_target, is_bitop_reg_imm, is_branch,
    is_conditional_branch,
};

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
    let auto = ctx.auto_labels;
    let mut refs: HashSet<u32> = HashSet::new();

    // Code instructions: branch targets, VA immediates, absolute mem-refs.
    // Branch targets reach auto_labels without the interior checks; don't
    // count interior false positives as references.
    let is_fw_va = |v| ctx.fw.contains_va(v);
    for insn in ctx.code.insns.values() {
        let imm = (!is_bitop_reg_imm(insn))
            .then(|| find_va_immediate(insn, is_fw_va))
            .flatten();
        let found = [
            get_branch_target(insn),
            imm,
            find_absolute_mem_ref(insn, is_fw_va),
        ];
        refs.extend(
            found
                .into_iter()
                .flatten()
                .filter(|t| auto.contains(t) && !is_interior_target(ctx, *t)),
        );
    }

    // Data words: every 4-byte-aligned offset that does not start an instruction.
    for off in (0..content.len().saturating_sub(3)).step_by(4) {
        if !ctx.code.insns.contains_key(&off) {
            let word = read_u32_le(content, off);
            if auto.contains(&word) {
                refs.insert(word);
            }
        }
    }

    refs
}

/// True if the firmware content offset `t_off` falls inside a C-string.
///
/// Requires two consecutive "string-like" context bytes before the target:
///   (a) byte at t_off-1 is printable ASCII and not a code byte
///   (b) byte at t_off-2 is also printable ASCII, OR is a NUL terminator
///
/// Two-byte requirement blocks instruction encodings where only one byte
/// happens to be printable (e.g. NOP2 `8d 36`: t_off-2=0x8d is not printable).
fn target_is_string_interior(ctx: &OutputContext, t_off: usize) -> bool {
    let (content, is_code) = (&ctx.fw.content, &ctx.code.is_code);
    t_off >= 2
        && !is_code[t_off - 1]
        && is_str_byte(content[t_off - 1])
        && (is_str_byte(content[t_off - 2]) || content[t_off - 2] == 0x00)
}

/// True if `t_off` is inside a known instruction, or inside one decoded from
/// 1 to 4 bytes back that starts right after known code.
fn target_is_insn_interior(ctx: &OutputContext, t_off: usize) -> bool {
    let (content, insns, is_code) = (&ctx.fw.content, &ctx.code.insns, &ctx.code.is_code);
    if insns.contains_key(&t_off) {
        return false;
    }
    if is_code[t_off] {
        return true;
    }
    // In string/data regions the byte before the target is printable ASCII or NUL
    // (C-string terminator). Lookback decodes are unreliable there (e.g. 0x00
    // decodes as `add`), so bail out and leave string-boundary labels alone.
    if t_off >= 1 && (is_str_byte(content[t_off - 1]) || content[t_off - 1] == 0x00) {
        return false;
    }
    for start in (t_off.saturating_sub(4)..t_off).rev() {
        if insns.contains_key(&start) {
            break;
        }
        if is_code[start] {
            // Decoding from inside a recognized instruction gives garbage.
            continue;
        }
        // A decode from `start` that spans `t_off` counts only when the byte
        // before `start` is inside a recognized instruction. This confirms we
        // are right after real code and not in the middle of arbitrary data
        // bytes (e.g. 0xdeadbeef) that happen to decode as a spanning
        // instruction.
        if start > 0
            && is_code[start - 1]
            && ctx
                .fw
                .decode(start, 32)
                .is_some_and(|insn| start + insn.len() > t_off)
        {
            return true;
        }
    }
    false
}

/// Walk all code offsets, disassemble, and collect firmware VAs that need
/// auto-generated labels:
/// - direct branch/call targets
/// - firmware VA immediates in non-branch instructions (push, mov, cmp, etc.)
/// - firmware VA memory references [abs32]
fn collect_code_targets(ctx: &OutputContext, sym_map: &SymbolMap) -> HashSet<u32> {
    let is_fw_va = |v| ctx.fw.contains_va(v);
    let mut targets = HashSet::new();

    for (&off, insn) in &ctx.code.insns {
        // Skip overlapping/shadowed starts: the emitter never emits them, so
        // their branch/immediate operands must not create labels.
        if ctx.code.shadowed.contains(&off) {
            continue;
        }

        if is_branch(insn) {
            if let Some(target) = get_branch_target(insn) {
                if is_fw_va(target) && !sym_map.is_known_va(target) {
                    targets.insert(target);
                }
                continue;
            }
            // Indirect branch (e.g. `jmp [eax*4 + table]`): label the base.
            if let Some(target) = find_absolute_mem_ref(insn, is_fw_va)
                && !sym_map.is_known_va(target)
            {
                targets.insert(target);
            }
            // For `jmp/call dword [reg*4 + base]` dispatch tables, also label
            // each entry in the table, the same entries discover_code follows.
            // The table may be misaligned (base not a multiple of 4), so
            // collect_data_pointer_targets (4-byte-aligned scan) misses them.
            // Applies to both `jmp` switch tables and `call [cs:reg*4+base]`
            // function dispatch tables (segment override is transparent in flat
            // 32-bit memory model).
            if !is_conditional_branch(insn)
                && let Some(base_va) = jump_table_base(insn)
            {
                for entry in jump_table_entries(ctx.fw, base_va, ctx.text_end_va) {
                    if !is_interior_target(ctx, entry) && !sym_map.is_known_va(entry) {
                        targets.insert(entry);
                    }
                }
            }
            continue;
        }

        // Non-branch: label any firmware VA used as an immediate or memory ref.
        // xor/and/or reg,imm32 use immediates as bit-masks, never as pointers.
        // All other instructions (including mov reg,imm32) use the string-interior
        // filter below to suppress numeric constants that coincidentally fall in
        // the firmware VA range (e.g. arithmetic operands inside string data).
        let imm = (!is_bitop_reg_imm(insn))
            .then(|| find_va_immediate(insn, is_fw_va))
            .flatten();
        let mem = find_absolute_mem_ref(insn, is_fw_va);
        for target in [imm, mem].into_iter().flatten() {
            if !sym_map.is_known_va(target) && !is_interior_target(ctx, target) {
                targets.insert(target);
            }
        }
    }

    targets
}

/// True if `va` lands inside a C string or inside a recognized instruction,
/// so a reference to it is a coincidental value rather than a real target.
fn is_interior_target(ctx: &OutputContext, va: u32) -> bool {
    ctx.fw.va_to_offset(va).is_some_and(|t_off| {
        target_is_string_interior(ctx, t_off) || target_is_insn_interior(ctx, t_off)
    })
}

/// True if `va` lands inside a recognized instruction.
fn is_insn_interior_va(ctx: &OutputContext, va: u32) -> bool {
    ctx.fw
        .va_to_offset(va)
        .is_some_and(|t_off| target_is_insn_interior(ctx, t_off))
}

/// How far past the last BSS symbol a RAM variable may lie.
const BSS_TAIL: u32 = 0x1000;

/// The placeholder name of the RAM variable at `va`, as in `B_0x002cd89c`.
pub fn ram_var_name(va: u32) -> String {
    format!("B_0x{va:08x}")
}

/// Placeholder names for the static RAM variables that the code addresses
/// absolutely but the symbol table does not name: each absolute memory
/// operand and VA-like immediate (the operands `format_instruction`
/// substitutes) between the end of the image and just past the last BSS
/// symbol. Named `B_0x<va>`; labels.json names override them.
pub fn ram_variable_labels(
    fw: &Firmware,
    symtab: &SymbolTable,
    code: &CodeMap,
) -> Vec<(u32, String)> {
    let lo = fw.base_va + fw.content.len() as u32;
    let Some(last_bss) = (symtab.symbols.iter().rev())
        .find(|(_, s)| s.sym_type == SYM_TYPE_BSS)
        .map(|(&va, _)| va)
    else {
        return Vec::new();
    };
    let hi = last_bss + BSS_TAIL;
    let is_ram_var = |v: u32| (lo..hi).contains(&v) && !symtab.symbols.contains_key(&v);
    let mut vas: BTreeSet<u32> = BTreeSet::new();
    // Direct branch targets are code, but `call [var]` reads a RAM variable.
    for insn in code
        .insns
        .values()
        .filter(|i| get_branch_target(i).is_none())
    {
        vas.extend(find_absolute_mem_ref(insn, is_ram_var));
        vas.extend(find_va_immediate(insn, is_ram_var));
    }
    vas.into_iter().map(|va| (va, ram_var_name(va))).collect()
}

/// Data symbols that hold no firmware pointers. sysPhysMemDesc maps
/// physical memory, and its addresses can fall inside the image's VA range.
const NON_POINTER_SYMBOLS: &[&str] = &["sysPhysMemDesc"];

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

    // Skip any window touching an instruction byte: a window that starts
    // inside a multi-byte instruction would read its encoding as a pointer.
    let is_code = &ctx.code.is_code;
    // Symbols whose dwords are never firmware VAs, as content offsets.
    let non_pointer: Vec<std::ops::Range<usize>> = NON_POINTER_SYMBOLS
        .iter()
        .filter_map(|name| {
            let (start, end) = ctx.symtab.extent(name)?;
            Some(ctx.fw.va_to_offset(start)?..ctx.fw.va_to_offset(end).unwrap_or(len))
        })
        .collect();

    let mut off = 0;
    while off + 4 <= len {
        if non_pointer.iter().any(|r| r.contains(&off)) {
            off += 4;
            continue;
        }
        if !(off..off + 4).any(|b| is_code[b]) {
            let word = read_u32_le(content, off);
            if ctx.fw.contains_va(word) {
                // Also suppress if the source bytes are inside a string literal
                // (e.g. "%8s  \0" contains bytes 73 20 20 00 = VA 0x00202073).
                let suppress =
                    target_is_string_interior(ctx, off) || is_insn_interior_va(ctx, word);
                if !suppress && !sym_map.is_known_va(word) {
                    targets.insert(word);
                }
            } else if let Some(str_len) = cstring_len(content, off, 2, is_db_text_byte) {
                // Not a firmware VA; skip cstring spans to avoid treating their
                // printable bytes as pointer targets on subsequent 4-byte steps.
                off += (str_len + 3) & !3;
                continue;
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
/// `collect_code_targets` results (branch/call targets, VA immediates,
/// absolute memory references) that pruning must keep even when nothing
/// seems to reference them. A branch with a label inside its own bytes is
/// emitted as `db`, so the reference scan never sees its target. If pruning
/// then removed the inner label, the branch would come back as an
/// instruction naming a target with no label, and NASM would emit an
/// R_386_PC8 relocation for it.
pub fn compute_auto_labels(ctx: &OutputContext) -> (HashSet<u32>, HashSet<u32>) {
    let bootstrap_map = ctx.without_labels().symbol_map();
    let code_targets = collect_code_targets(ctx, &bootstrap_map);
    let mut labels = code_targets.clone();
    collect_data_pointer_targets(ctx, &bootstrap_map, &mut labels);

    // Remove labels at any interior byte of VXSYM (16-byte) and SMV (24-byte)
    // entries. False-positive auto-labels can land on any byte inside an
    // entry, not just field boundaries; any interior label blocks the macro
    // emitter.
    //
    // Also remove labels at the START of an entry that collect_code_targets
    // did not find. These arise when a data-pointer scan added the VA,
    // but the data word that pointed here is consumed by the VXSYM/SMV macro
    // emitter; the resulting `dd L_0x...` reference never appears in the output,
    // leaving the auto-label orphaned.
    let entries = (ctx.symtab.entries.keys().map(|&o| (o, 16)))
        .chain(ctx.symtab.smv_entries.keys().map(|&o| (o, 24)));
    for (entry_off, size) in entries {
        let start_va = ctx.fw.offset_to_va(entry_off);
        if !code_targets.contains(&start_va) {
            labels.remove(&start_va);
        }
        for delta in 1..size {
            labels.remove(&(start_va + delta));
        }
    }

    // Remove labels that fall inside (not at the start of) a code instruction,
    // unless collect_code_targets found them (branch targets, VA immediates,
    // absolute memory references).
    //
    // A label at instruction_offset+1..+len-1 splits the instruction into
    // individual db bytes, preventing branch-target operands from being emitted
    // symbolically, which causes those targets to look unreferenced in the
    // pruning pass and be incorrectly pruned.
    //
    // Code targets are exempted: if a VA is simultaneously inside some
    // instruction span AND a code target, the label must be kept. Such
    // contradictions arise when BFS disassembles string constants (e.g.
    // symbol-table entries typed as TEXT) and produces overlapping fake
    // instruction boundaries; removing the branch target would leave
    // `je short 0x0011ebc1` (bare hex) in the output, which NASM/ld cannot
    // relocate.
    for off in ctx.code.interior_offsets() {
        let va = ctx.fw.offset_to_va(off);
        if !code_targets.contains(&va) {
            labels.remove(&va);
        }
    }

    // The must-keep set: code targets that survived all pruning passes above.
    let must_keep: HashSet<u32> = code_targets.intersection(&labels).copied().collect();

    (labels, must_keep)
}

/// Return the subset of `ctx.auto_labels` that land inside a recognized
/// instruction's byte span (instruction-interior false positives).
///
/// Catches direct branch targets and indirect-branch memory operands, which
/// `compute_auto_labels` keeps without running `target_is_insn_interior` on
/// them.
pub fn insn_interior_labels(ctx: &OutputContext) -> HashSet<u32> {
    ctx.auto_labels
        .iter()
        .copied()
        .filter(|&va| is_insn_interior_va(ctx, va))
        .collect()
}
