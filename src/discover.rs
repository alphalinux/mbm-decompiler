// SPDX-License-Identifier: GPL-3.0-or-later
//! Control-flow-driven code discovery.
//!
//! Starting from every known symbol entry point, follows instructions and marks
//! byte offsets as Code. Branch targets within the image are added to the work
//! queue, so internal (non-exported) functions reachable from exported ones are
//! also discovered.

use std::collections::{BTreeSet, HashSet, VecDeque};

use capstone::prelude::*;

use crate::firmware::Firmware;
use crate::x86::{get_branch_target, is_block_terminator, is_call, is_conditional_branch};

/// Run control-flow discovery. Returns the set of content offsets that
/// contain (the first byte of) a discovered instruction.
pub fn discover_code(
    cs: &Capstone,
    fw: &Firmware,
    entry_vas: impl IntoIterator<Item = u32>,
) -> BTreeSet<usize> {
    let mut code_offsets: BTreeSet<usize> = BTreeSet::new();
    let mut visited: HashSet<u32> = HashSet::new();
    let mut queue: VecDeque<u32> = entry_vas.into_iter().collect();

    while let Some(va) = queue.pop_front() {
        if !visited.insert(va) {
            continue;
        }

        let Some(start_off) = fw.va_to_offset(va) else {
            continue;
        };

        // Linear sweep from this entry point.
        let mut off = start_off;
        loop {
            if off >= fw.content.len() {
                break;
            }

            let slice = &fw.content[off..];
            let insns = match cs.disasm_count(slice, fw.offset_to_va(off) as u64, 1) {
                Ok(i) => i,
                Err(_) => break,
            };

            let insn = match insns.iter().next() {
                Some(i) => i,
                None => break,
            };

            let insn_len = insn.bytes().len();
            if insn_len == 0 {
                break;
            }

            code_offsets.insert(off);

            // Enqueue branch targets.
            let is_cond = is_conditional_branch(&insn);
            let is_uncond_jmp = insn.mnemonic().unwrap_or("") == "jmp";
            let is_direct_call = is_call(&insn);

            if is_cond || is_uncond_jmp || is_direct_call {
                if let Some(target) = get_branch_target(cs, &insn) {
                    if fw.contains_va(target) && !visited.contains(&target) {
                        queue.push_back(target);
                    }
                }
            }

            let is_term = is_block_terminator(&insn);
            off += insn_len;

            if is_term {
                break;
            }
        }
    }

    code_offsets
}

/// For every content offset in `code_offsets`, disassemble and record the
/// instruction length. Returns a BTreeMap from offset to (insn_len, mnemonic).
/// Used later to determine if a non-code offset is data.
pub fn build_insn_map(
    cs: &Capstone,
    fw: &Firmware,
    code_offsets: &BTreeSet<usize>,
) -> std::collections::BTreeMap<usize, usize> {
    let mut map = std::collections::BTreeMap::new();

    for &off in code_offsets {
        if off >= fw.content.len() {
            continue;
        }
        let slice = &fw.content[off..];
        if let Ok(insns) = cs.disasm_count(slice, fw.offset_to_va(off) as u64, 1) {
            if let Some(insn) = insns.iter().next() {
                map.insert(off, insn.bytes().len());
            }
        }
    }

    map
}
