// SPDX-License-Identifier: GPL-3.0-or-later
//! Control-flow-driven code discovery.
//!
//! Starting from every known symbol entry point, follows instructions and marks
//! byte offsets as Code. Branch targets within the image are added to the work
//! queue, so internal (non-exported) functions reachable from exported ones are
//! also discovered.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use crate::firmware::Firmware;
use crate::x86::{
    decode_insn_bits, get_branch_target, is_block_terminator, is_call, is_conditional_branch,
};

/// Run control-flow discovery, decoding in `bits` (16 or 32) mode. Returns
/// the set of content offsets that contain (the first byte of) a discovered
/// instruction.
pub fn discover_code(
    fw: &Firmware,
    entry_vas: impl IntoIterator<Item = u32>,
    bits: u32,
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

            let insn = decode_insn_bits(&fw.content[off..], fw.offset_to_va(off), bits);
            if insn.is_invalid() || insn.len() == 0 {
                break;
            }

            let insn_len = insn.len();
            code_offsets.insert(off);

            // Enqueue branch targets.
            if is_conditional_branch(&insn)
                || insn.mnemonic() == iced_x86::Mnemonic::Jmp
                || is_call(&insn)
            {
                if let Some(target) = get_branch_target(&insn) {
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

/// Largest N accepted in a jmp-over-NOP (`eb N` + N `0x90`). Padding to a
/// 16-byte boundary is at most 15 bytes, i.e. `eb 0d` plus 13 NOPs.
const MAX_NOP_JMP_SKIP: usize = 13;

/// If `bytes` starts with a known alignment-NOP sequence, return its byte
/// length; otherwise return 0. Only exact NOP encodings are accepted to
/// prevent treating data bytes (C strings, jump tables, etc.) as padding.
pub fn padding_nop_len(bytes: &[u8]) -> usize {
    match bytes {
        // 1-byte NOP
        [0x90, ..] => 1,
        // 2-byte LEA ESI,[ESI]: mod=00, no displacement
        [0x8d, 0x36, ..] => 2,
        // 3-byte LEA ESI,[ESI+0]: mod=01, disp8=0
        [0x8d, 0x76, 0x00, ..] => 3,
        // 4-byte Diab NOP: mod=01, disp8=0, redundant SIB (index=ESP/none)
        [0x8d, 0x74, 0x26, 0x00, ..] => 4,
        // 6-byte LEA ESI,[ESI+0]: mod=10, disp32=0 (no SIB)
        [0x8d, 0xb6, 0x00, 0x00, 0x00, 0x00, ..] => 6,
        // 7-byte Diab NOP: mod=10, disp32=0, redundant SIB (index=ESP/none)
        [0x8d, 0xb4, 0x26, 0x00, 0x00, 0x00, 0x00, ..] => 7,
        // jmp-over-NOP, for large alignment padding.
        [0xeb, ..] => nop_jmp_len(bytes)
            .filter(|&n| n <= 2 + MAX_NOP_JMP_SKIP)
            .unwrap_or(0),
        _ => 0,
    }
}

/// Total length of a jmp-over-NOP (`eb N` then N 0x90 bytes, N > 0) at the
/// start of `bytes`: the jump skips the filler.
pub fn nop_jmp_len(bytes: &[u8]) -> Option<usize> {
    let [0xeb, n, rest @ ..] = bytes else {
        return None;
    };
    let n = usize::from(*n);
    (n > 0 && rest.get(..n)?.iter().all(|&b| b == 0x90)).then_some(2 + n)
}

/// Record the NOP of length `nlen` at `off`. A jmp-over-NOP also records each
/// skipped `0x90` byte so the output emitter treats them as code, not data.
fn push_padding_nop(offs: &mut Vec<usize>, off: usize, nlen: usize, content: &[u8]) {
    offs.push(off);
    if content[off] == 0xeb {
        offs.extend(off + 2..off + nlen);
    }
}

/// Fill inter-function NOP/alignment gaps into `code_offsets`.
///
/// After each block-terminator (`ret`, `jmp`, …) that is followed by bytes
/// not already in `code_offsets`, adds any gap consisting entirely of known
/// NOP/alignment sequences up to the next offset in `boundary_offsets`.
///
/// This recovers alignment-NOP sequences (e.g. Diab's 4-byte and 7-byte LEA
/// NOPs) that are unreachable by fall-through and therefore missed by BFS.
/// Only whitelisted NOP encodings are accepted; arbitrary valid x86 (e.g.
/// printable-ASCII data bytes that happen to decode as instructions) is
/// rejected to prevent false positives.
pub fn fill_padding_gaps(
    fw: &Firmware,
    code_offsets: &mut BTreeSet<usize>,
    boundary_offsets: &BTreeSet<usize>,
    bit16_offsets: &BTreeSet<usize>,
) {
    let insn_map = build_insn_map(fw, code_offsets, bit16_offsets);

    let mut extra: BTreeSet<usize> = BTreeSet::new();

    // The padding patterns are 32-bit encodings, and the gap would join
    // code_offsets as 32-bit code, so skip the terminators of 16-bit blocks.
    for (&off, &len) in insn_map.iter().filter(|(o, _)| !bit16_offsets.contains(o)) {
        let insn = decode_insn_bits(&fw.content[off..], fw.offset_to_va(off), 32);
        if insn.is_invalid() || !is_block_terminator(&insn) {
            continue;
        }

        let gap_start = off + len;
        if gap_start >= fw.content.len() {
            continue;
        }
        if code_offsets.contains(&gap_start) || extra.contains(&gap_start) {
            continue;
        }

        let Some(&gap_end) = boundary_offsets.range(gap_start..).next() else {
            continue;
        };
        if gap_end == gap_start {
            continue;
        }

        // Only accept gaps that consist entirely of known alignment-NOP patterns.
        let mut cur = gap_start;
        let mut gap_offs: Vec<usize> = Vec::new();
        while cur < gap_end {
            let glen = padding_nop_len(&fw.content[cur..gap_end]);
            if glen == 0 {
                break;
            }
            push_padding_nop(&mut gap_offs, cur, glen, &fw.content);
            cur += glen;
        }
        if cur == gap_end {
            extra.extend(gap_offs);
        }
    }

    // Second pass: backward NOP scan from each boundary.
    // Handles data→code transitions where NOPs follow a data region rather than
    // a block terminator; these are invisible to the forward pass above.
    // The NOP-only restriction still applies; non-NOP bytes terminate the scan.
    for &gap_end in boundary_offsets.iter() {
        if gap_end == 0 || gap_end > fw.content.len() {
            continue;
        }
        let mut cur = gap_end;
        let mut nop_offs: Vec<usize> = Vec::new();
        loop {
            let found = (1..=cur.min(2 + MAX_NOP_JMP_SKIP)).rev().find(|&len| {
                let start = cur - len;
                !code_offsets.contains(&start)
                    && !extra.contains(&start)
                    && padding_nop_len(&fw.content[start..cur]) == len
            });
            match found {
                Some(len) => {
                    cur -= len;
                    push_padding_nop(&mut nop_offs, cur, len, &fw.content);
                }
                None => break,
            }
        }
        // A run that begins inside a decoded instruction (e.g. 0x90 bytes in
        // the tail of an imm32) is part of that instruction up to its end.
        if !nop_offs.is_empty()
            && let Some(&prev) = code_offsets.range(..cur).next_back()
        {
            let bits = if bit16_offsets.contains(&prev) {
                16
            } else {
                32
            };
            let insn = decode_insn_bits(&fw.content[prev..], fw.offset_to_va(prev), bits);
            let end = prev + insn.len();
            nop_offs.retain(|&o| o >= end);
        }
        extra.extend(nop_offs);
    }

    code_offsets.extend(extra);
}

/// For every content offset in `code_offsets`, disassemble and record the
/// instruction length. Returns a BTreeMap from offset to instruction length.
/// Used later to determine if a non-code offset is data.
pub fn build_insn_map(
    fw: &Firmware,
    code_offsets: &BTreeSet<usize>,
    bit16_offsets: &BTreeSet<usize>,
) -> BTreeMap<usize, usize> {
    let mut map = BTreeMap::new();
    for &off in code_offsets {
        if off >= fw.content.len() {
            continue;
        }
        let bits = if bit16_offsets.contains(&off) { 16 } else { 32 };
        let insn = decode_insn_bits(&fw.content[off..], fw.offset_to_va(off), bits);
        if !insn.is_invalid() && insn.len() > 0 {
            map.insert(off, insn.len());
        }
    }
    map
}
