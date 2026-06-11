// SPDX-License-Identifier: GPL-3.0-or-later
//! Control-flow-driven code discovery.
//!
//! Starting from every known symbol entry point, follows instructions and marks
//! byte offsets as Code. Branch targets within the image are added to the work
//! queue, so internal (non-exported) functions reachable from exported ones are
//! also discovered.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use crate::firmware::{Firmware, cstring_len, is_str_byte};
use crate::x86::{
    decode_insn, decode_insn_bits, get_branch_target, is_block_terminator, is_call,
    is_conditional_branch, is_loope_or_loopne,
};

/// Instructions that never appear in compiled C code: decoding one means the
/// scan has wandered into data.
fn is_suspicious_mnemonic(insn: &iced_x86::Instruction) -> bool {
    matches!(
        insn.mnemonic(),
        iced_x86::Mnemonic::Daa
            | iced_x86::Mnemonic::Das
            | iced_x86::Mnemonic::Aas
            | iced_x86::Mnemonic::Aaa
            | iced_x86::Mnemonic::Aad
            | iced_x86::Mnemonic::Aam
            | iced_x86::Mnemonic::Enter
            | iced_x86::Mnemonic::Into
    )
}

/// Upper bound on the entries scanned in one indirect jump or call table.
/// The largest table in the MBM image has 257 entries (0x251204); the bound
/// only stops a runaway scan through an array of VAs that is not a table.
const MAX_TABLE_ENTRIES: usize = 1024;

/// Run control-flow discovery, decoding in `bits` (16 or 32) mode. Returns
/// the set of content offsets that contain (the first byte of) a discovered
/// instruction.
///
/// `text_end_va` is the end of `.text`: indirect jump and call table entries
/// pointing at or beyond it end the table scan.
pub fn discover_code(
    fw: &Firmware,
    entry_vas: impl IntoIterator<Item = u32>,
    text_end_va: u32,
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

            // BCD/ASCII adjust instructions, enter, into, and null-byte pairs
            // (add [eax],al, opcode 0x00 0x00) never appear in compiled C
            // code; stop rather than decode garbage data.
            if is_suspicious_mnemonic(&insn) {
                break;
            }
            if insn.len() == 2
                && fw.content[off] == 0x00
                && off + 1 < fw.content.len()
                && fw.content[off + 1] == 0x00
            {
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
                // Indirect dispatch through a dword pointer table:
                //   jmp  dword [reg*4 + table_va]   (switch)
                //   call dword [reg*4 + table_va]   (handler/vtable)
                // Scan the table entries as code entry points.
                if bits == 32 && (insn.mnemonic() == iced_x86::Mnemonic::Jmp || is_call(&insn)) {
                    if let Some(table_va) = jump_table_base(&insn) {
                        if let Some(tbl_off) = fw.va_to_offset(table_va) {
                            let targets = fw.content[tbl_off..]
                                .chunks_exact(4)
                                .take(MAX_TABLE_ENTRIES)
                                .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
                                .take_while(|&t| fw.contains_va(t) && t < text_end_va);
                            for target in targets {
                                if !visited.contains(&target) {
                                    queue.push_back(target);
                                }
                            }
                        }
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

/// True if a TEXT symbol at content offset `off` is data rather than a
/// function entry: its first byte is an ADD r/m opcode (0x00-0x03), never a
/// function prologue, or it looks like a C string.
pub fn text_symbol_looks_like_data(fw: &Firmware, off: usize) -> bool {
    fw.content[off] <= 0x03 || looks_like_text_string(fw, off)
}

/// Returns true if the bytes at `off` look like an in-`.text` C string rather
/// than code: a run of at least `MIN` printable-ASCII bytes (incl. \t\r\n)
/// terminated by NUL.
///
/// VxWorks stores read-only string literals in the `.text` section with
/// `SYM_TYPE_TEXT`, so the symbol-type filter alone cannot distinguish them
/// from functions. Such a symbol used as a code entry point makes the BFS
/// sweep forward through the string (and any data following it), decoding
/// printable bytes as bogus instructions. Real functions do not begin with
/// several printable bytes and a NUL, and a string symbol that were code
/// would still be found by BFS from whatever `call`s it.
///
/// The exception is `push imm32` (0x68, 'h') with an immediate that is a
/// firmware VA: its high byte is 0x00, so when its other three bytes are
/// printable it reads as "h", three characters and a NUL.
fn looks_like_text_string(fw: &Firmware, off: usize) -> bool {
    const MIN: usize = 3;
    let content = &fw.content;
    if content[off] == 0x68 && off + 5 <= content.len() {
        let imm = u32::from_le_bytes(content[off + 1..off + 5].try_into().unwrap());
        if fw.contains_va(imm) {
            return false;
        }
    }
    cstring_len(content, off, MIN, is_str_byte).is_some()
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
    let len = fw.content.len();

    // Flat coverage bitmap: O(1) contains check, avoids repeated BTree lookups.
    let mut coverage = vec![false; len];
    for &off in code_offsets.iter() {
        if off < len {
            coverage[off] = true;
        }
    }

    let mut extra: HashSet<usize> = HashSet::new();

    // Forward pass: scan every code instruction; after block terminators, look
    // for a NOP-only gap up to the next boundary.
    // Decode once here rather than calling build_insn_map (avoids a BTreeMap
    // allocation and a second full decode pass over ~417K instructions).
    // The padding patterns are 32-bit encodings, and the gap would join
    // code_offsets as 32-bit code, so skip the terminators of 16-bit blocks.
    for &off in code_offsets.iter().filter(|o| !bit16_offsets.contains(o)) {
        if off >= len {
            continue;
        }
        let insn = decode_insn_bits(&fw.content[off..], fw.offset_to_va(off), 32);
        if insn.is_invalid() || insn.len() == 0 || !is_block_terminator(&insn) {
            continue;
        }

        let gap_start = off + insn.len();
        if gap_start >= len {
            continue;
        }
        if coverage[gap_start] || extra.contains(&gap_start) {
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
        let mut cur = gap_end;
        let mut nop_offs: Vec<usize> = Vec::new();
        loop {
            let found = (1..=cur.min(2 + MAX_NOP_JMP_SKIP)).rev().find(|&nlen| {
                let start = cur - nlen;
                !coverage[start]
                    && !extra.contains(&start)
                    && padding_nop_len(&fw.content[start..cur]) == nlen
            });
            match found {
                Some(nlen) => {
                    cur -= nlen;
                    push_padding_nop(&mut nop_offs, cur, nlen, &fw.content);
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

/// Scan uncovered byte spans for unreachable 32-bit code via linear disassembly.
///
/// After control-flow BFS from all symbol entry points, some code remains
/// uncovered because it is only reachable via function pointers in data
/// regions; no exported symbol points to it. Scan every 4-byte-aligned
/// uncovered offset and attempt linear decode: if at least `MIN_INSNS` valid
/// 32-bit instructions decode and the run ends at a block terminator or
/// merges into already-known code, classify the run as code.
///
/// Returns the VA of each newly detected entry point; the caller should run a
/// follow-up `discover_code` pass to pick up any callees reachable from those
/// entry points.
pub fn discover_uncovered_code(
    fw: &Firmware,
    code_offsets: &mut BTreeSet<usize>,
    bit16_offsets: &BTreeSet<usize>,
    protected_offsets: &HashSet<usize>,
) -> Vec<u32> {
    const MIN_INSNS: usize = 8;
    const MAX_INSNS: usize = 256;

    let content = &fw.content;
    let len = content.len();

    // Flat byte-indexed coverage array replaces BTree range queries in the inner
    // loop. O(log n) range lookups were the dominant cost; O(1) array access
    // eliminates them entirely.
    //   0 = uncovered
    //   1 = start of a known instruction  (merge target → accept if count ≥ MIN)
    //   2 = interior byte of an instruction (cursor landed inside → reject)
    let mut coverage = vec![0u8; len];
    for &off in code_offsets.iter() {
        if off >= len {
            continue;
        }
        let bits = if bit16_offsets.contains(&off) { 16 } else { 32 };
        let insn = decode_insn_bits(&content[off..], fw.offset_to_va(off), bits);
        if insn.is_invalid() || insn.len() == 0 {
            continue;
        }
        if coverage[off] == 0 {
            coverage[off] = 1;
        }
        for c in &mut coverage[off + 1..off + insn.len()] {
            if *c == 0 {
                *c = 2;
            }
        }
    }

    let mut entries: Vec<u32> = Vec::new();
    // 4-byte-aligned offsets within a cleanly-terminated but too-short run.
    // Starting a new scan from the interior of such a run would decode a
    // cross-entry sequence that accumulates enough instructions to pass the
    // MIN_INSNS threshold while covering the real entry's bytes as interior,
    // which suppresses the correct label and causes ptr-to-interior errors.
    let mut short_run_interiors: HashSet<usize> = HashSet::new();
    let mut off = 0usize;

    while off + 4 <= len {
        if coverage[off] != 0 || bit16_offsets.contains(&off) || short_run_interiors.contains(&off)
        {
            off += 4;
            continue;
        }
        // Opcodes 0x00–0x03 (ADD r/m, r8/r32) are never function prologues.
        // Sequences like `03 e0` (add esp,eax) inside data tables pass the
        // 8-instruction heuristic but are clearly not code entry points.
        if content[off] <= 0x03 {
            off += 4;
            continue;
        }

        let entry_va = fw.offset_to_va(off);
        let mut cur = off;
        let mut count = 0usize;
        let mut run: Vec<(usize, usize)> = Vec::new();
        let mut hit_terminator = false;

        let accepted = loop {
            if cur >= len || count >= MAX_INSNS {
                break false;
            }
            match coverage[cur] {
                1 => break count >= MIN_INSNS, // merge into known code
                2 => break false,              // inside an instruction's bytes
                _ => {}
            }
            let insn = decode_insn(&content[cur..], fw.offset_to_va(cur));
            if insn.is_invalid() || insn.len() == 0 {
                break false;
            }
            // BCD/ASCII adjust instructions, enter, and into never appear in
            // compiled C code; their presence signals garbage data being
            // decoded as code.
            if is_suspicious_mnemonic(&insn) {
                break false;
            }
            // A conditional branch whose target is the immediately following
            // instruction is semantically a NOP. This pattern never occurs in
            // compiled C but does arise when a prefix byte (e.g. 0xf2 = BND)
            // inside a data region is decoded as part of a Jcc.
            if is_conditional_branch(&insn)
                && let Some(target) = get_branch_target(&insn)
            {
                let next_va = fw.offset_to_va(cur + insn.len());
                if target == next_va {
                    break false;
                }
                // Backward branch to before the run's entry point that
                // isn't already classified as code almost always means
                // garbage data is being decoded. Real backward branches
                // in compiled C either loop within the current run or
                // merge into already-discovered code.
                if target < fw.offset_to_va(off) {
                    let not_known = fw
                        .va_to_offset(target)
                        .is_none_or(|t| t >= len || coverage[t] == 0);
                    if not_known {
                        break false;
                    }
                }
            }
            // loope/loopne with a target outside the current candidate run
            // and outside already-known code almost always means a data byte
            // (0xe0/0xe1) was misread as an instruction. Real backward
            // loops branch back into the run we already scanned [off, cur);
            // real forward loops land in already-classified code.
            if is_loope_or_loopne(&insn) {
                let target_in_run_or_code = get_branch_target(&insn)
                    .and_then(|t| fw.va_to_offset(t))
                    .is_some_and(|t_off| {
                        // backward branch into the current candidate run
                        (t_off >= off && t_off < cur)
                        // or already classified as code
                        || (t_off < len && coverage[t_off] != 0)
                    });
                if !target_in_run_or_code {
                    break false;
                }
            }
            if insn.len() == 2 && content[cur] == 0x00 && cur + 1 < len && content[cur + 1] == 0x00
            {
                break false;
            }
            run.push((cur, insn.len()));
            count += 1;
            let term = is_block_terminator(&insn);
            cur += insn.len();
            if term {
                hit_terminator = true;
                break count >= MIN_INSNS;
            }
        };

        // Reject if any byte in the run is protected or overlaps existing code.
        let overlaps_protected = run.iter().any(|&(start, insn_len)| {
            (start..start + insn_len)
                .any(|b| protected_offsets.contains(&b) || (b != start && coverage[b] != 0))
        });

        if accepted && !overlaps_protected {
            entries.push(entry_va);
            for &(start, insn_len) in &run {
                if coverage[start] == 0 {
                    coverage[start] = 1;
                }
                for c in &mut coverage[start + 1..start + insn_len] {
                    if *c == 0 {
                        *c = 2;
                    }
                }
            }
            code_offsets.extend(run.iter().map(|&(start, _)| start));
        } else if hit_terminator && !overlaps_protected {
            // Short but cleanly-terminated run (e.g. a 3-instruction dispatch
            // stub): block scans from its interior (see short_run_interiors).
            let run_end = run.last().map(|&(s, l)| s + l).unwrap_or(off + 4);
            let mut skip = off + 4;
            while skip < run_end {
                short_run_interiors.insert(skip);
                skip += 4;
            }
        }
        off += 4;
    }

    entries
}

/// If operand 0 of `insn` is `[reg*4 + disp32]` with no base register, as in
/// an indirect jump or call through a table, return disp32: the table base VA.
pub fn jump_table_base(insn: &iced_x86::Instruction) -> Option<u32> {
    use iced_x86::{OpKind, Register};
    let disp = insn.memory_displacement64() as u32;
    (insn.op0_kind() == OpKind::Memory
        && insn.memory_base() == Register::None
        && insn.memory_index() != Register::None
        && insn.memory_index_scale() == 4
        && disp != 0)
        .then_some(disp)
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
