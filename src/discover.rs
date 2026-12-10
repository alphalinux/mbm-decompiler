// SPDX-License-Identifier: GPL-3.0-or-later
//! Control-flow-driven code discovery.
//!
//! Starting from every known symbol entry point, follows instructions and marks
//! byte offsets as Code. Branch targets within the image are added to the work
//! queue, so internal (non-exported) functions reachable from exported ones are
//! also discovered.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::ops::Range;

use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::firmware::{
    Firmware, aligned_dwords, cstring_len, is_str_byte, read_dwords, read_u32_le, text_run_len,
};
use crate::vxworks::{SYMTAB_ENTRY_LEN, SymbolTable};
use crate::x86::{
    get_branch_target, immediates, is_block_terminator, is_branch, is_conditional_branch,
};

/// True if the 32-bit `insn` at `off` never appears in compiled C code, so
/// decoding it means the scan has wandered into data: BCD/ASCII adjust,
/// enter, into, or `add [eax], al` (00 00).
fn looks_like_data_insn(content: &[u8], off: usize, insn: &Instruction) -> bool {
    matches!(
        insn.mnemonic(),
        Mnemonic::Daa
            | Mnemonic::Das
            | Mnemonic::Aas
            | Mnemonic::Aaa
            | Mnemonic::Aad
            | Mnemonic::Aam
            | Mnemonic::Enter
            | Mnemonic::Into
    ) || content[off..].starts_with(&[0x00, 0x00])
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
        while let Some(insn) = fw.decode(off, bits) {
            // Stop rather than decode garbage data. The 16-bit walk skips
            // this check: it starts only from annotated entry points in
            // hand-written startup code, not from guessed ones.
            if bits == 32 && looks_like_data_insn(&fw.content, off, &insn) {
                break;
            }

            code_offsets.insert(off);

            // Enqueue branch targets.
            if is_branch(&insn) {
                if let Some(target) = get_branch_target(&insn)
                    && fw.contains_va(target)
                    && !visited.contains(&target)
                {
                    queue.push_back(target);
                }
                // Indirect dispatch through a dword pointer table:
                //   jmp  dword [reg*4 + table_va]   (switch)
                //   call dword [reg*4 + table_va]   (handler/vtable)
                // Scan the table entries as code entry points.
                if bits == 32
                    && !is_conditional_branch(&insn)
                    && let Some(table_va) = jump_table_base(&insn)
                {
                    for target in jump_table_entries(fw, table_va, text_end_va) {
                        if !visited.contains(&target) {
                            queue.push_back(target);
                        }
                    }
                }
            }

            off += insn.len();
            if is_block_terminator(&insn) {
                break;
            }
        }
    }

    code_offsets
}

/// True if `b` is an ADD r/m opcode (0x00-0x03), which never starts a
/// function prologue.
fn is_add_rm_opcode(b: u8) -> bool {
    b <= 0x03
}

/// True if a TEXT symbol at content offset `off` is data rather than a
/// function entry: its first byte is an ADD r/m opcode, or it looks like a
/// C string.
pub fn text_symbol_looks_like_data(fw: &Firmware, off: usize) -> bool {
    is_add_rm_opcode(fw.content[off]) || looks_like_text_string(fw, off)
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
        let imm = read_u32_le(content, off + 1);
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
/// After each block-terminator (`ret`, `jmp`, ...) that is followed by bytes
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

    // Instruction starts, known and added: O(1) lookups instead of BTree ones.
    let mut coverage = vec![false; len];
    for &off in code_offsets.iter() {
        coverage[off] = true;
    }

    // Added offsets go to `extra` until the end, so the passes see only the
    // decoded instructions in code_offsets.
    let mut extra: Vec<usize> = Vec::new();
    let accept = |coverage: &mut [bool], extra: &mut Vec<usize>, offs: Vec<usize>| {
        for &o in &offs {
            coverage[o] = true;
        }
        extra.extend(offs);
    };

    // Forward pass: scan every code instruction; after block terminators, look
    // for a NOP-only gap up to the next boundary.
    // Decode once here rather than building a CodeMap (avoids a BTreeMap
    // allocation and a second full decode pass over ~417K instructions).
    // The padding patterns are 32-bit encodings, and the gap would join
    // code_offsets as 32-bit code, so skip the terminators of 16-bit blocks.
    for &off in code_offsets.iter().filter(|o| !bit16_offsets.contains(o)) {
        let Some(insn) = fw.decode_at(off, bit16_offsets) else {
            continue;
        };
        if !is_block_terminator(&insn) {
            continue;
        }

        let gap_start = off + insn.len();
        if gap_start >= len || coverage[gap_start] {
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
            accept(&mut coverage, &mut extra, gap_offs);
        }
    }

    // Second pass: backward NOP scan from each boundary.
    // Handles data->code transitions where NOPs follow a data region rather than
    // a block terminator; these are invisible to the forward pass above.
    // The NOP-only restriction still applies; non-NOP bytes terminate the scan.
    for &gap_end in boundary_offsets.iter() {
        let mut cur = gap_end;
        let mut nop_offs: Vec<usize> = Vec::new();
        while let Some(nlen) = (1..=cur.min(2 + MAX_NOP_JMP_SKIP)).rev().find(|&nlen| {
            let start = cur - nlen;
            !coverage[start] && padding_nop_len(&fw.content[start..cur]) == nlen
        }) {
            cur -= nlen;
            push_padding_nop(&mut nop_offs, cur, nlen, &fw.content);
        }
        // A run that begins inside a decoded instruction (e.g. 0x90 bytes in
        // the tail of an imm32) is part of that instruction up to its end.
        if !nop_offs.is_empty()
            && let Some(&prev) = code_offsets.range(..cur).next_back()
            && let Some(insn) = fw.decode_at(prev, bit16_offsets)
        {
            nop_offs.retain(|&o| o >= prev + insn.len());
        }
        accept(&mut coverage, &mut extra, nop_offs);
    }

    code_offsets.extend(extra);
}

/// True if the 16 bytes at `off` (off + 16 must not exceed the image) form a
/// row of the emu387 instruction emulator dispatch table: {mnemonic_ptr,
/// opcode, flags, mask}. d[0] points to a 2-12 char alphanumeric-or-space
/// NUL-terminated mnemonic (e.g. "AAD\0", "FSTP\0"); d[1] is an opcode in
/// (0, 0x1000); d[2] has a non-zero top nibble (flag bits 28-31 vary by entry
/// class, no single bit is universal); d[3] is non-zero.
pub fn is_emu387_entry(fw: &Firmware, off: usize) -> bool {
    let d: [u32; 4] = read_dwords(&fw.content, off);
    let is_mnemonic = fw.va_to_offset(d[0]).is_some_and(|str_off| {
        cstring_len(&fw.content, str_off, 2, |b| {
            b.is_ascii_alphanumeric() || b == b' '
        })
        .is_some_and(|n| n <= 13)
    });
    is_mnemonic && d[1] > 0 && d[1] < 0x1000 && d[2] & 0xf000_0000 != 0 && d[3] != 0
}

/// Shortest unterminated printable run that `protected_offsets` protects.
const MIN_STRING_LEN: usize = 8;

/// Byte map of the content offsets that `discover_uncovered_code` must never
/// classify as code: data whose bytes happen to decode as a plausible
/// instruction run.
pub fn protected_offsets(fw: &Firmware, symtab: &SymbolTable) -> Vec<bool> {
    let mut p = Protected(vec![false; fw.content.len()]);
    protect_symbol_names(&mut p, fw, symtab);
    protect_pointed_strings(&mut p, fw);
    protect_text_runs(&mut p, fw);
    protect_va_tables(&mut p, fw);
    protect_u16_tables(&mut p, fw);
    protect_symtab_entries(&mut p, symtab);
    protect_emu387_entries(&mut p, fw);
    protect_data_symbols(&mut p, fw, symtab);
    p.0
}

/// The byte map `protected_offsets` builds.
struct Protected(Vec<bool>);

impl Protected {
    /// Mark `r`, clipped to the content, as never code.
    fn protect(&mut self, r: Range<usize>) {
        let end = r.end.min(self.0.len());
        if r.start < end {
            self.0[r.start..end].fill(true);
        }
    }
}

/// VxWorks name strings: ASCII symbol name bytes decode as 8+ valid x86
/// instructions (e.g. `_ctable_verbose` -> arpl/insb/jcc/...) and the
/// heuristic would misclassify them without this guard. An `_identifier\0`
/// string holds the name, its `_` and its NUL; a plain one the name and its
/// NUL.
fn protect_symbol_names(p: &mut Protected, fw: &Firmware, symtab: &SymbolTable) {
    let names = (symtab.name_strings.iter().map(|(va, n)| (va, n.len() + 2))).chain(
        symtab
            .plain_name_strings
            .iter()
            .map(|(va, n)| (va, n.len() + 1)),
    );
    for (&va, n) in names {
        if let Some(off) = fw.va_to_offset(va) {
            p.protect(off..off + n);
        }
    }
}

/// C-string literals referenced as data pointers anywhere in the firmware.
/// Log-message strings like "in InTTx, writing char out to fifo\n" reside in
/// uncovered regions whose bytes decode as 8+ valid x86 instructions
/// (printable ASCII maps to arithmetic/branch opcodes), causing
/// discover_uncovered_code to misclassify them as unreachable code. Scan
/// every 4-byte window for firmware-range values that point to
/// null-terminated printable-ASCII strings (at least 2 chars before the NUL).
fn protect_pointed_strings(p: &mut Protected, fw: &Firmware) {
    let content = &fw.content;
    let len = fw.content.len();
    for off in 0..len.saturating_sub(3) {
        if let Some(str_off) = fw.va_to_offset(read_u32_le(content, off))
            && let Some(n) = cstring_len(content, str_off, 2, is_str_byte)
        {
            p.protect(str_off..str_off + n);
        }
    }
}

/// Any run of MIN_STRING_LEN or more printable-ASCII bytes (including
/// \t\r\n), regardless of the terminator, plus a trailing NUL. Such byte
/// sequences (e.g. "Copyright 1984-1996 Wind River Systems, Inc.") decode as
/// 8+ valid x86 instructions and would otherwise be misclassified as
/// unreachable code.
fn protect_text_runs(p: &mut Protected, fw: &Firmware) {
    let content = &fw.content;
    let len = fw.content.len();
    let mut off = 0;
    while off < len {
        let n = text_run_len(content, off, is_str_byte);
        if n >= MIN_STRING_LEN {
            p.protect(off..off + n + usize::from(content.get(off + n) == Some(&0)));
        }
        off += n.max(1);
    }
}

/// Runs of >= 3 consecutive 4-byte-aligned firmware VA values. Such arrays
/// (switch/dispatch jump tables) decode as short "instructions" (clc, pop ss,
/// adc al, ...) but are data; classifying them as code causes wrong
/// instruction boundaries and size mismatches in the output.
fn protect_va_tables(p: &mut Protected, fw: &Firmware) {
    let content = &fw.content;
    let len = fw.content.len();
    let mut i = 0;
    while i + 4 <= len {
        let mut j = i;
        while j + 4 <= len && fw.contains_va(read_u32_le(content, j)) {
            j += 4;
        }
        // A switch's `jmp [reg*4 + table]` ends in the table's own VA, and
        // padding to the table may be the 4-byte NOP `8d 74 26 00`, which
        // reads as a VA too. Neither is a table entry: keep them out.
        let mut start = i;
        while start < j {
            let v = read_u32_le(content, start);
            let into_run = (fw.offset_to_va(start + 4)..fw.offset_to_va(j)).contains(&v);
            if !into_run && padding_nop_len(&content[start..start + 4]) != 4 {
                break;
            }
            start += 4;
        }
        if j - start >= 3 * 4 {
            p.protect(start..j);
        }
        i = j.max(i + 4);
    }
}

/// Runs of >= 8 consecutive 2-byte LE values with a constant non-zero high
/// byte (e.g. 0xe000, 0xe001, ..., 0xe0ff), at either byte alignment. Such
/// tables decode as valid x86 sequences (loopne, add variants, ...) but are
/// structured data, not code. A run of one repeated byte is padding (0x90,
/// 0xcc), which is left alone.
fn protect_u16_tables(p: &mut Protected, fw: &Firmware) {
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
                p.protect(phase + 2 * start..phase + 2 * end);
            }
        }
    }
}

/// VxWorks symbol table entries (VXSYM records). The name_ptr field bytes
/// often decode as valid x86 instructions (e.g. 0x23 0xff = `and edi,edi`);
/// discover_uncovered_code would misclassify whole entries as unreachable
/// code without this guard.
fn protect_symtab_entries(p: &mut Protected, symtab: &SymbolTable) {
    for &off in symtab.entries.keys() {
        p.protect(off..off + SYMTAB_ENTRY_LEN);
    }
}

/// Emu387 instruction emulator dispatch table entries (16-byte EMU387_ENTRY
/// records). Layout: {mnemonic_ptr, opcode, flags, mask}. The flags dword
/// (e.g. 0x40000000 = bytes 00 00 00 40) and mask dword decode as valid
/// instructions; without protection discover_uncovered_code classifies the
/// entry as code and blocks the EMU387_ENTRY macro emitter.
fn protect_emu387_entries(p: &mut Protected, fw: &Firmware) {
    let len = fw.content.len();
    for off in (0..len.saturating_sub(15)).step_by(4) {
        if is_emu387_entry(fw, off) {
            p.protect(off..off + 16);
        }
    }
}

/// Non-TEXT data symbol regions, _vt$* vtable regions, and C++ static data
/// members (_ClassName$memberName), each from its symbol to the next. All of
/// these have bytes that decode as 8+ valid x86 instructions but are not code.
fn protect_data_symbols(p: &mut Protected, fw: &Firmware, symtab: &SymbolTable) {
    let len = fw.content.len();
    let mut syms = symtab.symbols.iter().peekable();
    while let Some((&va, sym)) = syms.next() {
        if sym.is_code() {
            continue;
        }
        let Some(start_off) = fw.va_to_offset(va) else {
            continue;
        };
        let end_off = syms
            .peek()
            .and_then(|&(&next_va, _)| fw.va_to_offset(next_va))
            .unwrap_or(len);
        p.protect(start_off..end_off);
    }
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
    protected: &[bool],
) -> Vec<u32> {
    const MIN_INSNS: usize = 8;
    const MAX_INSNS: usize = 256;

    let content = &fw.content;
    let len = content.len();

    // A flat byte map: BTree range queries are too slow in the inner loop.
    let mut coverage = vec![Cover::None; len];
    for &off in code_offsets.iter() {
        if let Some(insn) = fw.decode_at(off, bit16_offsets) {
            mark_insn(&mut coverage, off, insn.len());
        }
    }

    let mut entries: Vec<u32> = Vec::new();
    // End of the last cleanly-terminated but too-short run. Starting a new
    // scan from the interior of such a run would decode a cross-entry
    // sequence that accumulates enough instructions to pass the MIN_INSNS
    // threshold while covering the real entry's bytes as interior, which
    // suppresses the correct label and causes ptr-to-interior errors.
    let mut short_run_end = 0;
    let mut off = 0usize;

    while off + 4 <= len {
        if coverage[off] != Cover::None || bit16_offsets.contains(&off) || off < short_run_end {
            off += 4;
            continue;
        }
        // Sequences like `03 e0` (add esp,eax) inside data tables pass the
        // 8-instruction heuristic but are not code entry points.
        if is_add_rm_opcode(content[off]) {
            off += 4;
            continue;
        }

        let entry_va = fw.offset_to_va(off);
        let mut cur = off;
        let mut run: Vec<(usize, usize)> = Vec::new();
        let mut hit_terminator = false;

        let accepted = loop {
            if cur >= len || run.len() >= MAX_INSNS {
                break false;
            }
            match coverage[cur] {
                Cover::Start => break run.len() >= MIN_INSNS,
                Cover::Interior => break false,
                Cover::None => {}
            }
            let Some(insn) = fw.decode(cur, 32) else {
                break false;
            };
            if looks_like_data_insn(content, cur, &insn) {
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
                if target < entry_va {
                    let not_known = fw
                        .va_to_offset(target)
                        .is_none_or(|t| coverage[t] == Cover::None);
                    if not_known {
                        break false;
                    }
                }
            }
            // loope/loopne with a target outside the current candidate run
            // and outside already-known code almost always means a data byte
            // (0xe0/0xe1) was misread as an instruction. Real backward
            // loops branch back into the run we already scanned [off, cur);
            // real forward loops land in already-classified code. The
            // compiler never emits these two; `loop` (0xe2) is left out
            // because real unreachable code uses it.
            if matches!(insn.mnemonic(), Mnemonic::Loope | Mnemonic::Loopne) {
                let target_in_run_or_code = get_branch_target(&insn)
                    .and_then(|t| fw.va_to_offset(t))
                    .is_some_and(|t_off| {
                        // backward branch into the current candidate run
                        (t_off >= off && t_off < cur)
                        // or already classified as code
                        || coverage[t_off] != Cover::None
                    });
                if !target_in_run_or_code {
                    break false;
                }
            }
            run.push((cur, insn.len()));
            let term = is_block_terminator(&insn);
            cur += insn.len();
            if term {
                hit_terminator = true;
                break run.len() >= MIN_INSNS;
            }
        };

        // Reject if any byte in the run is protected or overlaps existing code.
        let overlaps_protected = run.iter().any(|&(start, insn_len)| {
            (start..start + insn_len)
                .any(|b| protected[b] || (b != start && coverage[b] != Cover::None))
        });

        if accepted && !overlaps_protected {
            entries.push(entry_va);
            for &(start, insn_len) in &run {
                mark_insn(&mut coverage, start, insn_len);
            }
            code_offsets.extend(run.iter().map(|&(start, _)| start));
        } else if hit_terminator
            && !overlaps_protected
            && let Some(&(start, insn_len)) = run.last()
        {
            // Short but cleanly-terminated run (e.g. a 3-instruction dispatch
            // stub): block scans from its interior (see short_run_end).
            short_run_end = start + insn_len;
        }
        off += 4;
    }

    entries
}

/// `push ebp; mov ebp,esp`, the frame prologue that compiled C functions in
/// the image start with.
const FRAME_PROLOGUE: [u8; 3] = [0x55, 0x89, 0xe5];

/// Function pointers that control flow never reaches: `.text` VAs held in an
/// instruction immediate (a `push` of a taskSpawn entry, a `mov` of a
/// callback) or in an aligned data dword (a handler table), whose bytes are
/// not yet code and start with `FRAME_PROLOGUE`. `discover_uncovered_code`
/// misses such a function when it runs past `MAX_INSNS` before its first
/// `ret`, or when it touches protected bytes.
pub fn pointed_to_functions(
    fw: &Firmware,
    code: &CodeMap,
    bit16_offsets: &BTreeSet<usize>,
    text_end_va: u32,
) -> Vec<u32> {
    let content = &fw.content;
    let is_code = &code.is_code;
    let mut targets: BTreeSet<u32> = (code.insns.iter())
        .filter(|&(off, insn)| !bit16_offsets.contains(off) && !is_branch(insn))
        .flat_map(|(_, insn)| immediates(insn))
        .collect();
    targets.extend(
        aligned_dwords(content)
            .filter(|&(off, _)| !is_code[off..off + 4].contains(&true))
            .map(|(_, word)| word),
    );
    targets
        .into_iter()
        .filter(|&va| va < text_end_va)
        .filter(|&va| {
            fw.va_to_offset(va)
                .is_some_and(|off| !is_code[off] && content[off..].starts_with(&FRAME_PROLOGUE))
        })
        .collect()
}

/// What a byte of the `discover_uncovered_code` coverage map holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cover {
    None,
    /// The first byte of a known instruction: a run reaching it merges
    /// into known code.
    Start,
    /// A later byte of an instruction: a run reaching it is misaligned.
    Interior,
}

/// Record an instruction in a `discover_uncovered_code` coverage map,
/// keeping any byte already marked.
fn mark_insn(coverage: &mut [Cover], start: usize, len: usize) {
    for (i, c) in coverage[start..start + len].iter_mut().enumerate() {
        if *c == Cover::None {
            *c = if i == 0 {
                Cover::Start
            } else {
                Cover::Interior
            };
        }
    }
}

/// If operand 0 of `insn` is `[reg*4 + disp32]` with no base register, as in
/// an indirect jump or call through a table, return disp32: the table base VA.
pub fn jump_table_base(insn: &Instruction) -> Option<u32> {
    let disp = insn.memory_displacement64() as u32;
    (insn.op0_kind() == OpKind::Memory
        && insn.memory_base() == Register::None
        && insn.memory_index() != Register::None
        && insn.memory_index_scale() == 4
        && disp != 0)
        .then_some(disp)
}

/// The entries of the indirect jump or call table at `table_va`: the
/// leading dwords that are firmware VAs before `text_end_va`, at most
/// `MAX_TABLE_ENTRIES` of them.
pub fn jump_table_entries(
    fw: &Firmware,
    table_va: u32,
    text_end_va: u32,
) -> impl Iterator<Item = u32> + '_ {
    let words = fw
        .va_to_offset(table_va)
        .map_or(&[][..], |off| fw.content[off..].as_chunks::<4>().0);
    words
        .iter()
        .take(MAX_TABLE_ENTRIES)
        .map(|w| u32::from_le_bytes(*w))
        .take_while(move |&t| fw.contains_va(t) && t < text_end_va)
}

/// The instructions at a set of code offsets, decoded, and the bytes they
/// cover.
pub struct CodeMap {
    /// Content offset of each instruction -> the instruction.
    pub insns: BTreeMap<usize, Instruction>,
    /// True for every byte of every instruction, start or interior.
    pub is_code: Vec<bool>,
    /// Instruction starts inside an earlier instruction's bytes: overlapping
    /// decodes produced when BFS followed a bogus branch into an
    /// instruction (e.g. a `jecxz` decoded at the `0xe3` byte inside a `jmp
    /// rel32`). The emitter tiles each code run greedily from its earliest
    /// start and skips interior bytes, so these starts are never emitted;
    /// any branch target or auto-label derived from them is bogus and would
    /// split a real instruction into `db` bytes.
    pub shadowed: HashSet<usize>,
}

impl CodeMap {
    pub fn new(
        fw: &Firmware,
        code_offsets: &BTreeSet<usize>,
        bit16_offsets: &BTreeSet<usize>,
    ) -> Self {
        let insns: BTreeMap<usize, Instruction> = code_offsets
            .iter()
            .filter_map(|&off| Some((off, fw.decode_at(off, bit16_offsets)?)))
            .collect();
        let mut is_code = vec![false; fw.content.len()];
        let mut shadowed = HashSet::new();
        let mut end = 0;
        for (&off, insn) in &insns {
            is_code[off..off + insn.len()].fill(true);
            if off < end {
                shadowed.insert(off);
            } else {
                end = off + insn.len();
            }
        }
        Self {
            insns,
            is_code,
            shadowed,
        }
    }

    /// The offsets of every byte after the first of each instruction.
    pub fn interior_offsets(&self) -> impl Iterator<Item = usize> + '_ {
        self.insns
            .iter()
            .flat_map(|(&off, insn)| off + 1..off + insn.len())
    }
}
