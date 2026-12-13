// SPDX-License-Identifier: GPL-3.0-or-later
//! iced-x86 instruction classification and decoding helpers.

use iced_x86::{
    CodeSize, Decoder, DecoderOptions, Encoder, Instruction, Mnemonic, OpKind, Register,
};

/// The segment override prefixes: ES, CS, SS, DS, FS and GS.
const SEG_PREFIXES: [u8; 6] = [0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65];

/// Split `bytes` into its legacy prefixes (segment overrides, 66h, 67h, LOCK,
/// REPNE, REP) and the rest.
fn split_prefixes(bytes: &[u8]) -> (&[u8], &[u8]) {
    let n = bytes
        .iter()
        .take_while(|b| SEG_PREFIXES.contains(b) || matches!(b, 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3))
        .count();
    bytes.split_at(n)
}

/// Decode one instruction from `bytes` at virtual address `va` using the given bit-width.
/// Returns an invalid instruction (insn.is_invalid() == true) on failure.
pub fn decode_insn_bits(bytes: &[u8], va: u32, bits: u32) -> Instruction {
    Decoder::with_ip(bits, bytes, u64::from(va), DecoderOptions::NONE).decode()
}

/// How `format_with_nasm` makes NASM keep an opcode form that it would
/// otherwise shorten.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpcodeHint {
    /// Put `o16` before the instruction: MOV Sreg with a 66h prefix.
    O16,
    /// Put `strict <size>` before the last (immediate) operand.
    StrictImm(&'static str),
    /// Write the instruction as MOV_LOAD_ABS or MOV_STORE_ABS: MOV with
    /// AL, AX or EAX and the ModRM `[disp32]` form.
    MovAbs,
}

/// The `OpcodeHint` that keeps the encoding of `bytes` (32-bit code)
/// through NASM, for the forms NASM would shorten that a hint can pin.
pub fn opcode_hint(bytes: &[u8]) -> Option<OpcodeHint> {
    let (prefixes, op) = split_prefixes(bytes);
    let o16 = prefixes.contains(&0x66);
    // Under 67h, ModRM uses 16-bit addressing, which `modrm_len` and the
    // [disp32] test below do not handle.
    let a16 = prefixes.contains(&0x67);

    // MOV Sreg (`8e /r`) prefixed with 66h. NASM drops the prefix
    // unless it is spelled `o16`.
    if o16 && op.len() >= 2 && op[0] == 0x8e {
        return Some(OpcodeHint::O16);
    }

    // The shift, imm8 and push/ALU forms below shorten their 16-bit forms,
    // behind a 66h prefix, the same way as their 32-bit forms.
    // The 66h prefix makes an operand-size immediate 16 bits.
    let (imm_len, strict_imm) = if o16 {
        (2, "strict word")
    } else {
        (4, "strict dword")
    };

    // Shift/rotate by 1 using `c0 /r 01` (byte) or `c1 /r 01` (word/dword).
    // NASM uses the shorter `d0 /r` / `d1 /r` form (implicit count=1),
    // e.g. `66 c1 eb 01` (SHR BX, 1) -> `66 d1 eb` (3 bytes).
    if op.len() >= 3 && matches!(op[0], 0xc0 | 0xc1) && bytes.last() == Some(&0x01) {
        return Some(OpcodeHint::StrictImm("strict byte"));
    }

    // MOV AL/AX/EAX, [disp32] and MOV [disp32], AL/AX/EAX, after
    // any 66h prefix. Original uses `8a/8b/88/89 05 disp32` (ModRM 05 =
    // [disp32]); NASM assembles the compact `a0-a3 moffs32` form, one byte
    // shorter. iced round-trips the long form. The MOV_*_ABS macros take no
    // other prefix.
    if prefixes.iter().all(|&b| b == 0x66) && matches!(op, [0x88..=0x8b, 0x05, ..]) {
        return Some(OpcodeHint::MovAbs);
    }

    // `81 /r imm` or `69 /r imm` (IMUL r, r/m, imm) where the
    // immediate fits in a signed imm8. NASM uses `83 /r ib` / `6b /r ib`.
    // iced encoder preserves the original form.
    if let [opc @ (0x81 | 0x69), modrm @ ..] = op
        && !a16
        && !modrm.is_empty()
        && !(*opc == 0x81 && is_accumulator(modrm[0]))
        && imm_fits_i8(op.get(1 + modrm_len(modrm)..), imm_len)
    {
        return Some(OpcodeHint::StrictImm(strict_imm));
    }

    // `push imm` (68) and the EAX-form ALU ops (05/0d/15/1d/25/2d/
    // 35/3d: ADD/OR/ADC/SBB/AND/SUB/XOR/CMP) where the immediate fits in a
    // signed imm8. NASM uses `6a ib` / `83 /r ib`.
    if let [opc, ..] = op
        && (*opc == 0x68 || opc & 0xc7 == 0x05)
        && imm_fits_i8(op.get(1..), imm_len)
    {
        return Some(OpcodeHint::StrictImm(strict_imm));
    }
    None
}

/// outs, movs, cmps and lods (6e/6f, a4-a7, ac/ad): 0x67 on these changes
/// SI/DI addressing size and is not a useless prefix. stos, scas, ins, jcxz
/// and loop are not listed; they count as having no memory operand and fall
/// back to raw bytes.
const SRC_ADDR_OPS: &[u8] = &[0x6e, 0x6f, 0xa4, 0xa5, 0xa6, 0xa7, 0xac, 0xad];

/// True when NASM would assemble the formatted text of `bytes` (32-bit
/// code) to a shorter opcode, immediate or prefix form, even with the
/// `opcode_hint` applied. None of these depend on the SIB or displacement
/// encoding.
fn nasm_shortens_opcode(bytes: &[u8]) -> bool {
    if opcode_hint(bytes).is_some() {
        return false;
    }
    let (prefixes, op) = split_prefixes(bytes);

    // MOV AL/AX/EAX with [disp32] behind a prefix the MOV_*_ABS macros
    // cannot carry.
    if !prefixes.contains(&0x67) && matches!(op, [0x88..=0x8b, 0x05, ..]) {
        return true;
    }

    // An ALU op on AL, AX or EAX through `80 /r` or `81 /r`. NASM picks the
    // accumulator form (`04`, `05`, ... `3d`), or `83 /r ib` for an imm8,
    // and `strict` does not stop it taking the accumulator form.
    if let [0x80 | 0x81, modrm, ..] = op
        && is_accumulator(*modrm)
    {
        return true;
    }

    // ModRM fields of the two register-operand forms below.
    let (op_mod, op_reg, _) = op.get(1).map_or((0, 0, 0), |&m| fields(m));

    // INC/DEC/PUSH r32 via `ff /0` / `ff /1` / `ff /6` (2-byte ModRM form)
    // where the operand is a register (mod=11). NASM in BITS 32 uses the 1-byte
    // short opcodes: `40+rd` (INC), `48+rd` (DEC), `50+rd` (PUSH).
    // 16-bit variants with 66h prefix: 3 bytes -> 2 bytes.
    if op.first() == Some(&0xff) && op_mod == 3 && matches!(op_reg, 0 | 1 | 6) {
        return true;
    }

    // MOV r/m32, imm32 via `c7 /0` (6 bytes) where operand is a register (mod=11).
    // NASM uses the shorter `b8+rd imm32` form (5 bytes).
    // 16-bit variant: `66 c7 /0 mod=11` (5 bytes) -> `66 b8+rd imm16` (4 bytes).
    if op.first() == Some(&0xc7) && op_mod == 3 && op_reg == 0 {
        return true;
    }

    // Address-size prefix (0x67) before an instruction that has no explicit
    // memory operand. The iced decoder loses the 0x67 (no Instruction field for it),
    // so NasmFormatter cannot emit it and NASM assembles without it.
    // Segment overrides need no case here: NasmFormatter emits them with
    // show_useless_prefixes=true.
    // Skip string instructions where 0x67 changes address size (meaningful there).
    if !prefixes.contains(&0x67) || op.first().is_some_and(|b| SRC_ADDR_OPS.contains(b)) {
        return false;
    }
    let insn = decode_insn_bits(bytes, 0, 32);
    !insn.is_invalid() && !has_memory_operand(&insn)
}

/// True if `modrm` names AL, AX or EAX as a register operand (mod=11, rm=0).
fn is_accumulator(modrm: u8) -> bool {
    modrm & 0xc7 == 0xc0
}

/// The 2-3-3 bit fields of a ModRM (mod, reg, rm) or SIB (scale, index,
/// base) byte.
fn fields(b: u8) -> (u8, u8, u8) {
    (b >> 6, (b >> 3) & 7, b & 7)
}

/// Length of the ModRM byte at the start of `bytes` together with the SIB
/// byte and displacement it implies.
fn modrm_len(bytes: &[u8]) -> usize {
    let (mod_, _, rm) = fields(bytes[0]);
    let has_sib = mod_ != 3 && rm == 4;
    let disp_len = match (mod_, rm) {
        (1, _) => 1,
        (2, _) | (0, 5) => 4,
        // SIB base=5 with mod=0 adds a disp32.
        (0, _) if has_sib && bytes.get(1).is_some_and(|&sib| fields(sib).2 == 5) => 4,
        _ => 0,
    };
    1 + usize::from(has_sib) + disp_len
}

/// True if `imm`, the bytes from an immediate onward, starts with a
/// little-endian `len`-byte (2 or 4) value that fits in a signed imm8.
fn imm_fits_i8(imm: Option<&[u8]>, len: usize) -> bool {
    match imm.and_then(|b| b.get(..len)) {
        Some(&[lo, hi]) => i8::try_from(i16::from_le_bytes([lo, hi])).is_ok(),
        Some(&[a, b, c, d]) => i8::try_from(i32::from_le_bytes([a, b, c, d])).is_ok(),
        _ => false,
    }
}

/// True when NASM would pick a shorter addressing form for the memory
/// operand of `insn` (32-bit code).
///
/// A zero displacement on a base register keeps its size through
/// `mem_operand_hint`'s `byte 0+` or `dword 0+`, and an index without a base
/// keeps its form through `nosplit`, so neither is listed here.
fn nasm_shortens_address(bytes: &[u8], insn: &Instruction) -> bool {
    if !has_memory_operand(insn) {
        return false;
    }
    let base = insn.memory_base();
    let index = insn.memory_index();
    let disp = insn.memory_displacement32();
    let disp8 = i8::try_from(disp as i32).is_ok();

    // Redundant SIB: index=ESP/no-index (SIB.index=4), base not ESP,
    // not [disp32].
    if base != Register::None
        && base != Register::ESP
        && index == Register::None
        && sib_byte(bytes).is_some_and(|sib| fields(sib).1 == 4)
    {
        return true;
    }

    // [base + disp32] where a nonzero disp32 fits in a signed byte.
    // NASM uses mod=01 (disp8) instead of mod=10 (disp32).
    base != Register::None && insn.memory_displ_size() == 4 && disp8 && disp != 0
}

/// True if `bytes` starts with exactly one 67h (address-size) prefix.
pub fn has_lone_67(bytes: &[u8]) -> bool {
    matches!(bytes, [0x67, b, ..] if *b != 0x67)
}

/// True if `insn` has an explicit memory operand.
pub fn has_memory_operand(insn: &Instruction) -> bool {
    (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory)
}

/// The `mem_operand_hint` that keeps NASM from splitting `[reg*2+disp]`.
const NOSPLIT: &str = "nosplit ";

/// The keyword `format_with_nasm` puts at the start of the
/// memory operand of `insn` so NASM keeps its encoding: `nosplit` for a
/// no-base `[reg*2+disp]` or `[reg*1+disp]`, and `byte 0+` or `dword 0+`
/// for a zero displacement on a base register, which NASM would drop.
pub fn mem_operand_hint(insn: &Instruction) -> Option<&'static str> {
    if !has_memory_operand(insn) {
        return None;
    }
    let base = insn.memory_base();
    let index = insn.memory_index();
    // NASM turns [reg*2] into [reg+reg] and [reg*1] into [reg].
    if base == Register::None && index != Register::None && insn.memory_index_scale() <= 2 {
        return Some(NOSPLIT);
    }
    if insn.memory_displacement64() != 0 || base == Register::None {
        return None;
    }
    match insn.memory_displ_size() {
        // NASM keeps the disp8 of a lone [ebp] or [bp] itself.
        1 if !(matches!(base, Register::EBP | Register::BP) && index == Register::None) => {
            Some("byte 0+")
        }
        4 => Some("dword 0+"),
        _ => None,
    }
}

/// The SIB byte of a 32-bit instruction with a ModRM memory operand, if
/// it has one. Only call this for instructions with a memory operand and a
/// one- or two-byte opcode: elsewhere the byte it reads is not a ModRM.
/// None under a 67h prefix, since 16-bit addressing has no SIB byte.
fn sib_byte(bytes: &[u8]) -> Option<u8> {
    let (prefixes, op) = split_prefixes(bytes);
    if prefixes.contains(&0x67) {
        return None;
    }
    let modrm_off = 1 + usize::from(op.first() == Some(&0x0f));
    let modrm = *op.get(modrm_off)?;
    let (mod_, _, rm) = fields(modrm);
    if mod_ == 3 || rm != 4 {
        return None;
    }
    op.get(modrm_off + 1).copied()
}

/// The iced encoding of `insn` at its own IP and bitness.
fn iced_encode(insn: &Instruction) -> Option<Vec<u8>> {
    let mut encoder = Encoder::new(insn_bits(insn));
    encoder.encode(insn, insn.ip()).ok()?;
    Some(encoder.take_buffer())
}

/// Returns true when the iced encoder, run at the instruction's own IP,
/// re-produces its original `bytes` bit-identically. If false,
/// `emit_raw_with_syms` should be used instead of the NASM text form.
///
/// Branch and call displacements match only when encoded at the original IP.
pub fn nasm_re_encodes_identically(insn: &Instruction, bytes: &[u8]) -> bool {
    if insn_bits(insn) == 16 {
        let Some(encoded) = iced_encode(insn) else {
            return false;
        };
        if encoded == bytes {
            return true;
        }
        // A redundant 67h (a32) prefix on a non-memory instruction is dropped by
        // the iced encoder but reproduced by NASM when `a32` is prepended (see
        // format_with_nasm). `a32` adds a single 67h, so accept only
        // bytes == [0x67] ++ encoded.
        return !has_memory_operand(insn) && has_lone_67(bytes) && encoded == bytes[1..];
    }

    // Undocumented FPU instruction (D9 D8+i): iced decodes and re-encodes it
    // identically, but NASM has no `fstpnce` mnemonic.
    if insn.code() == iced_x86::Code::Fstpnce_sti {
        return false;
    }

    let has_mem = has_memory_operand(insn);
    if nasm_shortens_opcode(bytes) || nasm_shortens_address(bytes, insn) {
        return false;
    }
    let Some(encoded) = iced_encode(insn) else {
        return false;
    };

    // MOV AL/EAX, moffs and MOV moffs, AL/EAX (a0/a1/a2/a3, and 66-prefixed
    // a1/a3 for the AX/moffs16 variants). These are already in NASM's compact
    // preferred form. They have no ModRM, so decide them before the SIB checks
    // below misread the address bytes as one.
    if matches!(bytes, [0xa0..=0xa3, ..] | [0x66, 0xa1 | 0xa3, ..]) {
        return encoded == bytes;
    }

    // Opcode forms that iced round-trips but NASM never assembles. NASM
    // picks the same form with or without a 66h prefix.
    let op = bytes.strip_prefix(&[0x66]).unwrap_or(bytes);
    if let [opc, modrm, ..] = *op {
        let (mod_, reg, _) = fields(modrm);
        let aliased = match opc {
            // MOV and the ALU ops (add/or/adc/sbb/and/sub/xor/cmp) in the
            // r, r/m direction (8a/8b, 02/03 + 8n) with two register
            // operands: NASM assembles the r/m, r form (88/89, 00/01 + 8n).
            0x8a | 0x8b => mod_ == 3,
            _ if opc & 0xc6 == 0x02 => mod_ == 3,
            // TEST r/m, imm with the alias reg=1 in ModRM: NASM uses /0.
            0xf6 | 0xf7 => reg == 1,
            // SAL as /6 in the shift group: NASM assembles shl/sal as /4.
            0xc0 | 0xc1 | 0xd0..=0xd3 => reg == 6,
            _ => false,
        };
        if aliased {
            return false;
        }
    }
    match bytes {
        // 0x82 is an undocumented alias for 0x80; NASM assembles 0x80.
        [0x82, ..] => return false,
        // FXCH as `df c8+i`, and the undocumented fstp st(i) aliases
        // `df d0+i` and `df d8+i`: NASM uses `d9 c8+i` and `dd d8+i`.
        [0xdf, 0xc8..=0xdf, ..] => return false,
        // movsx eax, ax and movsx ax, al: NASM assembles cwde and cbw.
        [0x0f, 0xbf, 0xc0] | [0x66, 0x0f, 0xbe, 0xc0] => return false,
        // Segment prefix before FWAIT: NASM assembles `seg wait` as 9b, seg.
        [p, 0x9b, ..] if SEG_PREFIXES.contains(p) => return false,
        _ => {}
    }

    // SIB with index=4 (no index) but non-zero scale field: NASM always
    // encodes scale=0 when index=4. iced preserves the original scale.
    if has_mem && sib_byte(bytes).is_some_and(|sib| matches!(fields(sib), (1.., 4, _))) {
        return false;
    }

    // iced may reorder the operand-size (66h) and repeat (f2/f3) prefixes.
    encoded == bytes
}

/// Returns true if this instruction terminates a basic block without
/// fall-through (jmp, ret/retf, iret*, hlt, ud2).
pub fn is_block_terminator(insn: &Instruction) -> bool {
    matches!(
        insn.mnemonic(),
        Mnemonic::Ret
            | Mnemonic::Retf
            | Mnemonic::Hlt
            | Mnemonic::Ud2
            | Mnemonic::Jmp
            | Mnemonic::Iret
            | Mnemonic::Iretd
    )
}

/// Returns true if this instruction is a conditional branch.
pub fn is_conditional_branch(insn: &Instruction) -> bool {
    matches!(
        insn.mnemonic(),
        Mnemonic::Ja
            | Mnemonic::Jae
            | Mnemonic::Jb
            | Mnemonic::Jbe
            | Mnemonic::Je
            | Mnemonic::Jg
            | Mnemonic::Jge
            | Mnemonic::Jl
            | Mnemonic::Jle
            | Mnemonic::Jne
            | Mnemonic::Jno
            | Mnemonic::Jnp
            | Mnemonic::Jns
            | Mnemonic::Jo
            | Mnemonic::Jp
            | Mnemonic::Js
            | Mnemonic::Jcxz
            | Mnemonic::Jecxz
            | Mnemonic::Loop
            | Mnemonic::Loope
            | Mnemonic::Loopne
    )
}

/// Returns true if this instruction is any form of call.
pub fn is_call(insn: &Instruction) -> bool {
    insn.mnemonic() == Mnemonic::Call
}

/// The width, 16 or 32, the instruction was decoded at.
pub fn insn_bits(insn: &Instruction) -> u32 {
    if insn.code_size() == CodeSize::Code16 {
        16
    } else {
        32
    }
}

/// True for jmp, call and the conditional branches: the instructions whose
/// target `get_branch_target` resolves when it is direct.
pub fn is_branch(insn: &Instruction) -> bool {
    matches!(insn.mnemonic(), Mnemonic::Jmp | Mnemonic::Call) || is_conditional_branch(insn)
}

/// Extract the resolved absolute target of a direct call/jmp/conditional-branch.
/// Returns None for indirect branches (through register or memory).
pub fn get_branch_target(insn: &Instruction) -> Option<u32> {
    match insn.op0_kind() {
        OpKind::NearBranch16 if insn.code_size() == CodeSize::Code16 => {
            // 16-bit mode: near_branch16 is a 16-bit segment offset.
            // Reconstruct the full firmware VA by keeping the high 16 bits of
            // the instruction's IP (segment base) and replacing the low 16 bits.
            let seg_base = insn.ip() as u32 & 0xFFFF_0000;
            Some(seg_base | u32::from(insn.near_branch16()))
        }
        // 32-bit mode with a 66h prefix: the CPU truncates EIP to 16 bits.
        OpKind::NearBranch16 => Some(u32::from(insn.near_branch16())),
        OpKind::NearBranch32 => Some(insn.near_branch32()),
        _ => None,
    }
}

/// True for `xor/and/or` with a register destination. These use immediates
/// as bit masks, never as firmware pointers; auto-labeling their immediate
/// would create spurious labels for coincidental VA-range constants (e.g.
/// EFLAGS bit-mask 0x00200000 used in CPUID detection). `xor/and/or [mem],
/// imm` is not matched: those update global variables whose displacement may
/// need a label.
fn is_bitop_reg_imm(insn: &Instruction) -> bool {
    matches!(
        insn.mnemonic(),
        Mnemonic::Xor | Mnemonic::And | Mnemonic::Or
    ) && insn.op0_kind() == OpKind::Register
}

/// The immediate of `insn` that `is_firmware_va` accepts, unless it is a
/// bit mask (`is_bitop_reg_imm`).
pub fn address_immediate(insn: &Instruction, is_firmware_va: impl Fn(u32) -> bool) -> Option<u32> {
    if is_bitop_reg_imm(insn) {
        return None;
    }
    find_va_immediate(insn, is_firmware_va)
}

/// Returns the value of any IMM operand whose value is in the firmware range.
/// Branch instructions are excluded (their target is handled by get_branch_target).
pub fn find_va_immediate(insn: &Instruction, is_firmware_va: impl Fn(u32) -> bool) -> Option<u32> {
    // Branches/calls are handled by get_branch_target, not here. Comparison
    // and test instructions use immediates as numeric values.
    if is_branch(insn) || matches!(insn.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
        return None;
    }
    immediates(insn).find(|&v| is_firmware_va(v))
}

/// The immediate operands of `insn` that fit in 32 bits.
pub fn immediates(insn: &Instruction) -> impl Iterator<Item = u32> + '_ {
    (0..insn.op_count())
        .filter(|&i| {
            matches!(
                insn.op_kind(i),
                OpKind::Immediate8
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate64
                    | OpKind::Immediate8to16
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32to64
            )
        })
        .filter_map(|i| u32::try_from(insn.immediate(i)).ok())
}

/// Returns the displacement of any memory operand whose value is a firmware VA.
///
/// Handles both pure disp32 (`[abs32]`) and base/index+disp forms
/// (`[reg+disp]`, `[reg*scale+disp]`). A displacement this large (> 1 MB)
/// cannot plausibly be a struct field offset.
pub fn find_absolute_mem_ref(
    insn: &Instruction,
    is_firmware_va: impl Fn(u32) -> bool,
) -> Option<u32> {
    let va = u32::try_from(insn.memory_displacement64()).ok()?;
    (has_memory_operand(insn) && va != 0 && is_firmware_va(va)).then_some(va)
}

#[cfg(test)]
mod tests {
    use super::{
        NOSPLIT, decode_insn_bits, mem_operand_hint, nasm_re_encodes_identically,
        nasm_shortens_address, nasm_shortens_opcode, opcode_hint, sib_byte,
    };

    /// NASM would shorten these. An opcode hint keeps the first set
    /// bit-identical; the second has none and must go out as raw bytes.
    #[test]
    fn shortens() {
        let hinted: &[&[u8]] = &[
            &[0x66, 0x8e, 0xd8],                               // o16: mov ds, ax
            &[0xc1, 0xe0, 0x01],                               // shift 1: shl eax, 1
            &[0x66, 0xc1, 0xeb, 0x01],                         // shift 1: shr bx, 1
            &[0x2e, 0xc1, 0x20, 0x01],                         // shift 1: shl dword [cs:eax], 1
            &[0x26, 0x66, 0x81, 0xc3, 0x05, 0x00],             // imm8: es add bx, 5
            &[0x8b, 0x05, 0x00, 0x10, 0x20, 0x00],             // mov abs: mov eax, [0x201000]
            &[0x66, 0x81, 0xc3, 0x05, 0x00],                   // imm8: add bx, 5
            &[0x66, 0x81, 0x04, 0x24, 0x05, 0x00],             // imm8: add word [esp], 5
            &[0x66, 0x81, 0x04, 0x25, 0, 0, 0, 0, 0x05, 0x00], // imm8: SIB disp32
            &[0x68, 0x05, 0x00, 0x00, 0x00],                   // imm8: push 5
            &[0x05, 0x7f, 0x00, 0x00, 0x00],                   // imm8: add eax, 127
            &[0x81, 0xc3, 0xff, 0xff, 0xff, 0xff],             // imm8: add ebx, -1
            &[0x69, 0xc0, 0x10, 0x00, 0x00, 0x00],             // imm8: imul eax, eax, 16
        ];
        for bytes in hinted {
            assert!(opcode_hint(bytes).is_some(), "{bytes:02x?}");
            assert!(!nasm_shortens_opcode(bytes), "{bytes:02x?}");
        }
        let raw: &[&[u8]] = &[
            &[0x2e, 0x66, 0x89, 0x05, 0x00, 0x10, 0x20, 0x00], // mov abs: mov cs:[..], ax
            &[0xff, 0xc0],                                     // short reg: inc eax
            &[0x66, 0xff, 0xc8],                               // short reg: dec ax
            &[0xff, 0xf3],                                     // short reg: push ebx
            &[0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00],             // mov reg: mov eax, 1
            &[0x66, 0xc7, 0xc0, 0x01, 0x00],                   // mov reg: mov ax, 1
            &[0x67, 0x90],                                     // a16: a16 nop
            &[0x2e, 0x67, 0x90],                               // a16: cs a16 nop
        ];
        for bytes in raw {
            assert!(opcode_hint(bytes).is_none(), "{bytes:02x?}");
            assert!(nasm_shortens_opcode(bytes), "{bytes:02x?}");
        }
    }

    /// NASM takes the accumulator form for these whatever the hint, so they
    /// must go out as raw bytes.
    #[test]
    fn accumulator_alu_is_raw() {
        let cases: &[&[u8]] = &[
            &[0x80, 0xc0, 0x05],                   // add al, 5
            &[0x66, 0x81, 0xc0, 0x05, 0x00],       // add ax, 5
            &[0x26, 0x66, 0x81, 0xc0, 0x05, 0x00], // es add ax, 5
            &[0x81, 0xf8, 0x00, 0x01, 0x00, 0x00], // cmp eax, 0x100
        ];
        for bytes in cases {
            assert!(
                nasm_shortens_opcode(bytes) && opcode_hint(bytes).is_none(),
                "{bytes:02x?}"
            );
        }
    }

    #[test]
    fn keeps() {
        let cases: &[&[u8]] = &[
            &[0x89, 0xc8],                                     // mov eax, ecx
            &[0x8e, 0xd8],                                     // mov ds, eax
            &[0xc1, 0xe0, 0x02],                               // shl eax, 2
            &[0x8b, 0x45, 0x08],                               // mov eax, [ebp+8]
            &[0x66, 0x81, 0xc3, 0x00, 0x01],                   // add bx, 0x100
            &[0x66, 0x81, 0x04, 0x25, 0, 0, 0, 0, 0x00, 0x01], // SIB disp32, 0x100
            &[0x68, 0x00, 0x01, 0x00, 0x00],                   // push 0x100
            &[0x05, 0x80, 0x00, 0x00, 0x00],                   // add eax, 128
            &[0x69, 0xc0, 0x00, 0x01, 0x00, 0x00],             // imul eax, eax, 0x100
            &[0x83, 0xc0, 0x01],                               // add eax, 1
            &[0xff, 0xd0],                                     // call eax
            &[0xff, 0x30],                                     // push dword [eax]
            &[0xc7, 0x00, 0x01, 0x00, 0x00, 0x00],             // mov dword [eax], 1
            &[0x67, 0xa4],                                     // a16 movsb
            &[0x67, 0x8b, 0x00],                               // mov eax, [bx+si]
        ];
        for bytes in cases {
            assert!(
                !nasm_shortens_opcode(bytes) && opcode_hint(bytes).is_none(),
                "{bytes:02x?}"
            );
        }
    }

    #[test]
    fn sib() {
        assert_eq!(sib_byte(&[0x8b, 0x44, 0x24, 0x08]), Some(0x24)); // mov eax, [esp+8]
        assert_eq!(sib_byte(&[0x67, 0x8b, 0x44, 0x20]), None); // mov eax, [si+0x20]
        assert_eq!(sib_byte(&[0x2e, 0x8b, 0x44, 0x24, 0x08]), Some(0x24)); // mov eax, [cs:esp+8]
    }

    #[test]
    fn mem_hints() {
        let cases: &[(&[u8], u32, Option<&str>)] = &[
            (&[0x8b, 0x83, 0, 0, 0, 0], 32, Some("dword 0+")), // mov eax, [ebx+0]
            (&[0x8b, 0x43, 0x00], 32, Some("byte 0+")),        // mov eax, [ebx+0]
            (&[0x8b, 0x45, 0x00], 32, None),                   // mov eax, [ebp+0]
            (&[0x8b, 0x04, 0x05, 0x10, 0, 0, 0], 32, Some(NOSPLIT)), // [eax*1+0x10]
            (&[0x8b, 0x04, 0x45, 0x10, 0, 0, 0], 32, Some(NOSPLIT)), // [eax*2+0x10]
            (&[0x8b, 0x04, 0x85, 0x10, 0, 0, 0], 32, None),    // [eax*4+0x10]
            (&[0x8b, 0x42, 0x00], 16, Some("byte 0+")),        // mov ax, [bp+si+0]
            (&[0x8b, 0x46, 0x00], 16, None),                   // mov ax, [bp+0]
        ];
        for &(bytes, bits, hint) in cases {
            let insn = decode_insn_bits(bytes, 0, bits);
            assert_eq!(mem_operand_hint(&insn), hint, "{bytes:02x?}");
            if bits == 32 {
                assert!(!nasm_shortens_address(bytes, &insn), "{bytes:02x?}");
            }
        }
        // A zero disp8 behind a segment override keeps its hint.
        let bytes = [0x2e, 0x8b, 0x43, 0x00];
        assert!(nasm_re_encodes_identically(
            &decode_insn_bits(&bytes, 0, 32),
            &bytes
        ));
    }
}
