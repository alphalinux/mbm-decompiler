// SPDX-License-Identifier: GPL-3.0-or-later
//! iced-x86 instruction classification and decoding helpers.

use iced_x86::{
    CodeSize, Decoder, DecoderOptions, Encoder, Instruction, Mnemonic, OpKind, Register,
};

/// Decode one instruction from `bytes` at virtual address `va` using the given bit-width.
/// Returns an invalid instruction (insn.is_invalid() == true) on failure.
pub fn decode_insn_bits(bytes: &[u8], va: u32, bits: u32) -> Instruction {
    Decoder::with_ip(bits, bytes, va as u64, DecoderOptions::NONE).decode()
}

/// Decode one instruction from `bytes` at virtual address `va`.
/// Returns an invalid instruction (insn.is_invalid() == true) on failure.
pub fn decode_insn(bytes: &[u8], va: u32) -> Instruction {
    decode_insn_bits(bytes, va, 32)
}

/// Returns the byte count NASM would use to encode these bytes, which may be
/// shorter than the original when NASM selects a more compact form.
///
/// Cases where NASM encodes shorter than the iced encoder (original form):
///
/// 1. MOV Sreg with a 66h prefix: segment registers are always 16-bit so the
///    operand-size override is redundant; NASM drops it.
///    e.g. `66 8e d8` → `8e d8`.
///
/// 2. Shift/rotate by 1 using the C1 /r ib opcode: NASM uses the D1 /r
///    single-byte-count form instead.
///    e.g. `c1 e0 01` → `d1 e0`.
///
/// 3. MOV AL/EAX/AX, [disp32] and MOV [disp32], AL/EAX/AX (and 16-bit variants):
///    NASM uses the compact moffs form (A0–A3) even when the original uses the
///    general ModRM form (8A/8B/88/89 with ModRM=05). iced encoder preserves
///    the original 6-byte form but NASM assembles to 5 bytes.
///    e.g. `8a 05 xx xx xx xx` → `a0 xx xx xx xx` (5 bytes).
///
/// mod=01/10 disp=0 cases are handled by `format_with_nasm` (via `[byte 0+]`
/// / `[dword 0+]` syntax) so no padding is needed for those.
pub fn nasm_encoded_len(bytes: &[u8], bits: u32) -> usize {
    if bits != 32 {
        let insn = decode_insn_bits(bytes, 0, bits);
        if insn.is_invalid() {
            return bytes.len();
        }
        let mut encoder = Encoder::new(bits);
        return encoder.encode(&insn, 0).unwrap_or(bytes.len());
    }

    // Case 1: MOV Sreg (`8e /r`) prefixed with 66h. NASM drops the prefix.
    if bytes.len() >= 3 && bytes[0] == 0x66 && bytes[1] == 0x8e {
        return bytes.len() - 1;
    }

    // Case 2: Shift/rotate by 1 using `c0 /r 01` (byte) or `c1 /r 01` (word/dword).
    // NASM uses the shorter `d0 /r` / `d1 /r` form (implicit count=1).
    if bytes.len() >= 3 && (bytes[0] == 0xc0 || bytes[0] == 0xc1) && *bytes.last().unwrap() == 0x01
    {
        return bytes.len() - 1;
    }
    // Case 2b: same with 66h operand-size prefix (16-bit shift/rotate by 1).
    // e.g. `66 c1 eb 01` (SHR BX, 1) → `66 d1 eb` (3 bytes).
    if bytes.len() >= 4
        && bytes[0] == 0x66
        && (bytes[1] == 0xc0 || bytes[1] == 0xc1)
        && *bytes.last().unwrap() == 0x01
    {
        return bytes.len() - 1;
    }

    // Case 3: MOV AL/AX/EAX, [disp32] and MOV [disp32], AL/AX/EAX, after
    // any segment override and 66h prefix. Original uses `8a/8b/88/89 05
    // disp32` (ModRM 05 = [disp32]); NASM assembles the compact `a0-a3
    // moffs32` form, one byte shorter. iced round-trips the long form.
    let p = bytes
        .iter()
        .take_while(|b| matches!(b, 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65))
        .count();
    let p = p + usize::from(bytes.get(p) == Some(&0x66));
    if matches!(bytes.get(p..p + 2), Some([0x88..=0x8b, 0x05])) {
        return bytes.len() - 1;
    }

    // Case 4: `66 81 /r imm16` where imm16 fits in a signed imm8.
    // NASM promotes to `66 83 /r imm8` (one byte shorter).
    // iced encoder preserves the original form.
    // Minimum is 5 bytes: 66 81 ModRM imm16 (mod=3 register form).
    if bytes.len() >= 5 && bytes[0] == 0x66 && bytes[1] == 0x81 {
        // Determine the imm16 offset by parsing the ModRM (and optional SIB/disp).
        let modrm = bytes[2];
        let mod_ = (modrm >> 6) & 3;
        let rm = modrm & 7;
        let has_sib = mod_ != 3 && rm == 4;
        let disp_len = match (mod_, rm) {
            (1, _) => 1,
            (2, _) => 4,
            (0, 5) => 4,
            (0, _) if has_sib => {
                // SIB base=5 with mod=0 adds a disp32
                if bytes.len() > 3 && (bytes[3] & 7) == 5 {
                    4
                } else {
                    0
                }
            }
            _ => 0,
        };
        let sib_len = if has_sib { 1 } else { 0 };
        let imm_off = 3 + sib_len + disp_len;
        if imm_off + 2 <= bytes.len() {
            let imm16 = i16::from_le_bytes([bytes[imm_off], bytes[imm_off + 1]]);
            if (-128..=127).contains(&imm16) {
                return bytes.len() - 1;
            }
        }
    }

    // Case 6: `push imm32` (opcode 0x68) where imm32 fits in a signed imm8.
    // NASM uses the 2-byte `6a imm8` form, saving 3 bytes.
    if bytes.len() >= 5 && bytes[0] == 0x68 {
        let imm32 = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        if (-128..=127).contains(&imm32) {
            return bytes.len() - 3;
        }
    }

    // Case 7: EAX-specific ALU opcodes (ADD/OR/ADC/SBB/AND/SUB/XOR/CMP EAX, imm32)
    // where imm32 fits in a signed imm8. NASM uses `83 /r imm8` (3 bytes) instead
    // of the 5-byte EAX-specific form, saving 2 bytes.
    // Opcodes: 05(ADD), 0d(OR), 15(ADC), 1d(SBB), 25(AND), 2d(SUB), 35(XOR), 3d(CMP)
    if bytes.len() >= 5
        && matches!(
            bytes[0],
            0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d
        )
    {
        let imm32 = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        if (-128..=127).contains(&imm32) {
            return bytes.len() - 2;
        }
    }

    // Cases 8–9: `81 /r imm32` or `69 /r imm32` (IMUL r, r/m, imm32) where imm32
    // fits in a signed imm8. NASM uses `83 /r imm8` / `6b /r imm8` (3 bytes shorter).
    // iced encoder preserves the original form.
    if bytes.len() >= 6 && matches!(bytes[0], 0x81 | 0x69) {
        let modrm = bytes[1];
        let mod_ = (modrm >> 6) & 3;
        let rm = modrm & 7;
        let has_sib = mod_ != 3 && rm == 4;
        let disp_len = match (mod_, rm) {
            (1, _) => 1,
            (2, _) => 4,
            (0, 5) => 4,
            (0, _) if has_sib => {
                if bytes.len() > 2 && (bytes[2] & 7) == 5 {
                    4
                } else {
                    0
                }
            }
            _ => 0,
        };
        let sib_len = if has_sib { 1 } else { 0 };
        let imm_off = 2 + sib_len + disp_len;
        if imm_off + 4 <= bytes.len() {
            let imm32 = i32::from_le_bytes([
                bytes[imm_off],
                bytes[imm_off + 1],
                bytes[imm_off + 2],
                bytes[imm_off + 3],
            ]);
            if (-128..=127).contains(&imm32) {
                return bytes.len() - 3;
            }
        }
    }

    // Cases 10/10b/11: SIB-related NASM optimizations.
    // Use iced memory properties for reliable detection (raw byte scanning mis-fires
    // on opcodes like `a1` that encode the register in the opcode, not a ModRM).
    {
        let insn = decode_insn_bits(bytes, 0, bits);
        if !insn.is_invalid() {
            let has_mem = (0..insn.op_count()).any(|j| insn.op_kind(j) == OpKind::Memory);
            if has_mem {
                let mem_base = insn.memory_base();
                let mem_index = insn.memory_index();
                let mem_scale = insn.memory_index_scale();
                let mem_disp = insn.memory_displacement32() as i32;

                // Case 10: [reg*2+disp32] → [reg+reg*1+disp8] when disp fits int8 (-3 bytes).
                if mem_base == Register::None
                    && mem_index != Register::None
                    && mem_scale == 2
                    && (-128..=127).contains(&mem_disp)
                {
                    return bytes.len() - 3;
                }

                // Case 10b: [reg*1+disp32] → [reg+disp] without SIB (-3 bytes disp8, -1 bytes disp32).
                if mem_base == Register::None && mem_index != Register::None && mem_scale == 1 {
                    return if (-128..=127).contains(&mem_disp) {
                        bytes.len() - 3
                    } else {
                        bytes.len() - 1
                    };
                }

                // Case 11: redundant SIB: index=ESP/no-index (SIB.index=4), base≠ESP, not [disp32].
                // Verify the raw encoding actually has a SIB byte (rm==4 in ModRM).
                if mem_base != Register::None
                    && mem_base != Register::ESP
                    && mem_index == Register::None
                {
                    const PREFIXES: &[u8] = &[
                        0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3,
                    ];
                    let mut i = 0;
                    while i < bytes.len() && PREFIXES.contains(&bytes[i]) {
                        i += 1;
                    }
                    let modrm_off = if i < bytes.len() && bytes[i] == 0x0f {
                        i + 2
                    } else {
                        i + 1
                    };
                    if modrm_off + 1 < bytes.len() && (bytes[modrm_off] & 7) == 4 {
                        let sib_index = (bytes[modrm_off + 1] >> 3) & 7;
                        if sib_index == 4 {
                            // Also count disp32→disp8 saving if displacement fits in int8.
                            let disp_saving = if insn.memory_displ_size() == 4
                                && (-128..=127).contains(&mem_disp)
                            {
                                3
                            } else {
                                0
                            };
                            return bytes.len() - 1 - disp_saving;
                        }
                    }
                }

                // Case 13: [base + disp32] where disp32 fits in a signed byte.
                // NASM uses mod=01 (disp8) instead of mod=10 (disp32), saving 3 bytes.
                // Only when there IS a base register (no-base cases are Cases 10/10b).
                if mem_base != Register::None
                    && insn.memory_displ_size() == 4
                    && (-128..=127).contains(&mem_disp)
                {
                    return bytes.len() - 3;
                }
            }
        }
    }

    // Case 14: INC/DEC/PUSH r32 via `ff /0` / `ff /1` / `ff /6` (2-byte ModRM form)
    // where the operand is a register (mod=11). NASM in BITS 32 uses the 1-byte
    // short opcodes: `40+rd` (INC), `48+rd` (DEC), `50+rd` (PUSH).
    // 16-bit variants with 66h prefix: 3 bytes → 2 bytes.
    if bytes.len() >= 2
        && bytes[0] == 0xff
        && (bytes[1] >> 6) == 3  // mod=11 (register operand)
        && {
            let reg = (bytes[1] >> 3) & 7;
            reg <= 1 || reg == 6  // /0 INC, /1 DEC, /6 PUSH
        }
    {
        return bytes.len() - 1;
    }
    if bytes.len() >= 3 && bytes[0] == 0x66 && bytes[1] == 0xff && (bytes[2] >> 6) == 3 && {
        let reg = (bytes[2] >> 3) & 7;
        reg <= 1 || reg == 6
    } {
        return bytes.len() - 1;
    }

    // Case 15: MOV r/m32, imm32 via `c7 /0` (6 bytes) where operand is a register (mod=11).
    // NASM uses the shorter `b8+rd imm32` form (5 bytes).
    // 16-bit variant: `66 c7 /0 mod=11` (5 bytes) → `66 b8+rd imm16` (4 bytes).
    if bytes.len() >= 6
        && bytes[0] == 0xc7
        && (bytes[1] >> 6) == 3       // mod=11
        && ((bytes[1] >> 3) & 7) == 0
    // /0 (MOV group)
    {
        return bytes.len() - 1;
    }
    if bytes.len() >= 5
        && bytes[0] == 0x66
        && bytes[1] == 0xc7
        && (bytes[2] >> 6) == 3
        && ((bytes[2] >> 3) & 7) == 0
    {
        return bytes.len() - 1;
    }

    // Case 12: address-size prefix (0x67) before an instruction that has no explicit
    // memory operand. The iced decoder loses the 0x67 (no Instruction field for it),
    // so NasmFormatter cannot emit it and NASM assembles without it.
    // Segment overrides need no case here: NasmFormatter emits them with
    // show_useless_prefixes=true.
    // Skip string instructions where 0x67 changes address size (meaningful there).
    {
        let mut pfx = 0;
        while pfx < bytes.len() && bytes[pfx] == 0x67 {
            pfx += 1;
        }
        if pfx > 0 {
            // Exclude string instructions (6e/6f, a4–a7, ac/ad): 0x67 on these
            // changes SI/DI addressing size and is not a useless prefix.
            const SRC_ADDR_OPS: &[u8] = &[0x6e, 0x6f, 0xa4, 0xa5, 0xa6, 0xa7, 0xac, 0xad];
            let first_op = if pfx < bytes.len() && bytes[pfx] == 0x66 {
                bytes.get(pfx + 1).copied()
            } else {
                bytes.get(pfx).copied()
            };
            if !first_op.map_or(false, |b| SRC_ADDR_OPS.contains(&b)) {
                let insn = decode_insn_bits(&bytes[pfx..], 0, bits);
                if !insn.is_invalid() {
                    let has_mem = (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory);
                    if !has_mem {
                        return bytes.len() - pfx;
                    }
                }
            }
        }
    }

    let insn = decode_insn_bits(bytes, 0, bits);
    if insn.is_invalid() {
        return bytes.len();
    }
    let mut encoder = Encoder::new(bits);
    encoder.encode(&insn, 0).unwrap_or(bytes.len())
}

/// The `mem_operand_hint` that keeps NASM from splitting `[reg*2+disp]`.
const NOSPLIT: &str = "nosplit ";

/// The keyword `format_with_nasm` puts at the start of the
/// memory operand of `insn` so NASM keeps its encoding: `nosplit` for a
/// no-base `[reg*2+disp]`, which NASM would rewrite as `[reg+reg*1+disp]`,
/// and `byte 0+` or `dword 0+` for a zero displacement on a base register,
/// which NASM would drop.
pub fn mem_operand_hint(insn: &Instruction) -> Option<&'static str> {
    if !(0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory) {
        return None;
    }
    let base = insn.memory_base();
    if base == Register::None
        && insn.memory_index() != Register::None
        && insn.memory_index_scale() == 2
    {
        return Some(NOSPLIT);
    }
    if insn.memory_displacement64() != 0 || base == Register::None {
        return None;
    }
    match insn.memory_displ_size() {
        1 if base != Register::EBP && base != Register::BP => Some("byte 0+"),
        4 => Some("dword 0+"),
        _ => None,
    }
}

/// Returns true when the iced encoder, run at the given virtual `ip`,
/// re-produces bytes bit-identical to `bytes`. If false, `emit_raw_with_syms`
/// should be used instead of the NASM text form.
///
/// Branch and call displacements match only when encoded at the original IP.
pub fn nasm_re_encodes_identically(bytes: &[u8], ip: u32, bits: u32) -> bool {
    if bits != 32 {
        let insn = decode_insn_bits(bytes, ip, bits);
        if insn.is_invalid() || insn.len() != bytes.len() {
            return false;
        }
        let mut encoder = Encoder::new(bits);
        if encoder.encode(&insn, ip as u64).is_err() {
            return false;
        }
        let encoded = encoder.take_buffer();
        if encoded == bytes {
            return true;
        }
        // A redundant 67h (a32) prefix on a non-memory instruction is dropped by
        // the iced encoder but reproduced by NASM when `a32` is prepended (see
        // format_with_nasm). `a32` adds a single 67h, so accept only
        // bytes == [0x67] ++ encoded.
        let has_mem = (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory);
        return !has_mem
            && bytes.len() >= 2
            && bytes[0] == 0x67
            && bytes[1] != 0x67
            && encoded == bytes[1..];
    }

    // Decode first: required so the no-base SIB check can run before
    // nasm_encoded_len, which would otherwise reject it (iced predicts a
    // shorter base+index encoding, but nosplit in the formatter output
    // makes NASM preserve the original 7-byte no-base SIB form).
    let insn = decode_insn_bits(bytes, ip, bits);
    if insn.is_invalid() || insn.len() != bytes.len() {
        return false;
    }

    // Undocumented FPU instruction (D9 D8+i): iced decodes and re-encodes it
    // identically, but NASM has no `fstpnce` mnemonic.
    if insn.code() == iced_x86::Code::Fstpnce_sti {
        return false;
    }

    // [reg*2 + any_disp32] without a base register: the no-base SIB
    // encoding always uses a 32-bit displacement, regardless of value.
    // NASM would normally split [reg*2+disp] to [reg+reg*1+disp]
    // (possibly shorter), but `nosplit` in the formatter output preserves
    // the original encoding.
    let hint = mem_operand_hint(&insn);
    if hint == Some(NOSPLIT) {
        return true;
    }

    // A zero-displacement hint with a segment override becomes
    // "[byte 0+cs:reg]", which NASM rejects.
    if hint.is_some() && insn.segment_prefix() != Register::None {
        return false;
    }

    // If the NASM-predicted length differs, the re-encoded form will differ.
    if nasm_encoded_len(bytes, bits) != bytes.len() {
        return false;
    }

    // MOV AL/EAX, moffs and MOV moffs, AL/EAX (a0/a1/a2/a3, and 66-prefixed
    // a1/a3 for the AX/moffs16 variants). These are already in NASM's compact
    // preferred form; the iced encoder would output the longer 8a/8b/88/89 05
    // form instead, so the length check below would wrongly reject them.
    if !bytes.is_empty() && matches!(bytes[0], 0xa0..=0xa3) {
        return true;
    }
    if bytes.len() >= 2 && bytes[0] == 0x66 && matches!(bytes[1], 0xa1 | 0xa3) {
        return true;
    }

    // MOV r/m8/32, r8/32 where original uses r-source form (8a/8b) with mod=11
    // (reg-to-reg). iced preserves the original form, but NASM assembles to the
    // canonical r/m-destination form (88/89). Same size, different bytes.
    if bytes.len() >= 2 && matches!(bytes[0], 0x8a | 0x8b) && (bytes[1] >> 6) == 3 {
        return false;
    }
    if bytes.len() >= 3
        && bytes[0] == 0x66
        && matches!(bytes[1], 0x8a | 0x8b)
        && (bytes[2] >> 6) == 3
    {
        return false;
    }

    // Opcode 0x82 is an undocumented alias for 0x80. iced preserves 0x82 through
    // a decode–encode round-trip, but NASM always assembles to 0x80.
    if !bytes.is_empty() && bytes[0] == 0x82 {
        return false;
    }

    // 66h-prefixed EAX-specific ALU opcodes (05/0d/15/1d/25/2d/35/3d) with a
    // 16-bit immediate that fits in a signed imm8. iced preserves the original
    // `66 Xd imm16` form, but NASM assembles to the shorter-immediate
    // `66 83 /r imm8` form (same byte count, different opcode/ModRM).
    if bytes.len() >= 4
        && bytes[0] == 0x66
        && matches!(
            bytes[1],
            0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d
        )
    {
        let imm16 = i16::from_le_bytes([bytes[2], bytes[3]]);
        if (-128..=127).contains(&imm16) {
            return false;
        }
    }

    // ALU instructions where the destination is a register via the r-src opcode
    // (02/03/0a/0b/12/13/1a/1b/22/23/2a/2b/32/33/3a/3b) and both operands are
    // registers (mod=11). iced preserves the original opcode, but NASM always
    // assembles the canonical r/m-destination form (00/01/08/09/10/11/18/19/
    // 20/21/28/29/30/31/38/39).
    if bytes.len() >= 2
        && matches!(
            bytes[0],
            0x02 | 0x03
                | 0x0a
                | 0x0b
                | 0x12
                | 0x13
                | 0x1a
                | 0x1b
                | 0x22
                | 0x23
                | 0x2a
                | 0x2b
                | 0x32
                | 0x33
                | 0x3a
                | 0x3b
        )
        && (bytes[1] >> 6) == 3
    {
        return false;
    }

    // TEST r/m with non-canonical reg=1 in ModRM: NASM uses /0 (reg=0).
    // f6 /1 = TEST r/m8, imm8 (alt); f7 /1 = TEST r/m32, imm32 (alt).
    if bytes.len() >= 2 && (bytes[0] == 0xf6 || bytes[0] == 0xf7) && ((bytes[1] >> 3) & 7) == 1 {
        return false;
    }
    if bytes.len() >= 3 && bytes[0] == 0x66 && bytes[1] == 0xf7 && ((bytes[2] >> 3) & 7) == 1 {
        return false;
    }

    // SAL (reg=6) instead of canonical SHL (reg=4): NASM always assembles
    // shl/sal using /4 (SHL opcode group), never /6 (SAL alias).
    // Applies to c0, c1, d0, d1, d2, d3 shift-group opcodes.
    if bytes.len() >= 2
        && matches!(bytes[0], 0xc0 | 0xc1 | 0xd0 | 0xd1 | 0xd2 | 0xd3)
        && ((bytes[1] >> 3) & 7) == 6
    {
        return false;
    }
    if bytes.len() >= 3
        && bytes[0] == 0x66
        && matches!(bytes[1], 0xc0 | 0xc1 | 0xd0 | 0xd1 | 0xd2 | 0xd3)
        && ((bytes[2] >> 3) & 7) == 6
    {
        return false;
    }

    // FXCH via non-canonical `df c8+n` opcode: NASM uses `d9 c8+n`.
    if bytes.len() >= 2 && bytes[0] == 0xdf && bytes[1] >= 0xc8 && bytes[1] <= 0xcf {
        return false;
    }

    // Undocumented `df d0+i` / `df d8+i` register-form FPU aliases: iced
    // preserves them, but NASM uses the canonical `dd d0+i` / `dd d8+i` forms.
    if bytes.len() >= 2
        && bytes[0] == 0xdf
        && (bytes[1] & 0xc0) == 0xc0
        && matches!((bytes[1] >> 3) & 7, 2 | 3)
    {
        return false;
    }

    // SIB with index=4 (no index) but non-zero scale field: NASM always
    // encodes scale=0 when index=4. iced preserves the original scale.
    // Guard with a memory-operand check first: opcodes like `push imm32`
    // (0x68) have no ModRM, so byte[opc+1] is an immediate, not ModRM.
    {
        let has_mem = (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory);
        if has_mem {
            const PREFIXES: &[u8] = &[
                0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3,
            ];
            let mut p = 0;
            while p < bytes.len() && PREFIXES.contains(&bytes[p]) {
                p += 1;
            }
            let opc_off = p;
            let modrm_off = if opc_off < bytes.len() && bytes[opc_off] == 0x0f {
                opc_off + 2
            } else {
                opc_off + 1
            };
            if modrm_off < bytes.len() {
                let modrm = bytes[modrm_off];
                let md = modrm >> 6;
                let rm = modrm & 7;
                if rm == 4 && md != 3 && modrm_off + 1 < bytes.len() {
                    let sib = bytes[modrm_off + 1];
                    if (sib >> 3) & 7 == 4 && sib >> 6 != 0 {
                        return false;
                    }
                }
            }
        } // has_mem
    }

    // MOVSX EAX, AX (0f bf c0) is functionally identical to CWDE (98).
    // NASM assembles `movsx eax, ax` as CWDE (1 byte), but iced round-trips
    // it as the 3-byte `0f bf c0` form. Emit raw bytes to preserve the
    // original encoding.
    if bytes == [0x0f, 0xbf, 0xc0] {
        return false;
    }
    // Similarly, MOVSX AX, AL (66 0f be c0) equals CBW (66 98 in 32-bit mode).
    if bytes == [0x66, 0x0f, 0xbe, 0xc0] {
        return false;
    }

    // Segment prefix followed immediately by FWAIT (0x9b): iced round-trips
    // the original `seg 9b` order, but NASM assembles `seg wait` as `9b seg`
    // (FWAIT before the segment override byte).
    if bytes.len() >= 2
        && matches!(bytes[0], 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65)
        && bytes[1] == 0x9b
    {
        return false;
    }

    // iced may reorder the operand-size (66h) and repeat (f2/f3) prefixes.
    let mut enc = Encoder::new(bits);
    match enc.encode(&insn, ip as u64) {
        Ok(n) => {
            let buf = enc.take_buffer();
            n == bytes.len() && buf[..n] == *bytes
        }
        Err(_) => false,
    }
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
            | Mnemonic::Iretq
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

/// Returns true if this is a loope/loopne instruction.
///
/// loope (0xe1) and loopne (0xe0) are not used in compiler-generated code
/// for this firmware. Data bytes with those values (e.g. in index tables or
/// string data) decode as loop variants and cause `discover_uncovered_code` to
/// misclassify data runs as code. `loop` (0xe2) is not matched: real
/// unreachable code uses it, and matching it breaks byte-exact reassembly.
pub fn is_loope_or_loopne(insn: &Instruction) -> bool {
    matches!(insn.mnemonic(), Mnemonic::Loope | Mnemonic::Loopne)
}

/// Returns true if this instruction is any form of call.
pub fn is_call(insn: &Instruction) -> bool {
    insn.mnemonic() == Mnemonic::Call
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
            Some(seg_base | insn.near_branch16() as u32)
        }
        // 32-bit mode with a 66h prefix: the CPU truncates EIP to 16 bits.
        OpKind::NearBranch16 => Some(insn.near_branch16() as u32),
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
pub fn is_bitop_reg_imm(insn: &Instruction) -> bool {
    matches!(
        insn.mnemonic(),
        Mnemonic::Xor | Mnemonic::And | Mnemonic::Or
    ) && insn.op0_kind() == OpKind::Register
}

/// Returns the value of any IMM operand whose value is in the firmware range.
/// Branch instructions are excluded (their target is handled by get_branch_target).
pub fn find_va_immediate(insn: &Instruction, is_firmware_va: impl Fn(u32) -> bool) -> Option<u32> {
    // Branches/calls are handled by get_branch_target, not here. Comparison
    // and test instructions use immediates as numeric values.
    if is_conditional_branch(insn)
        || matches!(
            insn.mnemonic(),
            Mnemonic::Call | Mnemonic::Jmp | Mnemonic::Cmp | Mnemonic::Test
        )
    {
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
    for i in 0..insn.op_count() {
        if insn.op_kind(i) == OpKind::Memory {
            let d = insn.memory_displacement64();
            if d > 0 && d <= u32::MAX as u64 {
                let va = d as u32;
                if is_firmware_va(va) {
                    return Some(va);
                }
            }
        }
    }
    None
}
