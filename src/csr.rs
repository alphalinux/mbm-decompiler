// SPDX-License-Identifier: GPL-3.0-or-later
//! EV7 (Marvel / 21364) CSR offsets and register names.
//!
//! CMM3 reads EV7 internal CSRs by their offset, used as 32-bit immediates when
//! building scan requests (e.g. `mov dword [ebp-0x88], 0x26120` with the CSR
//! base `0x7ffc0`). This table maps the *exact* offsets to names so those
//! immediates can be annotated. Matching is exact (not by range) because the
//! 0x1000+ immediate space is otherwise full of code addresses and masks.
//!
//! Only offsets with a known name are listed, so an unknown offset stays
//! numeric rather than getting a wrong name. The OCLA names come from the CSR
//! name table in the SRM console firmware (V7.3-11). Tru64 agrees on the
//! function of the ones it uses: CTL at +0x020 (bit 63 present, bit 62
//! running) and the trace data port at +0x120, which returns the next trace
//! entry on each read.
//!
//! Correlation of CMM3 reads vs its format strings (see "EV7 CSR access" in
//! cmm-firmware.md, in the marvel-docs repository): the
//! `RBOX_*`/`CBOX_*`/`ZBOX*`/`PO7_*` names print from a logout-frame *struct*
//! (struct offsets, not CSRs). The only direct CSR-offset reads are the OCLA
//! dump and two CSRs at 0x28020 and 0x28040, which are not in the SRM table
//! and stay unnamed.

use iced_x86::Instruction;

use crate::x86::immediates;

/// (offset, name). EV7 OCLA (On-Chip Logic Analyzer): OCLA1 at 0x24000,
/// OCLA0 at 0x26000. The SRM table lists no OCLA0_PC_* registers.
const CSR_REGS: &[(u32, &str)] = &[
    (0x24000, "OCLA1_TMATCH"),
    (0x24010, "OCLA1_TMASK"),
    (0x24020, "OCLA1_CTL"),
    (0x24030, "OCLA1_MISC"),
    (0x24100, "OCLA1_SMATCH"),
    (0x24110, "OCLA1_SMASK"),
    (0x24120, "OCLA1_DATA"),
    (0x24200, "OCLA1_PC_TMATCH"),
    (0x24210, "OCLA1_PC_TMASK"),
    (0x24220, "OCLA1_PC_SMATCH"),
    (0x24230, "OCLA1_PC_SMASK"),
    (0x24240, "OCLA1_PC_CTL"),
    (0x26000, "OCLA0_TMATCH"),
    (0x26010, "OCLA0_TMASK"),
    (0x26020, "OCLA0_CTL"),
    (0x26030, "OCLA0_MISC"),
    (0x26100, "OCLA0_SMATCH"),
    (0x26110, "OCLA0_SMASK"),
    (0x26120, "OCLA0_DATA"),
];

/// Name for an EV7 CSR offset, if known.
fn csr_name(offset: u32) -> Option<&'static str> {
    CSR_REGS.iter().find(|(o, _)| *o == offset).map(|(_, n)| *n)
}

/// If any immediate operand of `insn` is a known CSR offset, return its name.
pub fn csr_immediate_name(insn: &Instruction) -> Option<&'static str> {
    immediates(insn).find_map(csr_name)
}
