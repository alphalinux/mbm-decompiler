// SPDX-License-Identifier: GPL-3.0-or-later
//! Names for the standard PC I/O ports that the firmware accesses: the
//! 8259A interrupt controllers, the 8254 timer and the two 16550 UARTs, which
//! the Elan SC520 integrates at their PC/AT addresses, and the POST code
//! port 0x80. Board-specific ports stay numeric, but for the board revision
//! of the MBM.

use iced_x86::{Instruction, Mnemonic};

use crate::format::SymbolMap;
use crate::x86::{get_branch_target, immediates, is_call};

/// The functions whose first argument is an I/O port. Arguments are pushed
/// right to left, so the port is the last push before the call.
const PORT_HELPERS: &[&str] = &[
    "bootInByte",
    "bootOutByte",
    "bootOutWord",
    "sysInByte",
    "sysInLong",
    "sysInLongString",
    "sysInWord",
    "sysInWordString",
    "sysOutByte",
    "sysOutLong",
    "sysOutLongString",
    "sysOutWord",
    "sysOutWordString",
    "sysReadMBMcsr",
];

/// The 16550 UART registers, by offset from the port base. Offset 0 is RBR
/// on reads and THR on writes, offset 2 IIR on reads and FCR on writes.
const UART_REGS: [&str; 8] = ["DATA", "IER", "IIR_FCR", "LCR", "MCR", "LSR", "MSR", "SCR"];

/// The name of the I/O port `port`, if it is one of the standard ones or the
/// MBM's board revision.
fn port_name(port: u32) -> Option<String> {
    let fixed = match port {
        0x20 => "PIC1_CMD",
        0x21 => "PIC1_DATA",
        0xa0 => "PIC2_CMD",
        0xa1 => "PIC2_DATA",
        0x40 => "PIT_CNT0",
        0x41 => "PIT_CNT1",
        0x42 => "PIT_CNT2",
        0x43 => "PIT_MODE",
        0x80 => "POST_CODE",
        // hal_init derives hal_rev, the index into mbm_table, from it.
        0x32b => "MBM_BOARD_REV",
        0x3f8..=0x3ff => return Some(format!("COM1_{}", UART_REGS[(port - 0x3f8) as usize])),
        0x2f8..=0x2ff => return Some(format!("COM2_{}", UART_REGS[(port - 0x2f8) as usize])),
        _ => return None,
    };
    Some(fixed.to_string())
}

/// The name of the I/O port that `insn` names as a constant: the immediate
/// port of an `in` or `out`, or a `push` of the port argument when `next`
/// calls a port helper.
pub fn io_port_name(
    insn: &Instruction,
    next: Option<&Instruction>,
    sym: &SymbolMap,
) -> Option<String> {
    let port = match insn.mnemonic() {
        Mnemonic::In | Mnemonic::Out => immediates(insn).next()?,
        Mnemonic::Push => {
            let next = next.filter(|n| is_call(n))?;
            let callee = sym.name_for(get_branch_target(next)?)?;
            if !PORT_HELPERS.contains(&callee.as_str()) {
                return None;
            }
            immediates(insn).next()?
        }
        _ => return None,
    };
    port_name(port)
}
