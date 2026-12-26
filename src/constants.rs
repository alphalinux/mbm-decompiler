// SPDX-License-Identifier: GPL-3.0-or-later
//! Names for constants that code uses as immediates, emitted in the comment
//! after the instruction bytes. The operands themselves stay numeric.
//!
//! Three sources, in the order they are tried:
//!
//! - `annotations/constants.json`, by instruction address: device register
//!   offsets and values, read from the datasheets;
//! - the arguments of VxWorks and BSD socket calls, by callee and position:
//!   VxWorks Reference Manual 5.4 and Programmer's Guide 5.4;
//! - values that identify themselves: BSD `_IOR`/`_IOW` ioctl codes and the
//!   VxWorks status codes, which the image names in its `statTbl`.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Result, bail};
use iced_x86::{Instruction, Mnemonic, OpKind};

use crate::firmware::Firmware;
use crate::format::SymbolMap;
use crate::vxworks::SymbolTable;
use crate::x86::{get_branch_target, is_branch, is_call};

type Names = &'static [(u32, &'static str)];

/// How a call argument's value maps to names.
enum Kind {
    /// One name per value.
    Enum(Names),
    /// An OR of bits. The name for 0, if any, is an entry of the table.
    Flags(Names),
    /// A status code: `statTbl`, or a POSIX errno.
    Status,
}

/// A constant argument of a known function.
struct ArgRule {
    callee: &'static str,
    /// Position of the argument, 0 for the first (pushed last).
    arg: usize,
    kind: Kind,
}

const fn rule(callee: &'static str, arg: usize, kind: Kind) -> ArgRule {
    ArgRule { callee, arg, kind }
}

const TIMEOUT: Names = &[(0, "NO_WAIT"), (0xffff_ffff, "WAIT_FOREVER")];

const SEM_OPTIONS: Names = &[
    (0, "SEM_Q_FIFO"),
    (1, "SEM_Q_PRIORITY"),
    (4, "SEM_DELETE_SAFE"),
    (8, "SEM_INVERSION_SAFE"),
];

const OPEN_FLAGS: Names = &[
    (0, "O_RDONLY"),
    (1, "O_WRONLY"),
    (2, "O_RDWR"),
    (0x200, "O_CREAT"),
    (0x400, "O_TRUNC"),
];

/// net/if.h
const IFF_FLAGS: Names = &[
    (0x1, "IFF_UP"),
    (0x2, "IFF_BROADCAST"),
    (0x4, "IFF_DEBUG"),
    (0x8, "IFF_LOOPBACK"),
    (0x10, "IFF_POINTOPOINT"),
    (0x20, "IFF_NOTRAILERS"),
    (0x40, "IFF_RUNNING"),
    (0x80, "IFF_NOARP"),
    (0x100, "IFF_PROMISC"),
    (0x200, "IFF_ALLMULTI"),
];

/// The ioLib function codes that the firmware passes.
const FIO: Names = &[
    (1, "FIONREAD"),
    (2, "FIOFLUSH"),
    (3, "FIOSETOPTIONS"),
    (4, "FIOBAUDRATE"),
    (5, "FIODISKFORMAT"),
    (6, "FIODISKINIT"),
    (7, "FIOSEEK"),
    (8, "FIOWHERE"),
    (9, "FIODIRENTRY"),
    (0xa, "FIORENAME"),
    (0xc, "FIONWRITE"),
    (0xe, "FIOCANCEL"),
    (0xf, "FIOSQUEEZE"),
    (0x10, "FIONBIO"),
    (0x12, "FIOGETNAME"),
    (0x13, "FIOGETOPTIONS"),
    (0x14, "FIOISATTY"),
    (0x16, "FIOPROTOHOOK"),
    (0x17, "FIOPROTOARG"),
    (0x18, "FIORBUFSET"),
    (0x19, "FIOWBUFSET"),
    (0x1b, "FIOWFLUSH"),
    (0x25, "FIOREADDIR"),
    (0x26, "FIOFSTATGET"),
    (0x2c, "FIOTIMESET"),
    (0x2e, "FIOFSTATFSGET"),
];

/// PCI configuration registers whose offset means the same in type 0 and
/// type 1 headers.
const PCI_CFG_COMMON: [(u32, &str); 16] = [
    (0x00, "PCI_CFG_VENDOR_ID"),
    (0x02, "PCI_CFG_DEVICE_ID"),
    (0x04, "PCI_CFG_COMMAND"),
    (0x06, "PCI_CFG_STATUS"),
    (0x08, "PCI_CFG_REVISION"),
    (0x09, "PCI_CFG_PROGRAMMING_IF"),
    (0x0a, "PCI_CFG_SUBCLASS"),
    (0x0b, "PCI_CFG_CLASS"),
    (0x0c, "PCI_CFG_CACHE_LINE_SIZE"),
    (0x0d, "PCI_CFG_LATENCY_TIMER"),
    (0x0e, "PCI_CFG_HEADER_TYPE"),
    (0x0f, "PCI_CFG_BIST"),
    (0x10, "PCI_CFG_BASE_ADDRESS_0"),
    (0x14, "PCI_CFG_BASE_ADDRESS_1"),
    (0x34, "PCI_CFG_CAP_PTR"),
    (0x3c, "PCI_CFG_DEV_INT_LINE"),
];

const PCI_CFG_LONG: Names = &PCI_CFG_COMMON;

/// Byte-wide registers: past the common ones, a type 0 header has only the
/// interrupt pin, so the rest are those of a type 1 (bridge) header.
const PCI_CFG_BYTE: Names = &[
    (0x08, "PCI_CFG_REVISION"),
    (0x09, "PCI_CFG_PROGRAMMING_IF"),
    (0x0a, "PCI_CFG_SUBCLASS"),
    (0x0b, "PCI_CFG_CLASS"),
    (0x0c, "PCI_CFG_CACHE_LINE_SIZE"),
    (0x0d, "PCI_CFG_LATENCY_TIMER"),
    (0x0e, "PCI_CFG_HEADER_TYPE"),
    (0x0f, "PCI_CFG_BIST"),
    (0x18, "PCI_CFG_PRIMARY_BUS"),
    (0x19, "PCI_CFG_SECONDARY_BUS"),
    (0x1a, "PCI_CFG_SUBORDINATE_BUS"),
    (0x1b, "PCI_CFG_SEC_LATENCY"),
    (0x1c, "PCI_CFG_IO_BASE"),
    (0x1d, "PCI_CFG_IO_LIMIT"),
    (0x34, "PCI_CFG_CAP_PTR"),
    (0x3c, "PCI_CFG_DEV_INT_LINE"),
    (0x3d, "PCI_CFG_DEV_INT_PIN"),
];

/// Word-wide registers, on the same reasoning as `PCI_CFG_BYTE`.
const PCI_CFG_WORD: Names = &[
    (0x00, "PCI_CFG_VENDOR_ID"),
    (0x02, "PCI_CFG_DEVICE_ID"),
    (0x04, "PCI_CFG_COMMAND"),
    (0x06, "PCI_CFG_STATUS"),
    (0x0a, "PCI_CFG_SUBCLASS, PCI_CFG_CLASS"),
    (0x1e, "PCI_CFG_SEC_STATUS"),
    (0x20, "PCI_CFG_MEM_BASE"),
    (0x22, "PCI_CFG_MEM_LIMIT"),
    (0x24, "PCI_CFG_PRE_MEM_BASE"),
    (0x26, "PCI_CFG_PRE_MEM_LIMIT"),
    (0x30, "PCI_CFG_IO_BASE_U"),
    (0x32, "PCI_CFG_IO_LIMIT_U"),
    (0x3e, "PCI_CFG_BRIDGE_CONTROL"),
];

const ARG_RULES: &[ArgRule] = &[
    rule("errnoSet", 0, Kind::Status),
    rule("ioctl", 1, Kind::Enum(FIO)),
    rule("semBCreate", 0, Kind::Flags(SEM_OPTIONS)),
    rule(
        "semBCreate",
        1,
        Kind::Enum(&[(0, "SEM_EMPTY"), (1, "SEM_FULL")]),
    ),
    rule("semCCreate", 0, Kind::Flags(SEM_OPTIONS)),
    rule("semMCreate", 0, Kind::Flags(SEM_OPTIONS)),
    rule("semTake", 1, Kind::Enum(TIMEOUT)),
    rule(
        "msgQCreate",
        2,
        Kind::Enum(&[(0, "MSG_Q_FIFO"), (1, "MSG_Q_PRIORITY")]),
    ),
    rule("msgQSend", 3, Kind::Enum(TIMEOUT)),
    rule(
        "msgQSend",
        4,
        Kind::Enum(&[(0, "MSG_PRI_NORMAL"), (1, "MSG_PRI_URGENT")]),
    ),
    rule("msgQReceive", 3, Kind::Enum(TIMEOUT)),
    rule("open", 1, Kind::Flags(OPEN_FLAGS)),
    rule("creat", 1, Kind::Flags(OPEN_FLAGS)),
    rule(
        "lseek",
        2,
        Kind::Enum(&[(0, "SEEK_SET"), (1, "SEEK_CUR"), (2, "SEEK_END")]),
    ),
    rule("socket", 0, Kind::Enum(&[(2, "AF_INET")])),
    rule(
        "socket",
        1,
        Kind::Enum(&[(1, "SOCK_STREAM"), (2, "SOCK_DGRAM"), (3, "SOCK_RAW")]),
    ),
    rule(
        "socket",
        2,
        Kind::Enum(&[
            (1, "IPPROTO_ICMP"),
            (6, "IPPROTO_TCP"),
            (0x11, "IPPROTO_UDP"),
        ]),
    ),
    rule("setsockopt", 1, Kind::Enum(&[(0xffff, "SOL_SOCKET")])),
    // The firmware only sets options at the SOL_SOCKET level.
    rule(
        "setsockopt",
        2,
        Kind::Enum(&[
            (0x4, "SO_REUSEADDR"),
            (0x8, "SO_KEEPALIVE"),
            (0x10, "SO_DONTROUTE"),
            (0x20, "SO_BROADCAST"),
            (0x1001, "SO_SNDBUF"),
            (0x1002, "SO_RCVBUF"),
        ]),
    ),
    rule("endFlagsSet", 1, Kind::Flags(IFF_FLAGS)),
    rule("endFlagsClr", 1, Kind::Flags(IFF_FLAGS)),
    rule("pciConfigInByte", 3, Kind::Enum(PCI_CFG_BYTE)),
    rule("pciConfigOutByte", 3, Kind::Enum(PCI_CFG_BYTE)),
    rule("pciConfigInWord", 3, Kind::Enum(PCI_CFG_WORD)),
    rule("pciConfigOutWord", 3, Kind::Enum(PCI_CFG_WORD)),
    rule("pciConfigInLong", 3, Kind::Enum(PCI_CFG_LONG)),
    rule("pciConfigOutLong", 3, Kind::Enum(PCI_CFG_LONG)),
    rule("pciConfigModifyLong", 3, Kind::Enum(PCI_CFG_LONG)),
];

/// ioctl codes, `direction | size << 16 | group << 8 | number`, unlikely
/// enough as other constants to be named wherever they appear.
///
/// The BIOC, SIOC and PPPIOC names are those of sys/sockio.h, net/bpf.h and
/// net/if_ppp.h in 4.4BSD and its descendants, for the same code. The EIOC
/// names are from the VxWorks END driver documentation, matched to the codes
/// by what fei82557's ioctl routine does for each (two are in its debug
/// messages). Codes with no such evidence are left out.
const IOCTLS: Names = &[
    (0x2000_4268, "BIOCFLUSH"),
    (0x2000_4269, "BIOCPROMISC"),
    (0x2000_744e, "PPPIOCXFERUNIT"),
    (0x4004_4266, "BIOCGBLEN"),
    (0x4004_426a, "BIOCGDLT"),
    (0x4004_4271, "BIOCVERSION"),
    (0x4004_6905, "EIOCGFLAGS"),
    (0x4004_6907, "EIOCGADDR"),
    (0x4004_6910, "EIOCGMIB2"),
    (0x4004_7307, "SIOCATMARK"),
    (0x4004_7309, "SIOCGPGRP"),
    (0x4004_7453, "PPPIOCGMRU"),
    (0x4004_7455, "PPPIOCGRASYNCMAP"),
    (0x4004_7456, "PPPIOCGUNIT"),
    (0x4004_7458, "PPPIOCGASYNCMAP"),
    (0x4004_745a, "PPPIOCGFLAGS"),
    (0x4008_426e, "BIOCGRTIMEOUT"),
    (0x4008_426f, "BIOCGSTATS"),
    (0x4020_426b, "BIOCGETIF"),
    (0x4020_7450, "PPPIOCGXASYNCMAP"),
    (0x8004_4270, "BIOCIMMEDIATE"),
    (0x8004_6904, "EIOCSFLAGS"),
    (0x8004_6906, "EIOCSADDR"),
    (0x8004_690a, "EIOCMULTIADD"),
    (0x8004_690b, "EIOCMULTIDEL"),
    (0x8004_690e, "EIOCPOLLSTART"),
    (0x8004_690f, "EIOCPOLLSTOP"),
    (0x8004_7308, "SIOCSPGRP"),
    (0x8004_7451, "PPPIOCSMAXCID"),
    (0x8004_7452, "PPPIOCSMRU"),
    (0x8004_7454, "PPPIOCSRASYNCMAP"),
    (0x8004_7457, "PPPIOCSASYNCMAP"),
    (0x8004_7459, "PPPIOCSFLAGS"),
    (0x8008_4267, "BIOCSETF"),
    (0x8008_426d, "BIOCSRTIMEOUT"),
    (0x8020_426c, "BIOCSETIF"),
    (0x8020_690c, "SIOCSIFADDR"),
    (0x8020_690e, "SIOCSIFDSTADDR"),
    (0x8020_6910, "SIOCSIFFLAGS"),
    (0x8020_6913, "SIOCSIFBRDADDR"),
    (0x8020_6916, "SIOCSIFNETMASK"),
    (0x8020_6918, "SIOCSIFMETRIC"),
    (0x8020_6919, "SIOCDIFADDR"),
    (0x8020_6931, "SIOCADDMULTI"),
    (0x8020_6932, "SIOCDELMULTI"),
    (0x8020_697f, "SIOCSIFMTU"),
    (0x8020_744f, "PPPIOCSXASYNCMAP"),
    (0x8024_691e, "SIOCSARP"),
    (0x8024_6920, "SIOCDARP"),
    (0x8034_720a, "SIOCADDRT"),
    (0x8034_720b, "SIOCDELRT"),
    (0x8040_691a, "SIOCAIFADDR"),
    (0xc004_4266, "BIOCSBLEN"),
    (0xc008_690c, "EIOCMULTIGET"),
    (0xc008_6914, "OSIOCGIFCONF"),
    (0xc008_6924, "SIOCGIFCONF"),
    (0xc020_6911, "SIOCGIFFLAGS"),
    (0xc020_6917, "SIOCGIFMETRIC"),
    (0xc020_6921, "SIOCGIFADDR"),
    (0xc020_6922, "SIOCGIFDSTADDR"),
    (0xc020_6923, "SIOCGIFBRDADDR"),
    (0xc020_6925, "SIOCGIFNETMASK"),
    (0xc020_697e, "SIOCGIFMTU"),
    (0xc024_691f, "SIOCGARP"),
];

/// The errno values that all Unix descendants share, VxWorks included. 15 and
/// 26, which VxWorks numbers differently, are left out. EDOM and ERANGE have
/// VxWorks's own values, as frexp and strtol show.
const ERRNO: Names = &[
    (1, "EPERM"),
    (2, "ENOENT"),
    (3, "ESRCH"),
    (4, "EINTR"),
    (5, "EIO"),
    (6, "ENXIO"),
    (7, "E2BIG"),
    (8, "ENOEXEC"),
    (9, "EBADF"),
    (10, "ECHILD"),
    (11, "EAGAIN"),
    (12, "ENOMEM"),
    (13, "EACCES"),
    (14, "EFAULT"),
    (16, "EBUSY"),
    (17, "EEXIST"),
    (18, "EXDEV"),
    (19, "ENODEV"),
    (20, "ENOTDIR"),
    (21, "EISDIR"),
    (22, "EINVAL"),
    (23, "ENFILE"),
    (24, "EMFILE"),
    (25, "ENOTTY"),
    (27, "EFBIG"),
    (28, "ENOSPC"),
    (29, "ESPIPE"),
    (30, "EROFS"),
    (31, "EMLINK"),
    (32, "EPIPE"),
    (37, "EDOM"),
    (38, "ERANGE"),
];

/// Instructions to look ahead from a push for the call that it feeds.
const MAX_LOOKAHEAD: usize = 40;

/// The immediate of `insn`, sign-extended to 32 bits as the CPU does.
/// `x86::immediates` drops the negative ones, which exceed 32 bits when
/// extended to 64 and are not addresses.
fn immediate(insn: &Instruction) -> Option<u32> {
    (0..insn.op_count())
        .rev()
        .find_map(|i| insn.try_immediate(i).ok())
        .map(|v| v as u32)
}

fn lookup(names: Names, v: u32) -> Option<&'static str> {
    names.iter().find(|&&(n, _)| n == v).map(|&(_, name)| name)
}

/// `v` as an OR of names, if they account for every bit.
fn flags(names: Names, v: u32) -> Option<String> {
    if v == 0 {
        return lookup(names, 0).map(str::to_string);
    }
    let set: Vec<_> = (names.iter())
        .filter(|&&(bit, _)| bit != 0 && v & bit == bit)
        .collect();
    let covered = set.iter().fold(0, |acc, &&(bit, _)| acc | bit);
    (covered == v).then(|| {
        let names: Vec<_> = set.iter().map(|&&(_, name)| name).collect();
        names.join("|")
    })
}

/// The status codes of the image, by value, from its `statTbl`: an array of
/// VxWorks SYMBOLs, {0, name, value, 0}, that `statTblSize` counts. Empty if
/// the image has none.
fn status_names(fw: &Firmware, symtab: &SymbolTable) -> HashMap<u32, String> {
    let dword = |va: u32| {
        let off = va.checked_sub(fw.base_va)? as usize;
        let bytes = fw.content.get(off..off.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    let string = |va: u32| {
        let off = va.checked_sub(fw.base_va)? as usize;
        let bytes = fw.content.get(off..)?;
        let len = bytes.iter().position(|&b| b == 0)?;
        let name = std::str::from_utf8(&bytes[..len]).ok()?;
        name.starts_with("S_").then(|| name.to_string())
    };
    let find = |name: &str| {
        let mut syms = symtab.symbols.iter();
        syms.find(|(_, s)| s.name == name).map(|(&va, _)| va)
    };
    let table = find("statTbl");
    let count = find("statTblSize").and_then(dword).unwrap_or(0);
    let Some(table) = table else {
        return HashMap::new();
    };
    (0..count)
        .map_while(|i| {
            let row = table.checked_add(i.checked_mul(16)?)?;
            let [name, value] = [row + 4, row + 8].map(dword);
            Some((value?, string(name?)))
        })
        .filter_map(|(value, name)| Some((value, name?)))
        .collect()
}

pub struct Constants<'a> {
    by_va: &'a HashMap<u32, String>,
    status: HashMap<u32, String>,
}

impl<'a> Constants<'a> {
    /// `by_va` is constants.json.
    pub fn new(fw: &Firmware, symtab: &SymbolTable, by_va: &'a HashMap<u32, String>) -> Self {
        Self {
            by_va,
            status: status_names(fw, symtab),
        }
    }

    fn status_name(&self, v: u32) -> Option<String> {
        let errno = || lookup(ERRNO, v).map(str::to_string);
        self.status.get(&v).cloned().or_else(errno)
    }

    /// The name of the constant in the instruction at offset `off` and
    /// address `va`.
    pub fn name(
        &self,
        fw: &Firmware,
        insns: &BTreeMap<usize, Instruction>,
        off: usize,
        sym: &SymbolMap,
    ) -> Option<String> {
        let insn = insns.get(&off)?;
        if let Some(name) = self.by_va.get(&fw.offset_to_va(off)) {
            return Some(name.clone());
        }
        let value = immediate(insn)?;
        if insn.mnemonic() == Mnemonic::Push
            && let Some(name) = self.arg_name(insns, off, value, sym)
        {
            return Some(name);
        }
        if let Some(name) = lookup(IOCTLS, value) {
            return Some(name.to_string());
        }
        if stores_errno(insns, off, sym) {
            return self.status_name(value);
        }
        // Elsewhere, only a value that cannot be a small number, a module's
        // base value or an address in the image.
        let distinctive = value > 0xffff && value & 0xffff != 0 && !fw.contains_va(value);
        let mnemonic = matches!(
            insn.mnemonic(),
            Mnemonic::Mov | Mnemonic::Push | Mnemonic::Cmp
        );
        (distinctive && mnemonic)
            .then(|| self.status.get(&value).cloned())
            .flatten()
    }

    /// The name of `value`, pushed at `off`, as the argument of a call in
    /// `ARG_RULES`.
    fn arg_name(
        &self,
        insns: &BTreeMap<usize, Instruction>,
        off: usize,
        value: u32,
        sym: &SymbolMap,
    ) -> Option<String> {
        let (callee, arg) = fed_call(insns, off, sym)?;
        let rule = (ARG_RULES.iter()).find(|r| r.callee == callee && r.arg == arg)?;
        match rule.kind {
            Kind::Enum(names) => lookup(names, value).map(str::to_string),
            Kind::Flags(names) => flags(names, value),
            Kind::Status => self.status_name(value),
        }
    }
}

/// Fail on a constants.json entry whose address does not start an instruction
/// that can hold a constant: one with an immediate or a memory operand, or an
/// `inc` or `dec`, which step to the next register.
pub fn check_annotations(
    fw: &Firmware,
    insns: &BTreeMap<usize, Instruction>,
    by_va: &HashMap<u32, String>,
) -> Result<()> {
    let has_constant = |insn: &Instruction| {
        immediate(insn).is_some()
            || matches!(insn.mnemonic(), Mnemonic::Inc | Mnemonic::Dec)
            || (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory)
    };
    let mut bad: Vec<u32> = (by_va.keys().copied())
        .filter(|&va| {
            // CMM3 is loaded elsewhere, so skip addresses outside the image.
            fw.va_to_offset(va)
                .is_some_and(|off| !insns.get(&off).is_some_and(has_constant))
        })
        .collect();
    bad.sort_unstable();
    if let Some(va) = bad.first() {
        bail!(
            "constants.json: {} of the addresses do not start an instruction \
             that can hold a constant, the first {va:#010x} (is this V2.7-7?)",
            bad.len()
        );
    }
    Ok(())
}

/// The function that the push at `off` passes an argument to, and which one.
/// Arguments are pushed last to first, so the position is the number of
/// pushes between this one and the call. None if control flow or a change of
/// the stack intervenes.
fn fed_call(
    insns: &BTreeMap<usize, Instruction>,
    off: usize,
    sym: &SymbolMap,
) -> Option<(String, usize)> {
    let mut end = off;
    let mut pushes = 0;
    for (&at, insn) in insns.range(off..).take(MAX_LOOKAHEAD) {
        if at != end {
            return None;
        }
        end = at + insn.len();
        if at == off {
            continue;
        }
        if is_call(insn) {
            return Some((sym.name_for(get_branch_target(insn)?)?, pushes));
        }
        if is_branch(insn) {
            return None;
        }
        match insn.mnemonic() {
            Mnemonic::Push => pushes += 1,
            Mnemonic::Pop | Mnemonic::Ret | Mnemonic::Leave => return None,
            Mnemonic::Add | Mnemonic::Sub if insn.op0_register() == iced_x86::Register::ESP => {
                return None;
            }
            _ => {}
        }
    }
    None
}

/// Whether the instruction at `off` is `mov dword [eax], imm` right after a
/// call to `__errno`, which returns the address of errno.
fn stores_errno(insns: &BTreeMap<usize, Instruction>, off: usize, sym: &SymbolMap) -> bool {
    let insn = &insns[&off];
    let store = insn.mnemonic() == Mnemonic::Mov
        && insn.op0_kind() == OpKind::Memory
        && insn.memory_base() == iced_x86::Register::EAX
        && insn.memory_index() == iced_x86::Register::None
        && insn.memory_displacement32() == 0;
    let prev = insns.range(..off).next_back();
    store
        && prev.is_some_and(|(&at, prev)| {
            at + prev.len() == off
                && is_call(prev)
                && get_branch_target(prev)
                    .and_then(|t| sym.name_for(t))
                    .is_some_and(|name| name == "__errno")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_need_every_bit_named() {
        assert_eq!(
            flags(SEM_OPTIONS, 0xd).as_deref(),
            Some("SEM_Q_PRIORITY|SEM_DELETE_SAFE|SEM_INVERSION_SAFE")
        );
        assert_eq!(flags(SEM_OPTIONS, 0).as_deref(), Some("SEM_Q_FIFO"));
        assert_eq!(flags(IFF_FLAGS, 0), None);
        assert_eq!(flags(SEM_OPTIONS, 0x11), None);
        assert_eq!(
            flags(OPEN_FLAGS, 0x601).as_deref(),
            Some("O_WRONLY|O_CREAT|O_TRUNC")
        );
    }

    #[test]
    fn ioctl_codes_are_sorted_and_unique() {
        assert!(IOCTLS.is_sorted_by(|a, b| a.0 < b.0));
    }
}
