// SPDX-License-Identifier: GPL-3.0-or-later
//! AMD Élan SC520 memory-mapped configuration region (MMCR) registers.
//!
//! The MBM CPU is an Élan SC520, whose MMCR sits at its default base,
//! 0xfffef000. The firmware reaches the registers by absolute address,
//! as immediates, memory operands and in the hwElanRegs init tables.
//!
//! The names and offsets are the mnemonics of Table 1-1, "Memory-Mapped
//! Configuration Region (MMCR) Registers (By Offset)", in the Élan SC520
//! Microcontroller Register Set Manual. Only a register's own address is
//! named: a byte access inside a wider register stays numeric.

/// The MMCR base address.
const MMCR_BASE: u32 = 0xfffe_f000;

/// Bytes the MMCR occupies from MMCR_BASE.
const MMCR_SIZE: u32 = 0x1000;

/// (offset, mnemonic), sorted by offset, from Table 1-1 of the Register
/// Set Manual.
const MMCR_REGS: &[(u32, &str)] = &[
    (0x000, "REVID"),
    (0x002, "CPUCTL"),
    (0x010, "DRCCTL"),
    (0x012, "DRCTMCTL"),
    (0x014, "DRCCFG"),
    (0x018, "DRCBENDADR"),
    (0x020, "ECCCTL"),
    (0x021, "ECCSTA"),
    (0x022, "ECCCKBPOS"),
    (0x023, "ECCCKTEST"),
    (0x024, "ECCSBADD"),
    (0x028, "ECCMBADD"),
    (0x040, "DBCTL"),
    (0x050, "BOOTCSCTL"),
    (0x054, "ROMCS1CTL"),
    (0x056, "ROMCS2CTL"),
    (0x060, "HBCTL"),
    (0x062, "HBTGTIRQCTL"),
    (0x064, "HBTGTIRQSTA"),
    (0x066, "HBMSTIRQCTL"),
    (0x068, "HBMSTIRQSTA"),
    (0x06c, "MSTINTADD"),
    (0x070, "SYSARBCTL"),
    (0x071, "PCIARBSTA"),
    (0x072, "SYSARBMENB"),
    (0x074, "ARBPRICTL"),
    (0x080, "ADDDECCTL"),
    (0x082, "WPVSTA"),
    (0x088, "PAR0"),
    (0x08c, "PAR1"),
    (0x090, "PAR2"),
    (0x094, "PAR3"),
    (0x098, "PAR4"),
    (0x09c, "PAR5"),
    (0x0a0, "PAR6"),
    (0x0a4, "PAR7"),
    (0x0a8, "PAR8"),
    (0x0ac, "PAR9"),
    (0x0b0, "PAR10"),
    (0x0b4, "PAR11"),
    (0x0b8, "PAR12"),
    (0x0bc, "PAR13"),
    (0x0c0, "PAR14"),
    (0x0c4, "PAR15"),
    (0xc00, "GPECHO"),
    (0xc01, "GPCSDW"),
    (0xc02, "GPCSQUAL"),
    (0xc08, "GPCSRT"),
    (0xc09, "GPCSPW"),
    (0xc0a, "GPCSOFF"),
    (0xc0b, "GPRDW"),
    (0xc0c, "GPRDOFF"),
    (0xc0d, "GPWRW"),
    (0xc0e, "GPWROFF"),
    (0xc0f, "GPALEW"),
    (0xc10, "GPALEOFF"),
    (0xc20, "PIOPFS15_0"),
    (0xc22, "PIOPFS31_16"),
    (0xc24, "CSPFS"),
    (0xc26, "CLKSEL"),
    (0xc28, "DSCTL"),
    (0xc2a, "PIODIR15_0"),
    (0xc2c, "PIODIR31_16"),
    (0xc30, "PIODATA15_0"),
    (0xc32, "PIODATA31_16"),
    (0xc34, "PIOSET15_0"),
    (0xc36, "PIOSET31_16"),
    (0xc38, "PIOCLR15_0"),
    (0xc3a, "PIOCLR31_16"),
    (0xc60, "SWTMRMILLI"),
    (0xc62, "SWTMRMICRO"),
    (0xc64, "SWTMRCFG"),
    (0xc70, "GPTMRSTA"),
    (0xc72, "GPTMR0CTL"),
    (0xc74, "GPTMR0CNT"),
    (0xc76, "GPTMR0MAXCMPA"),
    (0xc78, "GPTMR0MAXCMPB"),
    (0xc7a, "GPTMR1CTL"),
    (0xc7c, "GPTMR1CNT"),
    (0xc7e, "GPTMR1MAXCMPA"),
    (0xc80, "GPTMR1MAXCMPB"),
    (0xc82, "GPTMR2CTL"),
    (0xc84, "GPTMR2CNT"),
    (0xc8e, "GPTMR2MAXCMPA"),
    (0xcb0, "WDTMRCTL"),
    (0xcb2, "WDTMRCNTL"),
    (0xcb4, "WDTMRCNTH"),
    (0xcc0, "UART1CTL"),
    (0xcc1, "UART1STA"),
    (0xcc2, "UART1FCRSHAD"),
    (0xcc4, "UART2CTL"),
    (0xcc5, "UART2STA"),
    (0xcc6, "UART2FCRSHAD"),
    (0xcd0, "SSICTL"),
    (0xcd1, "SSIXMIT"),
    (0xcd2, "SSICMD"),
    (0xcd3, "SSISTA"),
    (0xcd4, "SSIRCV"),
    (0xd00, "PICICR"),
    (0xd02, "MPICMODE"),
    (0xd03, "SL1PICMODE"),
    (0xd04, "SL2PICMODE"),
    (0xd08, "SWINT16_1"),
    (0xd0a, "SWINT22_17"),
    (0xd10, "INTPINPOL"),
    (0xd14, "PCIHOSTMAP"),
    (0xd18, "ECCMAP"),
    (0xd1a, "GPTMR0MAP"),
    (0xd1b, "GPTMR1MAP"),
    (0xd1c, "GPTMR2MAP"),
    (0xd20, "PIT0MAP"),
    (0xd21, "PIT1MAP"),
    (0xd22, "PIT2MAP"),
    (0xd28, "UART1MAP"),
    (0xd29, "UART2MAP"),
    (0xd30, "PCIINTAMAP"),
    (0xd31, "PCIINTBMAP"),
    (0xd32, "PCIINTCMAP"),
    (0xd33, "PCIINTDMAP"),
    (0xd40, "DMABCINTMAP"),
    (0xd41, "SSIMAP"),
    (0xd42, "WDTMAP"),
    (0xd43, "RTCMAP"),
    (0xd44, "WPVMAP"),
    (0xd45, "ICEMAP"),
    (0xd46, "FERRMAP"),
    (0xd50, "GP0IMAP"),
    (0xd51, "GP1IMAP"),
    (0xd52, "GP2IMAP"),
    (0xd53, "GP3IMAP"),
    (0xd54, "GP4IMAP"),
    (0xd55, "GP5IMAP"),
    (0xd56, "GP6IMAP"),
    (0xd57, "GP7IMAP"),
    (0xd58, "GP8IMAP"),
    (0xd59, "GP9IMAP"),
    (0xd5a, "GP10IMAP"),
    (0xd70, "SYSINFO"),
    (0xd72, "RESCFG"),
    (0xd74, "RESSTA"),
    (0xd80, "GPDMACTL"),
    (0xd81, "GPDMAMMIO"),
    (0xd82, "GPDMAEXTCHMAPA"),
    (0xd84, "GPDMAEXTCHMAPB"),
    (0xd86, "GPDMAEXTPG0"),
    (0xd87, "GPDMAEXTPG1"),
    (0xd88, "GPDMAEXTPG2"),
    (0xd89, "GPDMAEXTPG3"),
    (0xd8a, "GPDMAEXTPG5"),
    (0xd8b, "GPDMAEXTPG6"),
    (0xd8c, "GPDMAEXTPG7"),
    (0xd90, "GPDMAEXTTC3"),
    (0xd91, "GPDMAEXTTC5"),
    (0xd92, "GPDMAEXTTC6"),
    (0xd93, "GPDMAEXTTC7"),
    (0xd98, "GPDMABCCTL"),
    (0xd99, "GPDMABCSTA"),
    (0xd9a, "GPDMABSINTENB"),
    (0xd9b, "GPDMABCVAL"),
    (0xda0, "GPDMANXTADDL3"),
    (0xda2, "GPDMANXTADDH3"),
    (0xda4, "GPDMANXTADDL5"),
    (0xda6, "GPDMANXTADDH5"),
    (0xda8, "GPDMANXTADDL6"),
    (0xdaa, "GPDMANXTADDH6"),
    (0xdac, "GPDMANXTADDL7"),
    (0xdae, "GPDMANXTADDH7"),
    (0xdb0, "GPDMANXTTCL3"),
    (0xdb2, "GPDMANXTTCH3"),
    (0xdb4, "GPDMANXTTCL5"),
    (0xdb6, "GPDMANXTTCH5"),
    (0xdb8, "GPDMANXTTCL6"),
    (0xdba, "GPDMANXTTCH6"),
    (0xdbc, "GPDMANXTTCL7"),
    (0xdbe, "GPDMANXTTCH7"),
];

/// Each MMCR register as (address, `MMCR_<mnemonic>` name).
pub fn mmcr_labels() -> impl Iterator<Item = (u32, String)> {
    MMCR_REGS
        .iter()
        .map(|&(off, name)| (MMCR_BASE + off, format!("MMCR_{name}")))
}

/// True if `va` is inside the MMCR.
pub fn in_mmcr(va: u32) -> bool {
    va.wrapping_sub(MMCR_BASE) < MMCR_SIZE
}

/// True if `va` is the address of an MMCR register.
pub fn is_mmcr_reg(va: u32) -> bool {
    va.checked_sub(MMCR_BASE)
        .is_some_and(|off| MMCR_REGS.binary_search_by_key(&off, |&(o, _)| o).is_ok())
}

#[cfg(test)]
mod tests {
    use super::{MMCR_REGS, MMCR_SIZE};

    #[test]
    fn sorted_and_inside() {
        assert!(MMCR_REGS.is_sorted_by(|a, b| a.0 < b.0));
        assert!(MMCR_REGS.iter().all(|&(off, _)| off < MMCR_SIZE));
    }
}
