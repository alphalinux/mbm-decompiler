// SPDX-License-Identifier: GPL-3.0-or-later
//! Output generation: firmware.nasm, firmware.lds, Makefile.

use iced_x86::Instruction;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as FmtWrite;
use std::ops::Bound;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use anyhow::{Context, Result};

use crate::annotations::Annotations;
use crate::constants::Constants;
use crate::discover::{CodeMap, is_emu387_entry, nop_jmp_len, padding_nop_len};
use crate::firmware::{
    Firmware, cstring_len, is_db_text_byte, read_dwords, read_u32_le, text_run_len,
};
use crate::format::{SymbolMap, escape_for_nasm, format_instruction, label_for_va, sanitize_sym};
use crate::vxworks::{
    SMV_ENTRY_LEN, SYM_TYPE_BSS, SYM_TYPE_DATA, SYM_TYPE_TEXT, SYMTAB_ENTRY_LEN, SymbolTable,
};
use crate::x86::{
    find_absolute_mem_ref, find_va_immediate, get_branch_target, insn_bits, is_branch, is_call,
    nasm_re_encodes_identically,
};

/// The bytes of the STUB_FUNC macro: push ebp / mov ebp,esp /
/// mov esp,ebp / pop ebp / ret.
const STUB_FUNC_BYTES: &[u8] = &[0x55, 0x89, 0xe5, 0x89, 0xec, 0x5d, 0xc3];

/// Fixed head of firmware.nasm: the file comment and the table macros.
const PRELUDE: &str = include_str!("prelude.nasm");

pub struct OutputContext<'a> {
    pub fw: &'a Firmware,
    pub symtab: &'a SymbolTable,
    /// End of `.text`, where indirect jump and call tables end.
    pub text_end_va: u32,
    /// The discovered instructions.
    pub code: &'a CodeMap,
    pub annotations: &'a Annotations,
    pub auto_labels: &'a HashSet<u32>,
    /// VAs discovered by discover_uncovered_code that have no inbound reference
    /// (no symbol, no data pointer, no direct branch). Labels for these get a
    /// `; dead` suffix so check_classification.py can distinguish intentional
    /// unreachable entries from real dead-label bugs.
    pub dead_entries: &'a HashSet<u32>,
    /// When true, omit NASM encoding hints and prefixes (strict, nosplit,
    /// byte/dword 0+, a32, o16, MOV_*_ABS) and emit instructions as text
    /// rather than raw bytes, except those with a label inside. Output is
    /// more readable but not bit-identical on reassembly.
    pub loose: bool,
}

/// The label sets of a context that has none yet.
static NO_LABELS: LazyLock<HashSet<u32>> = LazyLock::new(HashSet::new);

impl<'a> OutputContext<'a> {
    /// A context with no auto-labels or dead entries.
    pub fn new(
        fw: &'a Firmware,
        symtab: &'a SymbolTable,
        text_end_va: u32,
        code: &'a CodeMap,
        annotations: &'a Annotations,
        loose: bool,
    ) -> Self {
        Self {
            fw,
            symtab,
            text_end_va,
            code,
            annotations,
            auto_labels: &NO_LABELS,
            dead_entries: &NO_LABELS,
            loose,
        }
    }

    /// The names this context gives to VAs, its auto-labels included.
    pub fn symbol_map(&self) -> SymbolMap<'a> {
        SymbolMap {
            by_va: &self.symtab.symbols,
            labels: &self.annotations.labels,
            auto_labels: self.auto_labels,
            name_strings: &self.symtab.name_strings,
            plain_name_strings: &self.symtab.plain_name_strings,
        }
    }

    /// This context without auto-labels or dead entries.
    pub fn without_labels(&self) -> Self {
        Self {
            auto_labels: &NO_LABELS,
            dead_entries: &NO_LABELS,
            ..*self
        }
    }

    /// The assembler name of the symbol `raw_name` at `va`: its
    /// annotated name if it has one, made safe for NASM.
    fn sym_name(&self, va: u32, raw_name: &str) -> String {
        sanitize_sym(self.annotations.function_name(va, raw_name))
    }

    /// This context with `auto_labels`.
    pub fn with_auto_labels(&self, auto_labels: &'a HashSet<u32>) -> Self {
        Self {
            auto_labels,
            ..*self
        }
    }

    /// This context with `auto_labels` and `dead_entries`.
    pub fn with_labels(
        &self,
        auto_labels: &'a HashSet<u32>,
        dead_entries: &'a HashSet<u32>,
    ) -> Self {
        Self {
            dead_entries,
            ..self.with_auto_labels(auto_labels)
        }
    }
}

/// Generate all output files into `out_dir`. `firmware` is the image that
/// was decompiled, the default for `make check` to compare against.
pub fn generate_output(
    asm_string: &str,
    out_dir: &Path,
    firmware: &Path,
    base_va: u32,
) -> Result<()> {
    std::fs::create_dir_all(out_dir).context("create output dir")?;

    let asm_path = out_dir.join("firmware.nasm");
    let lds_path = out_dir.join("firmware.lds");
    let mk_path = out_dir.join("Makefile");

    std::fs::write(&asm_path, asm_string)
        .with_context(|| format!("Writing {}", asm_path.display()))?;
    write_lds(&lds_path, base_va)?;
    write_makefile(&mk_path, firmware)?;

    println!("Generated: {}", asm_path.display());
    println!("Generated: {}", lds_path.display());
    println!("Generated: {}", mk_path.display());

    Ok(())
}

// Linker script and Makefile

fn write_lds(path: &Path, base_va: u32) -> Result<()> {
    let lds = format!(
        r#"/* firmware.lds: generated by mbm-decompiler */
OUTPUT_FORMAT("elf32-i386")
OUTPUT_ARCH(i386)

SECTIONS {{
    . = {base_va:#010x};
    .text : {{
        *(.text)
    }}
}}
"#
    );
    std::fs::write(path, lds).with_context(|| format!("Writing {}", path.display()))
}

/// `target` as seen from the directory `base`. Falls back to `target` as
/// given when either path does not resolve, as add_header.py does not once
/// the source tree moves, and to the absolute path when the two share
/// nothing but the root.
fn path_from(base: &Path, target: &Path) -> PathBuf {
    let (Ok(base), Ok(abs)) = (base.canonicalize(), target.canonicalize()) else {
        return target.to_path_buf();
    };
    let common = base
        .components()
        .zip(abs.components())
        .take_while(|(a, b)| a == b)
        .count();
    if common <= 1 {
        return abs;
    }
    let ups = base.components().count() - common;
    let mut rel: PathBuf = std::iter::repeat_n(Component::ParentDir, ups).collect();
    rel.extend(abs.components().skip(common));
    rel
}

fn write_makefile(path: &Path, firmware: &Path) -> Result<()> {
    let out_dir = path.parent().context("Makefile path has no directory")?;
    let tools = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/add_header.py");
    let tools_path = path_from(out_dir, &tools);
    let tools_path = tools_path.display();
    let firmware_path = path_from(out_dir, firmware);
    let firmware_path = firmware_path.display();

    let mk = format!(
        r#"# Makefile: generated by mbm-decompiler
# Usage:
#   make                assemble and link firmware_content.bin
#   make check          verify firmware.bin is bit-identical to original
#   make firmware.bin   assemble firmware.nasm into a flashable image
#   make clean          remove generated build artifacts

NASM     := nasm
LD       := ld
OBJCOPY  := objcopy
PYTHON   := python3

FIRMWARE_ORIG ?= {firmware_path}

firmware_content.bin: firmware.o firmware.lds
	$(LD) -m elf_i386 -T firmware.lds -o firmware.elf firmware.o
	$(OBJCOPY) -O binary --only-section=.text firmware.elf $@
	@echo "Content: $$(stat -c%s $@) bytes"

# The listing is for tools/check_classification.py. The grouped target
# (`&:`) needs GNU make 4.3 or later.
firmware.o firmware.lst &: firmware.nasm
	$(NASM) -f elf32 -l firmware.lst -o firmware.o $<

firmware.bin: firmware_content.bin
	$(PYTHON) {tools_path} $(FIRMWARE_ORIG) firmware_content.bin $@

check: firmware.bin
	@if cmp -s firmware.bin $(FIRMWARE_ORIG); then \
		echo "PASS: bit-identical to $(FIRMWARE_ORIG)"; \
	else \
		echo "FAIL: differs from $(FIRMWARE_ORIG)"; \
		cmp firmware.bin $(FIRMWARE_ORIG) | head -5; \
		exit 1; \
	fi

clean:
	rm -f firmware.o firmware.lst firmware.elf firmware_content.bin firmware.bin firmware.nasm.orig firmware.nasm.rej

.PHONY: check clean
"#
    );
    std::fs::write(path, mk).with_context(|| format!("Writing {}", path.display()))
}

// Assembly

/// Length of the run of `content[off]` bytes starting at `off`, stopping
/// before an offset that starts an instruction, carries a label or an
/// annotation comment, starts a VXSYM entry, or satisfies `stop`.
fn byte_run_len(
    ctx: &OutputContext,
    sym_map: &SymbolMap,
    off: usize,
    stop: impl Fn(usize) -> bool,
) -> usize {
    let content = &ctx.fw.content;
    let byte = content[off];
    1 + (off + 1..content.len())
        .take_while(|&next| {
            content[next] == byte
                && !ctx.code.insns.contains_key(&next)
                && !sym_map.is_known_va(ctx.fw.offset_to_va(next))
                && ctx.annotations.comment(ctx.fw.offset_to_va(next)).is_none()
                && !ctx.symtab.entries.contains_key(&next)
                && !stop(next)
        })
        .count()
}

/// A `db` directive listing `bytes` in hex, without the leading tab or
/// the newline.
fn db_line(bytes: &[u8]) -> String {
    let hex: Vec<String> = bytes.iter().map(|b| format!("{b:#04x}")).collect();
    format!("db\t{}", hex.join(", "))
}

/// `vals` as comma-separated zero-padded hex dwords.
fn hex_list(vals: &[u32]) -> String {
    let hex: Vec<String> = vals.iter().map(|v| format!("{v:#010x}")).collect();
    hex.join(", ")
}

/// The name in a fixed-size, NUL-padded name field: the bytes before the
/// first NUL, if each satisfies `name_byte` and only NULs follow.
fn padded_name(field: &[u8], name_byte: impl Fn(u8) -> bool) -> Option<&[u8]> {
    let nul = field.iter().position(|&b| b == 0)?;
    let (name, pad) = field.split_at(nul);
    (name.iter().all(|&b| name_byte(b)) && pad.iter().all(|&b| b == 0)).then_some(name)
}

/// True for printable ASCII, space included.
fn is_printable(b: u8) -> bool {
    matches!(b, 0x20..=0x7e)
}

/// A fixed-width data row: the macro line and the bytes it covers.
struct DataRow {
    /// The macro line, without its leading tab.
    text: String,
    len: usize,
    kind: Row,
}

impl DataRow {
    fn new(len: usize, text: String) -> Self {
        Self {
            text,
            len,
            kind: Row::Other,
        }
    }

    fn kind(self, kind: Row) -> Self {
        Self { kind, ..self }
    }
}

/// The data offset build_asm_string is at, with what the row recognizers
/// need to know about it.
struct RowSite<'s> {
    ctx: &'s OutputContext<'s>,
    sym_map: &'s SymbolMap<'s>,
    tables: &'s DataTables<'s>,
    off: usize,
    va: u32,
    /// The symbol the offset lies in.
    sym: EnclosingSym<'s>,
    prev_row: Row,
}

/// The VxWorks symbol a data offset lies in.
#[derive(Clone, Copy, Default)]
struct EnclosingSym<'a> {
    /// Raw VxWorks name.
    name: &'a str,
    va: u32,
    /// A vc_table_* symbol with a row of four 0xffffffff dwords. Keeps uniform padding
    /// blocks from being read as VC_ENTRY rows.
    vc_sentinel: bool,
}

impl<'a> EnclosingSym<'a> {
    fn new(ctx: &OutputContext, va: u32, name: &'a str) -> Self {
        let vc_sentinel = name.starts_with("vc_table") && has_vc_sentinel(ctx, va);
        Self {
            name,
            va,
            vc_sentinel,
        }
    }
}

/// The lookups build_asm_string makes once for the row recognizers.
struct DataTables<'a> {
    /// Each symbol's VA by its raw name.
    name_to_va: HashMap<&'a str, u32>,
    /// The targets of `fld qword` and `fld dword`.
    fpu_f64: HashSet<u32>,
    fpu_f32: HashSet<u32>,
}

impl RowSite<'_> {
    /// `n` bytes fit at `off` with no label inside them.
    fn fits_any(&self, n: usize) -> bool {
        self.off + n <= self.ctx.fw.content.len()
            && self.sym_map.first_label_inside(self.va, n).is_none()
    }

    /// A dword-aligned row of `n` bytes fits at `off` with no label inside.
    fn fits(&self, n: usize) -> bool {
        self.off.is_multiple_of(4) && self.fits_any(n)
    }

    /// `fits`, but allowing auto labels inside, which Emitter::row defines
    /// with equs.
    fn fits_named(&self, n: usize) -> bool {
        self.off.is_multiple_of(4)
            && self.off + n <= self.ctx.fw.content.len()
            && !self.sym_map.has_named_label_inside(self.va, n)
    }

    /// The `N` dwords at `off`, if they fit as a row by `fits_named`.
    fn named_dwords<const N: usize>(&self) -> Option<[u32; N]> {
        self.fits_named(4 * N).then(|| self.dwords())
    }

    fn dwords<const N: usize>(&self) -> [u32; N] {
        read_dwords(&self.ctx.fw.content, self.off)
    }

    fn is_va(&self, v: u32) -> bool {
        self.ctx.fw.contains_va(v)
    }

    fn name(&self, v: u32) -> String {
        self.sym_map.name_or_hex(v)
    }

    /// The SMV or VXSYM record that the symbol table parser found at `off`.
    fn symtab_row(&self) -> Option<DataRow> {
        let symtab = self.ctx.symtab;
        if let Some(e) = symtab.smv_entries.get(&self.off)
            && self.fits_any(SMV_ENTRY_LEN)
        {
            let (name_ptr, getter) = (self.name(e.name_ptr), self.name(e.getter));
            let (validator, setter) = (self.name(e.validator), self.name(e.setter));
            let init = self.sym_map.name_or_zero(e.initializer);
            let type_flags = e.type_flags;
            return Some(DataRow::new(
                SMV_ENTRY_LEN,
                format!(
                    "SMV\t{name_ptr}, {getter}, {type_flags:#010x}, {validator}, {setter}, {init}"
                ),
            ));
        }
        if let Some(e) = symtab.entries.get(&self.off)
            && self.fits_any(SYMTAB_ENTRY_LEN)
        {
            // The type byte sits in bits 23:16 of the entry's last word.
            const TEXT: u32 = (SYM_TYPE_TEXT as u32) << 16;
            const DATA: u32 = (SYM_TYPE_DATA as u32) << 16;
            const BSS: u32 = (SYM_TYPE_BSS as u32) << 16;
            let type_arg = match e.type_word {
                TEXT => "VXSYM_TEXT".to_string(),
                DATA => "VXSYM_DATA".to_string(),
                BSS => "VXSYM_BSS".to_string(),
                other => format!("{other:#010x}"),
            };
            let (name_ptr, value) = (self.name(e.name_ptr), self.name(e.value));
            return Some(DataRow::new(
                SYMTAB_ENTRY_LEN,
                format!("VXSYM\t{name_ptr}, {value}, {type_arg}"),
            ));
        }
        None
    }

    /// The data row at `off`: the first recognizer that matches, in order,
    /// or else a `dd` or `db`.
    fn row(&self) -> DataRow {
        self.symtab_row()
            .or_else(|| self.struct_row())
            .or_else(|| self.name_string())
            .or_else(|| self.size_expr())
            .or_else(|| self.c_string())
            .or_else(|| self.table_row())
            .or_else(|| self.misaligned_pointer())
            .or_else(|| self.padding())
            .or_else(|| self.sentinel())
            .or_else(|| self.fpu_constant())
            .or_else(|| self.ext80())
            .or_else(|| self.zero_run())
            .unwrap_or_else(|| self.dd_or_db())
    }

    /// A row of a C struct array that the symbol `sym.name` names, ahead of
    /// the string and table recognizers, which would split it.
    fn struct_row(&self) -> Option<DataRow> {
        match self.sym.name {
            "hwElanRegs" | "hwElanRegs2" => self.elan_reg(),
            "sysPhysMemDesc" => self.phys_mem_desc(),
            "sysCpu" if self.va == self.sym.va && self.fits(4) => {
                let [cpu]: [u32; 1] = self.dwords();
                Some(DataRow::new(4, format!("dd\t{cpu:#010x}")))
            }
            _ => None,
        }
    }

    /// ELAN_REG: 3-dword row of the hwElanRegs MMCR init tables {mmcr_addr,
    /// width, value}, with a width of 1, 2 or 4 bytes, and ELAN_REG_END,
    /// the all-zero terminator.
    fn elan_reg(&self) -> Option<DataRow> {
        if !self.fits(12) {
            return None;
        }
        let [addr, width, value]: [u32; 3] = self.dwords();
        if [addr, width, value] == [0; 3] {
            return Some(DataRow::new(12, "ELAN_REG_END".to_string()));
        }
        let in_mmcr = crate::mmcr::in_mmcr(addr);
        (in_mmcr && matches!(width, 1 | 2 | 4)).then(|| {
            let digits = 2 * width as usize;
            let text = format!(
                "ELAN_REG\t{}, {width}, {value:#0w$x}",
                self.name(addr),
                w = digits + 2
            );
            DataRow::new(12, text)
        })
    }

    /// PHYS_MEM_DESC: 5-dword VxWorks PHYS_MEM_DESC row {virtualAddr,
    /// physicalAddr, len, initialStateMask, initialState}, and
    /// PHYS_MEM_DESC_DUMMY, an unused all-ones slot. The addresses are
    /// physical memory, not firmware VAs, so they stay numeric.
    fn phys_mem_desc(&self) -> Option<DataRow> {
        let d: [u32; 5] = self.named_dwords()?;
        if d == [u32::MAX; 5] {
            return Some(DataRow::new(20, "PHYS_MEM_DESC_DUMMY".to_string()));
        }
        let args = hex_list(&d);
        Some(DataRow::new(20, format!("PHYS_MEM_DESC\t{args}")))
    }

    /// A `_identifier\0` symbol name, or a plain `identifier\0` referenced
    /// by an SMV entry. Not when a label falls inside the string: those
    /// bytes need their own lines.
    fn name_string(&self) -> Option<DataRow> {
        let symtab = self.ctx.symtab;
        let name = (symtab.name_strings.get(&self.va).map(|n| format!("_{n}")))
            .or_else(|| symtab.plain_name_strings.get(&self.va).cloned())?;
        let n = name.len() + 1; // name + NUL
        self.fits_any(n)
            .then(|| DataRow::new(n, format!("db\t\"{name}\", 0")))
    }

    /// Table-size expression: when this is the first dword of a symbol
    /// whose name is <base>Size / <base>Cnt / <base>Count / <base>Len /
    /// <base>Length / <base>Num, <base> precedes it, and the value divides
    /// (this_va - base_va) into a byte count or a power-of-two row size of
    /// at least 4, a NASM expression instead of a raw literal so the size
    /// stays live.
    fn size_expr(&self) -> Option<DataRow> {
        if self.va != self.sym.va || !self.fits(4) {
            return None;
        }
        let [word]: [u32; 1] = self.dwords();
        let expr = ["Size", "Cnt", "Count", "Len", "Length", "Num"]
            .iter()
            .find_map(|&suffix| {
                let base = self.sym.name.strip_suffix(suffix)?;
                let &base_va = self.tables.name_to_va.get(base)?;
                let diff = self.va.checked_sub(base_va).filter(|&d| d != 0)?;
                let div = diff.checked_div(word)?;
                if diff % word == 0 && (div == 1 || div >= 4 && div.is_power_of_two()) {
                    // Name the labels as emitted, not the raw VxWorks
                    // names, which an annotation or sanitize_sym may
                    // have changed.
                    let label = |va, raw| self.ctx.sym_name(va, raw);
                    let this = label(self.sym.va, self.sym.name);
                    let base = label(base_va, base);
                    Some(if div == 1 {
                        format!("({this} - {base})")
                    } else {
                        format!("({this} - {base}) / {div}")
                    })
                } else {
                    None
                }
            })?;
        Some(DataRow::new(4, format!("dd\t{expr}")))
    }

    /// C string at `off`: a printable run and its NUL, at least 1 byte long
    /// at a labeled VA, 2 right after a NUL, otherwise 4. Also a bare
    /// printable run of 12 or more bytes.
    fn c_string(&self) -> Option<DataRow> {
        let (ctx, sym_map, off, va) = (self.ctx, self.sym_map, self.off, self.va);
        let content = &ctx.fw.content;
        // Suppress C-string detection when the 4 bytes at this aligned offset
        // form a valid firmware VA; those are function/data pointers, not strings.
        // Only applies when the VA is actually labeled; unlabeled VA-shaped values
        // (e.g. instruction-interior targets suppressed by collect_data_pointer_targets)
        // are not real pointers and should not block cstring emission.
        let looks_like_ptr = self.fits(4) && {
            let [w]: [u32; 1] = self.dwords();
            ctx.fw.contains_va(w)
                && (sym_map.auto_labels.contains(&w) || ctx.symtab.symbols.contains_key(&w))
        };
        // Struct-table symbols use fixed-width macro rows; bytes that look
        // like short strings are field values, not embedded string literals.
        let in_struct_table = off.is_multiple_of(4)
            && matches!(
                self.sym.name,
                "dumppkt_group_dispatch_tbl" | "dbElementLkup" | "PcoCmdTbl" | "ocp_initialized"
            );
        if looks_like_ptr || in_struct_table {
            return None;
        }
        // A VA with a VxWorks symbol, auto label, or annotation label is
        // high-confidence: a short printable+NUL run there is a string
        // (e.g. facility tags FAC_SMG="SMG", FAC_PMUS="SRV", or a bare "\n"
        // printf fragment), so allow a single char.
        let va_is_labeled = sym_map.auto_labels.contains(&va)
            || ctx.annotations.labels.contains_key(&va)
            || ctx.symtab.symbols.contains_key(&va);
        // In a null-terminated string pool the byte immediately before the
        // current offset is 0x00 (end of a prior string), so short entries
        // like "%d" are unambiguously strings, not data coincidences.
        let prev_is_nul = off > 0 && content[off - 1] == 0x00;
        let min_str_len = if va_is_labeled {
            1
        } else if prev_is_nul {
            2
        } else {
            4
        };
        let db = |n: usize| format!("db\t{}", escape_for_nasm(&content[off..off + n]));
        if let Some(str_total_len) = cstring_len(content, off, min_str_len, is_db_text_byte) {
            // Split the string at the first label inside it, without a NUL
            // terminator before the label.
            return Some(match sym_map.first_label_inside(va, str_total_len) {
                Some(k) => DataRow::new(k, db(k)),
                None => DataRow::new(str_total_len, format!("{}, 0", db(str_total_len - 1))),
            });
        }
        // Non-NUL-terminated string: emit as a bare db string when the
        // printable run is long enough to be unambiguously a string.
        // Minimum 12 chars to keep false-positive risk low.
        let str_len = text_run_len(content, off, is_db_text_byte);
        (str_len >= 12).then(|| {
            let emit_len = sym_map.first_label_inside(va, str_len).unwrap_or(str_len);
            DataRow::new(emit_len, db(emit_len))
        })
    }

    /// The first fixed-width table row recognized at `off`, tried in order.
    fn table_row(&self) -> Option<DataRow> {
        self.vc_entry()
            .or_else(|| self.emu387_entry())
            .or_else(|| self.ctype_entry())
            .or_else(|| self.ppp_entry())
            .or_else(|| self.cmd_entry())
            .or_else(|| self.cmd_group())
            .or_else(|| self.sdr_entry())
            .or_else(|| self.lm80_entry())
            .or_else(|| self.named_table_row())
    }

    /// VC_ENTRY: 4-dword row of a vc_table_N structure. Each dword is a
    /// small value (< 0x1000) or the row terminator (0xffffffff). Only
    /// inside vc_table_* symbols with a sentinel row, to avoid false
    /// positives.
    fn vc_entry(&self) -> Option<DataRow> {
        let insns = &self.ctx.code.insns;
        if !self.sym.vc_sentinel
            || !self.fits(16)
            || [4, 8, 12]
                .iter()
                .any(|k| insns.contains_key(&(self.off + k)))
        {
            return None;
        }
        let d: [u32; 4] = self.dwords();
        d.iter().all(|&w| w == 0xffff_ffff || w < 0x1000).then(|| {
            let args = d.map(|w| (w as i32).to_string()).join(", ");
            DataRow::new(16, format!("VC_ENTRY\t{args}"))
        })
    }

    /// EMU387_ENTRY: 4-dword row of the emu387 instruction emulator
    /// dispatch table.
    fn emu387_entry(&self) -> Option<DataRow> {
        if !self.fits_named(16) || !is_emu387_entry(self.ctx.fw, self.off) {
            return None;
        }
        let d: [u32; 4] = self.dwords();
        let text = format!(
            "EMU387_ENTRY\t{}, {:#010x}, {:#010x}, {:#010x}",
            self.name(d[0]),
            d[1],
            d[2],
            d[3]
        );
        Some(DataRow::new(16, text).kind(Row::Emu387))
    }

    /// CTYPE_ENTRY: 3-dword row of the __ctype parameter-type dispatch
    /// table, {descriptor_ptr, type_id, proc_func}: d[0] is a firmware VA,
    /// d[2] a named proc_* handler.
    fn ctype_entry(&self) -> Option<DataRow> {
        if !self.fits(12) {
            return None;
        }
        let d: [u32; 3] = self.dwords();
        let proc_name = self.sym_map.name_for(d[2]);
        let proc_name = proc_name.filter(|n| n.starts_with("proc_"))?;
        (self.is_va(d[0]) && self.is_va(d[2])).then(|| {
            let text = format!(
                "CTYPE_ENTRY\t{}, {:#010x}, {proc_name}",
                self.name(d[0]),
                d[1]
            );
            DataRow::new(12, text)
        })
    }

    /// PPP_ENTRY: 6-dword struct protent row {protocol_id, init, input,
    /// protrej, printpkt, name_ptr}: 0 < protocol_id < 0x10000, four named
    /// handlers, and a name string VA.
    fn ppp_entry(&self) -> Option<DataRow> {
        let d: [u32; 6] = self.named_dwords()?;
        let symbols = &self.ctx.symtab.symbols;
        let is_ppp_entry = d[0] > 0
            && d[0] < 0x10000
            && d[1..5].iter().all(|v| symbols.contains_key(v))
            && self.is_va(d[5]);
        is_ppp_entry.then(|| {
            let funcs: Vec<String> = d[1..5].iter().map(|&v| self.name(v)).collect();
            let text = format!(
                "PPP_ENTRY\t{:#010x}, {}, {}",
                d[0],
                funcs.join(", "),
                self.name(d[5])
            );
            DataRow::new(24, text)
        })
    }

    /// CMD_ENTRY: 6-dword CLI command table row {name_ptr, access_flags,
    /// cmd, usg, help, extra}, with cmd_*, usg_* and help_* names.
    fn cmd_entry(&self) -> Option<DataRow> {
        if !self.fits(24) {
            return None;
        }
        let d: [u32; 6] = self.dwords();
        let named =
            |v: u32, prefix: &str| self.sym_map.name_for(v).filter(|n| n.starts_with(prefix));
        let cmd = named(d[2], "cmd_")?;
        let usg = named(d[3], "usg_")?;
        let help = named(d[4], "help_")?;
        self.is_va(d[0]).then(|| {
            let text = format!(
                "CMD_ENTRY\t{}, {:#010x}, {cmd}, {usg}, {help}, {:#010x}",
                self.name(d[0]),
                d[1],
                d[5]
            );
            DataRow::new(24, text).kind(Row::Cmd)
        })
    }

    /// CMD_GROUP: 6-dword CLI command group table row {name_ptr, flags,
    /// usg, subtable_ptr, d4, d5}: a usg_* name and a pointer to a
    /// CMD_ENTRY subtable.
    fn cmd_group(&self) -> Option<DataRow> {
        if !self.fits(24) {
            return None;
        }
        let d: [u32; 6] = self.dwords();
        let usg = self
            .sym_map
            .name_for(d[2])
            .filter(|n| n.starts_with("usg_"))?;
        (self.is_va(d[0]) && self.is_va(d[3])).then(|| {
            let text = format!(
                "CMD_GROUP\t{}, {:#010x}, {usg}, {}, {:#010x}, {:#010x}",
                self.name(d[0]),
                d[1],
                self.name(d[3]),
                d[4],
                d[5]
            );
            DataRow::new(24, text).kind(Row::Cmd)
        })
    }

    /// VTABLE_ENTRY: 2-dword C++ virtual function table slot {vbase_offset,
    /// func}: d[1] is a named function and d[0] a small offset (< 0x10000),
    /// covering both zero and non-zero vbase adjustments of
    /// multiple-inheritance vtables.
    fn vtable_entry(&self) -> Option<DataRow> {
        if !self.fits(8) {
            return None;
        }
        let [d0, d1]: [u32; 2] = self.dwords();
        let func = self.sym_map.name_for(d1).filter(|_| d0 < 0x10000)?;
        Some(DataRow::new(8, format!("VTABLE_ENTRY\t{d0:#010x}, {func}")))
    }

    /// FRU_ENTRY: 2-dword FRU descriptor table row {name_ptr, fru_code},
    /// and FRU_SENTINEL: the {0, code} terminator after the last one, with
    /// 0 < code < 0x10000.
    fn fru_row(&self) -> Option<DataRow> {
        if !self.fits(8) {
            return None;
        }
        let [d0, d1]: [u32; 2] = self.dwords();
        if self.prev_row == Row::Fru && d0 == 0 && d1 > 0 && d1 < 0x10000 {
            return Some(DataRow::new(8, format!("FRU_SENTINEL\t{d1:#010x}")));
        }
        (self.is_va(d0) && d1 < 0x10000).then(|| {
            let text = format!("FRU_ENTRY\t{}, {d1:#010x}", self.name(d0));
            DataRow::new(8, text).kind(Row::Fru)
        })
    }

    /// PMUS_ENTRY: 3-dword pmus command table row {command_code, handler,
    /// reserved}: a large command code, a named handler, and 0.
    fn pmus_entry(&self) -> Option<DataRow> {
        let d: [u32; 3] = self.named_dwords()?;
        let symbols = &self.ctx.symtab.symbols;
        (d[0] > 0x10000 && symbols.contains_key(&d[1]) && d[2] == 0).then(|| {
            let text = format!("PMUS_ENTRY\t{:#010x}, {}", d[0], self.name(d[1]));
            DataRow::new(12, text)
        })
    }

    /// SDR_ENTRY / SDR_ENTRY_RAW: 32-byte Sdrr record of a known type, with
    /// a printable name (SDR_ENTRY) or a raw dword and 12 zero bytes
    /// (SDR_ENTRY_RAW).
    fn sdr_entry(&self) -> Option<DataRow> {
        if !self.fits_named(32) {
            return None;
        }
        let [magic, d1, d2, d3]: [u32; 4] = self.dwords();
        if !matches!(magic, 0x1101_5aa5 | 0x1201_5aa5 | 0xc001_5aa5) {
            return None;
        }
        let name_field = &self.ctx.fw.content[self.off + 16..self.off + 32];
        let head = format!("{magic:#010x}, {d1:#010x}, {d2:#010x}, {d3:#010x}");
        let text = if let Some(name) = padded_name(name_field, is_printable) {
            format!("SDR_ENTRY\t{head}, {}", escape_for_nasm(name))
        } else if name_field[4..].iter().all(|&b| b == 0) {
            let val = read_u32_le(name_field, 0);
            format!("SDR_ENTRY_RAW\t{head}, {val:#010x}")
        } else {
            return None;
        };
        Some(DataRow::new(32, text))
    }

    /// LM80_ENTRY: 64-byte Sdrr full-sensor record (magic 0x01015aa5):
    /// the magic, 11 dwords, and a 16-byte NUL-padded name.
    fn lm80_entry(&self) -> Option<DataRow> {
        if !self.fits_named(64) || self.dwords::<1>() != [0x0101_5aa5] {
            return None;
        }
        let content = &self.ctx.fw.content;
        let name = padded_name(&content[self.off + 48..self.off + 64], is_printable)?;
        let dwords: [u32; 11] = read_dwords(content, self.off + 4);
        let args = hex_list(&dwords);
        let name = escape_for_nasm(name);
        Some(DataRow::new(64, format!("LM80_ENTRY\t{args}, {name}")))
    }

    /// The row at `off` of the table that `sym.name` identifies, if it has
    /// one and the bytes at `off` form a row of it.
    fn named_table_row(&self) -> Option<DataRow> {
        match self.sym.name {
            s if s.starts_with("_vt$") => self.vtable_entry(),
            s if s.starts_with("FRUS_") => self.fru_row(),
            "pmuscmdtbl" => self.pmus_entry(),
            "flDirLayout" => self.fl_dir_entry(),
            "diagtbl" => self.diag_entry(),
            "dumppkt_group_dispatch_tbl" => self.dispatch_entry(),
            "dbElementLkup" => self.dbelement_entry(),
            "PcoCmdTbl" => self.pco_cmd_entry(),
            "ocp_initialized" => self.ocp_entry(),
            "statTbl" => self.stat_entry(),
            // The last global before the static tables of the flash driver.
            "sysCpuId" => self.mvflash_cmd(),
            "mbm_table" | "blank_table" => self.mbm_entry(),
            "diag_param_labels" => self.diag_param(),
            _ => None,
        }
    }

    /// FL_DIR_ENTRY: 32-byte flash partition descriptor.
    /// Layout: dd base_offset; 20B null-padded name; dd type; dd size_mask.
    fn fl_dir_entry(&self) -> Option<DataRow> {
        let d: [u32; 8] = self.named_dwords()?;
        let name_field = &self.ctx.fw.content[self.off + 4..self.off + 24];
        let fl_name =
            padded_name(name_field, |b| b.is_ascii_graphic()).filter(|n| !n.is_empty())?;
        let fl_name = escape_for_nasm(fl_name);
        let text = format!("FL_DIR_ENTRY\t{}, {fl_name}", hex_list(&[d[0], d[6], d[7]]));
        Some(DataRow::new(32, text))
    }

    /// DIAG_ENTRY: 5-dword diagnostic table row {group, id, func, period, enabled}.
    fn diag_entry(&self) -> Option<DataRow> {
        let d: [u32; 5] = self.named_dwords()?;
        (self.is_va(d[2]) && d[0] < 0x10000 && d[1] < 0x10000 && d[4] <= 1).then(|| {
            let text = format!(
                "DIAG_ENTRY\t{}, {}, {}",
                hex_list(&d[..2]),
                self.name(d[2]),
                hex_list(&d[3..])
            );
            DataRow::new(20, text).kind(Row::Diag)
        })
    }

    /// DISPATCH_ENTRY: 2-dword dispatch row {group_id, handler}.
    fn dispatch_entry(&self) -> Option<DataRow> {
        let d: [u32; 2] = self.named_dwords()?;
        (d[0] < 0x100 && self.is_va(d[1])).then(|| {
            let text = format!("DISPATCH_ENTRY\t{:#010x}, {}", d[0], self.name(d[1]));
            DataRow::new(8, text)
        })
    }

    /// DBELEMENT_ENTRY: 5-dword element lookup row {id, f2, f3, f4, handler}.
    fn dbelement_entry(&self) -> Option<DataRow> {
        let d: [u32; 5] = self.named_dwords()?;
        let is_entry = d[0] <= 0x20 && d[1] <= 4 && d[2] <= 1 && d[3] <= 2;
        (is_entry && self.is_va(d[4])).then(|| {
            let text = format!(
                "DBELEMENT_ENTRY\t{}, {}",
                hex_list(&d[..4]),
                self.name(d[4])
            );
            DataRow::new(20, text)
        })
    }

    /// PCO_CMD_ENTRY / PCO_CMD_SENTINEL: 3-dword PCO command table row or
    /// terminator.
    fn pco_cmd_entry(&self) -> Option<DataRow> {
        let d: [u32; 3] = self.named_dwords()?;
        if d == [0; 3] {
            return Some(DataRow::new(12, "PCO_CMD_SENTINEL".to_string()));
        }
        (d[0] > 0x10000 && self.is_va(d[1]) && d[2] == 0).then(|| {
            let text = format!("PCO_CMD_ENTRY\t{:#010x}, {}", d[0], self.name(d[1]));
            DataRow::new(12, text)
        })
    }

    /// OCP_ENTRY: 3-dword OCP type dispatch row {type_code, 0, handler}.
    fn ocp_entry(&self) -> Option<DataRow> {
        let d: [u32; 3] = self.named_dwords()?;
        (d[0] >> 24 == 0x02 && d[1] == 0 && self.is_va(d[2])).then(|| {
            let text = format!("OCP_ENTRY\t{:#010x}, {}", d[0], self.name(d[2]));
            DataRow::new(12, text)
        })
    }

    /// MVFLASH_CMD: a command of the AMD flash command set, 3 dwords {unlock,
    /// cmd, confirm}. `unlock` counts the unlock sequences that precede it;
    /// the command bytes are repeated for the chips on the 32-bit bus.
    fn mvflash_cmd(&self) -> Option<DataRow> {
        let [unlock, cmd, confirm]: [u32; 3] = self.named_dwords()?;
        let byte = cmd as u8;
        let known = matches!(byte, 0x30 | 0x80 | 0x90 | 0xa0 | 0xb0 | 0xf0);
        let repeated = cmd == u32::from_le_bytes([byte; 4]);
        (unlock <= 2 && known && repeated && matches!(confirm, 0 | 0x3030_3030)).then(|| {
            let text = format!("MVFLASH_CMD\t{unlock}, {byte:#04x}, {:#04x}", confirm as u8);
            DataRow::new(12, text)
        })
    }

    /// STAT_ENTRY: 4-dword statistics table row {0, name_ptr, stat_code, 0}.
    /// The table has no terminator row; mark its end where a symbol follows.
    fn stat_entry(&self) -> Option<DataRow> {
        let d: [u32; 4] = self.named_dwords()?;
        (d[0] == 0 && self.is_va(d[1]) && d[2] != 0 && d[3] == 0).then(|| {
            let mut text = format!("STAT_ENTRY\t{}, {:#010x}", self.name(d[1]), d[2]);
            let next_va = self.ctx.fw.offset_to_va(self.off + 16);
            if self.ctx.symtab.symbols.contains_key(&next_va) {
                text.push_str("\n\t; end of statTbl");
            }
            DataRow::new(16, text)
        })
    }

    /// MBM_ENTRY: 6-dword MBM parameter row {id, enabled, type, value, d4, d5}.
    fn mbm_entry(&self) -> Option<DataRow> {
        let d: [u32; 6] = self.named_dwords()?;
        (d[0] < 0x10000).then(|| DataRow::new(24, format!("MBM_ENTRY\t{}", hex_list(&d))))
    }

    /// A diag_param_labels row: 13 dwords {group, id, name, count,
    /// params[8], link}. DIAG_PARAM takes the first `count` params,
    /// and the rest must be zero. DIAG_PARAM_DEFAULT is the catch-all row:
    /// group, id, count and link zero, and all 8 params the same handler.
    fn diag_param(&self) -> Option<DataRow> {
        let d: [u32; 13] = self.named_dwords()?;
        let count = d[3] as usize;
        if d[0] < 0x10000 && count <= 8 && self.is_va(d[2]) && (count..8).all(|i| d[4 + i] == 0) {
            // group, id, name, params[0..count], link
            let mut args = vec![hex_list(&d[..2]), self.name(d[2])];
            args.extend(d[4..4 + count].iter().map(|&p| self.name(p)));
            args.push(self.name(d[12]));
            let text = format!("DIAG_PARAM\t{}", args.join(", "));
            Some(DataRow::new(52, text))
        } else if d[0] == 0
            && d[1] == 0
            && count == 0
            && d[12] == 0
            && d[4] != 0
            && d[4..12].iter().all(|&p| p == d[4])
        {
            let (name, handler) = (self.name(d[2]), self.name(d[4]));
            let text = format!("DIAG_PARAM_DEFAULT\t{name}, {handler}");
            Some(DataRow::new(52, text))
        } else {
            None
        }
    }

    /// Misaligned firmware-VA pointer: 4 bytes at the current offset (not
    /// 4-byte aligned) form a labeled VA. This occurs with switch tables
    /// whose base address is not dword-aligned (e.g. `jmp dword [reg*4 +
    /// base]` where base & 3 != 0). collect_data_pointer_targets only
    /// scans dword-aligned offsets, so the entries are missed; however
    /// collect_code_targets walks the table from its actual base offset
    /// and adds the targets to auto_labels. Emit as `dd L_0x...` so the
    /// label has a reference.
    fn misaligned_pointer(&self) -> Option<DataRow> {
        if self.off.is_multiple_of(4) || !self.fits_any(4) {
            return None;
        }
        let word = read_u32_le(&self.ctx.fw.content, self.off);
        (self.sym_map.is_known_va(word))
            .then(|| DataRow::new(4, format!("dd\t{}", self.sym_map.name_or_hex(word))))
    }

    /// Alignment padding in data, which gap-filling did not reach: a run of
    /// 0x90 NOPs, a STUB_FUNC, a LEA NOP or a jmp-over-NOP.
    fn padding(&self) -> Option<DataRow> {
        let (ctx, sym_map, off) = (self.ctx, self.sym_map, self.off);
        let content = &ctx.fw.content;
        // Skip a 0x90 that is a data byte rather than a padding NOP: the
        // low byte of a firmware VA pointer, or the start of a dword the
        // dd emitter accepts.
        if content[off] == 0x90
            && !ctx.fw.is_aligned_va_dword(off)
            && !dword_fits_dd(off, ctx, sym_map)
        {
            let z = byte_run_len(ctx, sym_map, off, |_| false);
            let text = if z == 1 {
                "nop".to_string()
            } else {
                format!("times {z} nop")
            };
            return Some(DataRow::new(z, text));
        }
        if content[off..].starts_with(STUB_FUNC_BYTES) && self.fits_any(STUB_FUNC_BYTES.len()) {
            return Some(DataRow::new(STUB_FUNC_BYTES.len(), "STUB_FUNC".to_string()));
        }
        if let Some(n) = lea_nop_len(&content[off..])
            && self.fits_any(n)
        {
            return Some(DataRow::new(n, format!("NOP{n}")));
        }
        // jmp-over-NOP: `eb N` followed by N 0x90 bytes.
        let total = nop_jmp_len(&content[off..]).filter(|&n| self.fits_any(n))?;
        Some(DataRow::new(total, format!("NOP_JMP {}", total - 2)))
    }

    /// Zero rows terminating a CMD_ENTRY/CMD_GROUP (6 dwords), EMU387_ENTRY
    /// (4 dwords) or DIAG_ENTRY (5 dwords) table.
    fn sentinel(&self) -> Option<DataRow> {
        let (name, size) = match self.prev_row {
            Row::Cmd => ("CMD_SENTINEL", 24),
            Row::Emu387 => ("EMU387_SENTINEL", 16),
            Row::Diag => ("DIAG_SENTINEL", 20),
            _ => return None,
        };
        let content = &self.ctx.fw.content;
        (self.fits(size) && content[self.off..self.off + size].iter().all(|&b| b == 0))
            .then(|| DataRow::new(size, name.to_string()))
    }

    /// FPU float constants: addresses referenced by `fld qword` or `fld
    /// dword` instructions. Tried before zero_run so that it cannot take
    /// the low-order zero bytes of the mantissa as padding.
    fn fpu_constant(&self) -> Option<DataRow> {
        let content = &self.ctx.fw.content;
        if self.tables.fpu_f64.contains(&self.va) && self.fits_any(8) {
            let bits = u64::from_le_bytes(content[self.off..self.off + 8].try_into().unwrap());
            return Some(DataRow::new(8, format!("dq\t{}", f64_literal(bits))));
        }
        (self.tables.fpu_f32.contains(&self.va) && self.fits_any(4)).then(|| {
            let [bits]: [u32; 1] = self.dwords();
            DataRow::new(4, format!("dd\t{}", f32_literal(bits)))
        })
    }

    /// 80-bit extended-precision float triplet (Diab software-FP library
    /// layout: dword0=mant_lo (bits 31:0), dword1=mant_hi (bits 63:32,
    /// integer bit at bit31), dword2=exp_word ((sign<<31)|(biased_exp &
    /// 0x7fff)). Tried before zero_run so entries with ml=0 are not
    /// consumed as zero-padding runs.
    ///
    /// A triplet must be followed by another unless it continues a float
    /// run; this prevents false positives on isolated triplet-shaped data.
    fn ext80(&self) -> Option<DataRow> {
        let (ctx, off) = (self.ctx, self.off);
        let content = &ctx.fw.content;
        let insns = &ctx.code.insns;
        // Read a candidate (mant_lo, mant_hi, exp_word) triplet at `base`.
        let read_triplet = |base: usize| -> Option<(u32, u32, u32)> {
            if !base.is_multiple_of(4) || base + 12 > content.len() {
                return None;
            }
            if insns.contains_key(&(base + 4)) || insns.contains_key(&(base + 8)) {
                return None;
            }
            Some((
                read_u32_le(content, base),
                read_u32_le(content, base + 4),
                read_u32_le(content, base + 8),
            ))
        };
        // Normal triplet: biased-exp in range, integer bit set in mh.
        // Bits 30:15 of exp_word must be zero; bit 31 is the sign bit;
        // bits 14:0 are the 15-bit biased exponent (bias 16383).
        // [0x3c01, 0x43fe] is the f64 normal exponent range (~2.2e-308 to
        // ~1.8e308), so the value comment is never 0.
        let is_normal = |(ml, mh, ew): (u32, u32, u32)| -> bool {
            let biased = ew & 0x7fff;
            ew & 0x7fff_8000 == 0
                && (0x3c01..=0x43fe).contains(&biased)
                && mh & 0x8000_0000 != 0
                && !ctx.fw.contains_va(mh)
                && !ctx.fw.contains_va(ml)
        };
        // Zero sentinel: the 0.0 entry between the negative and positive
        // halves of a Diab table, encoded as (0, 0, 0x00010000). Bit 16 of
        // exp_word fails the normal guard, so match it exactly. It starts a
        // run only when a normal triplet follows, not another sentinel.
        let next_normal = read_triplet(off + 12).is_some_and(is_normal);
        let t @ (ml, mh, ew) = read_triplet(off)?;
        ((is_normal(t) || t == (0, 0, 0x0001_0000))
            && self.fits_any(12)
            && (self.prev_row == Row::Float || next_normal))
            .then(|| {
                let fval = ext80_to_f64(ew, mh, ml);
                let text = format!("EXT80\t0x{ml:08x}, 0x{mh:08x}, 0x{ew:08x}\t; ~{fval}");
                DataRow::new(12, text).kind(Row::Float)
            })
    }

    /// Zero-padding run: N consecutive 0x00 bytes as `dd` and `db` rows.
    fn zero_run(&self) -> Option<DataRow> {
        let (ctx, off) = (self.ctx, self.off);
        let content = &ctx.fw.content;
        if content[off] != 0x00 {
            return None;
        }
        let z = byte_run_len(ctx, self.sym_map, off, |next| {
            // Stop before FPU float constant targets and 4-byte-aligned
            // firmware VA pointers; their low bytes may be 0x00 but they
            // are not part of a zero-padding run.
            let nva = ctx.fw.offset_to_va(next);
            self.tables.fpu_f64.contains(&nva)
                || self.tables.fpu_f32.contains(&nva)
                || ctx.fw.is_aligned_va_dword(next)
        });
        if z >= 4 {
            let text = if off.is_multiple_of(4) {
                // The aligned portion as dd 0x00000000, the remainder as db.
                let dwords = match z / 4 {
                    1 => "dd\t0x00000000".to_string(),
                    n => format!("times {n} dd\t0x00000000"),
                };
                match z % 4 {
                    0 => dwords,
                    1 => format!("{dwords}\n\tdb\t0x00"),
                    rem => format!("{dwords}\n\ttimes {rem} db\t0x00"),
                }
            } else {
                format!("times {z} db\t0x00")
            };
            return Some(DataRow::new(z, text));
        }
        // Single leading null at a 4-byte-aligned position followed by
        // a printable run that extends past the 4-byte boundary: emit
        // the null as a bare db so the next row sees the string.
        // Without this, the generic dd emitter swallows \0+printable
        // bytes as an opaque word (e.g. \0Unk -> dd 0x6b6e5500) and
        // splits the string (e.g. "Unknown" -> dd + "nown...").
        (z == 1 && off.is_multiple_of(4) && text_run_len(content, off + 1, is_db_text_byte) >= 4)
            .then(|| DataRow::new(1, "db\t0x00".to_string()))
    }

    /// The dword at `off` as a `dd` if it qualifies, otherwise up to 8
    /// single bytes as a `db`.
    fn dd_or_db(&self) -> DataRow {
        let (ctx, sym_map, off) = (self.ctx, self.sym_map, self.off);
        if dword_fits_dd(off, ctx, sym_map) {
            let [word]: [u32; 1] = self.dwords();
            return DataRow::new(4, format!("dd\t{}", sym_map.name_or_hex(word)));
        }
        let content = &ctx.fw.content;
        let len = content.len();
        let stops_batch = |next_off: usize| {
            let next_va = ctx.fw.offset_to_va(next_off);
            // Don't eat bytes that qualify as a dd word or start a NOP pattern.
            let nl = padding_nop_len(&content[next_off..]);
            ctx.code.insns.contains_key(&next_off)
                || sym_map.is_known_va(next_va)
                || ctx.annotations.comment(next_va).is_some()
                || ctx.symtab.entries.contains_key(&next_off)
                || (next_off.is_multiple_of(4)
                    && next_off + 4 <= len
                    && sym_map.first_label_inside(next_va, 4).is_none())
                || (nl > 0 && sym_map.first_label_inside(next_va, nl).is_none())
        };
        let n = 1
            + (off + 1..len.min(off + 8))
                .take_while(|&next_off| !stops_batch(next_off))
                .count();
        DataRow::new(n, db_line(&content[off..off + n]))
    }
}

/// A data row that the row after it depends on, in build_asm_string.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Row {
    Other,
    Cmd,
    Diag,
    Emu387,
    Fru,
    Float,
}

/// Labels as (VA, name) pairs, for the equ blocks.
type Labels<'a> = Vec<(u32, &'a str)>;

pub fn build_asm_string(ctx: &OutputContext) -> String {
    let sym_map = ctx.symbol_map();
    let mut em = Emitter {
        out: String::new(),
        ctx,
        sym_map: &sym_map,
        constants: Constants::new(ctx.fw, ctx.symtab, &ctx.annotations.constants),
    };

    let callers = collect_callers(ctx);

    em.out.push_str(PRELUDE);
    em.equates();
    writeln!(em.out, "section .text align=1").unwrap();
    writeln!(em.out).unwrap();

    let (fpu_f64, fpu_f32) = collect_fpu_float_targets(ctx);
    let tables = DataTables {
        name_to_va: (ctx.symtab.symbols.iter())
            .map(|(&va, sym)| (sym.name.as_str(), va))
            .collect(),
        fpu_f64,
        fpu_f32,
    };
    let len = ctx.fw.content.len();
    let mut off = 0usize;
    let mut last_was_code = false;
    let mut current_bits: u32 = 32;
    let mut current_sym = EnclosingSym::default();
    // The kind of the row just before, if it was data, for the rows that the
    // next one depends on: a table's terminator, or the last triplet of a
    // float run, which is recognized without a lookahead.
    let mut last_row = Row::Other;

    while off < len {
        let va = ctx.fw.offset_to_va(off);

        let sym = ctx.symtab.symbols.get(&va);
        if let Some(sym) = sym {
            current_sym = EnclosingSym::new(ctx, va, &sym.name);
            em.symbol_header(va, &sym.name, callers.get(&va).map(Vec::as_slice));
        }
        em.label(va);

        if let Some(&insn) = ctx.code.insns.get(&off) {
            last_was_code = true;
            last_row = Row::Other;
            let bits = insn_bits(&insn);
            if bits != current_bits {
                writeln!(em.out, "\nBITS {bits}").unwrap();
                current_bits = bits;
            }
            off += em.insn(off, &insn);
            continue;
        }
        if last_was_code && sym.is_none() {
            writeln!(em.out, "; data").unwrap();
        }
        last_was_code = false;

        let row = RowSite {
            ctx,
            sym_map: &sym_map,
            tables: &tables,
            off,
            va,
            sym: current_sym,
            prev_row: last_row,
        }
        .row();
        em.row(va, &row);
        last_row = row.kind;
        off += row.len;
    }

    em.out
}

/// True if the symbol at `va` holds a row of four 0xffffffff dwords at a dword offset
/// from its start, before the next symbol.
fn has_vc_sentinel(ctx: &OutputContext, va: u32) -> bool {
    let content = &ctx.fw.content;
    let Some(start) = ctx.fw.va_to_offset(va) else {
        return false;
    };
    let after = (Bound::Excluded(va), Bound::Unbounded);
    let end = (ctx.symtab.symbols.range(after).next())
        .and_then(|(&next_va, _)| ctx.fw.va_to_offset(next_va))
        .unwrap_or(content.len());
    (start..end.saturating_sub(15))
        .step_by(4)
        .any(|o| content[o..o + 16] == [0xff; 16])
}

/// True if the dword at `off` can be emitted as one `dd`: 4-byte aligned, 4
/// bytes available, and no symbol/label boundary inside. A pointer-valued
/// dword qualifies even if a byte is 0x90/0x8d. Other dwords are
/// rejected only when a NOP at interior position k extends to/past the dword
/// boundary (k + nl >= 4); that NOP is handled by the next iteration (e.g.
/// NOP_JMP). A lone 0x90 at k=1 or k=2 that does not reach the boundary is
/// just a data byte and belongs inside the dd.
fn dword_fits_dd(off: usize, ctx: &OutputContext, sym_map: &SymbolMap) -> bool {
    let content = &ctx.fw.content;
    let len = content.len();
    let va = ctx.fw.offset_to_va(off);
    if !off.is_multiple_of(4) || off + 4 > len || sym_map.first_label_inside(va, 4).is_some() {
        return false;
    }
    ctx.fw.is_aligned_va_dword(off)
        || !(1usize..4).any(|k| {
            let nl = padding_nop_len(&content[off + k..]);
            nl > 0 && k + nl >= 4 && sym_map.first_label_inside(va + k as u32, nl).is_none()
        })
}

/// Writes the listing for one context and symbol map.
struct Emitter<'a> {
    out: String,
    ctx: &'a OutputContext<'a>,
    sym_map: &'a SymbolMap<'a>,
    constants: Constants<'a>,
}

impl Emitter<'_> {
    /// The `equ` blocks for the names of addresses outside the image.
    fn equates(&mut self) {
        let ctx = self.ctx;
        // BSS symbols live in RAM (outside firmware image); define as absolute equates
        // so VXSYM entries and data dd references can use their names.
        let bss_syms: Vec<(u32, &str)> = (ctx.symtab.symbols.iter())
            .filter(|(_, s)| s.sym_type == SYM_TYPE_BSS)
            .map(|(&va, s)| (va, s.name.as_str()))
            .collect();
        self.equ_block(
            "BSS symbols (RAM addresses, outside firmware image)",
            &bss_syms,
        );

        // Annotation labels outside the firmware VA range (e.g. BSS/RAM variables)
        // are substituted into code but need an `equ` definition to be resolved.
        let mut ext_labels: Labels = (ctx.annotations.labels.iter())
            .filter(|&(&va, _)| !ctx.fw.contains_va(va))
            .map(|(&va, name)| (va, name.as_str()))
            .collect();
        ext_labels.sort_unstable();
        let (mmcr_labels, ext_labels): (Labels, Labels) = ext_labels
            .into_iter()
            .partition(|&(va, _)| crate::mmcr::is_mmcr_reg(va));
        self.equ_block(
            "AMD Elan SC520 MMCR registers (Register Set Manual, Table 1-1)",
            &mmcr_labels,
        );
        // A labels.json name replaces the placeholder, so only a placeholder is
        // still an unnamed variable.
        let (ram_vars, ext_labels): (Labels, Labels) = ext_labels
            .into_iter()
            .partition(|&(va, name)| name == crate::labels::ram_var_name(va));
        self.equ_block(
            "Annotation labels outside firmware image (RAM addresses)",
            &ext_labels,
        );
        self.equ_block(
            "Unnamed static RAM variables (name them in labels.json)",
            &ram_vars,
        );
    }

    /// Emit `name equ va` for each symbol under a `; heading` comment, names
    /// padded to one column. Emits nothing when `syms` is empty.
    fn equ_block(&mut self, heading: &str, syms: &[(u32, &str)]) {
        if syms.is_empty() {
            return;
        }
        let names: Vec<String> = syms.iter().map(|&(_, n)| sanitize_sym(n)).collect();
        let col = names.iter().map(String::len).max().unwrap_or(0) + 1;
        writeln!(self.out, "; {heading}").unwrap();
        for ((va, _), name) in syms.iter().zip(&names) {
            writeln!(self.out, "{name:<col$}equ {va:#010x}").unwrap();
        }
        writeln!(self.out).unwrap();
    }

    /// The comment lines that open symbol `raw_name` at `va`: its name and
    /// description, and who calls it.
    fn symbol_header(&mut self, va: u32, raw_name: &str, callers: Option<&[u32]>) {
        let ctx = self.ctx;
        let name = ctx.sym_name(va, raw_name);
        writeln!(self.out).unwrap();
        let desc = (ctx.annotations.functions.get(&va)).and_then(|f| f.description.as_deref());
        if let Some(desc) = desc {
            writeln!(self.out, "; {name}: {desc}").unwrap();
        } else {
            writeln!(self.out, "; {name} [{va:#010x}]").unwrap();
        }
        if let Some(sites) = callers {
            self.xref(sites);
        }
    }

    /// Emit the xref comment of a label: its call `sites`, up to 6
    /// and then "+N more", each as the enclosing function and an offset when
    /// there is one.
    fn xref(&mut self, sites: &[u32]) {
        let ctx = self.ctx;
        const MAX_SHOWN: usize = 6;
        let shown: Vec<String> = sites
            .iter()
            .take(MAX_SHOWN)
            .map(|&cva| match ctx.symtab.symbols.range(..=cva).next_back() {
                Some((&fva, s)) => {
                    let fname = ctx.sym_name(fva, &s.name);
                    format!("{fname}+{:#x}", cva - fva)
                }
                None => format!("{cva:#010x}"),
            })
            .collect();
        let tail = if sites.len() > MAX_SHOWN {
            format!(" (+{} more)", sites.len() - MAX_SHOWN)
        } else {
            String::new()
        };
        writeln!(self.out, "; xref: {}{}", shown.join(", "), tail).unwrap();
    }

    /// Emit the label defined at `va`, if any, and its annotation comment. A
    /// VxWorks symbol is declared `global`; any other name comes from
    /// `name_for` and is marked `; dead` when it is in `dead_entries`.
    fn label(&mut self, va: u32) {
        let (ctx, sym_map) = (self.ctx, self.sym_map);
        if let Some(sym) = ctx.symtab.symbols.get(&va) {
            let name = ctx.sym_name(va, &sym.name);
            writeln!(self.out, "global\t{name}").unwrap();
            writeln!(self.out, "{name}:").unwrap();
        } else if let Some(name) = sym_map.name_for(va) {
            let dead = if ctx.dead_entries.contains(&va) {
                "  ; dead"
            } else {
                ""
            };
            writeln!(self.out, "{name}:{dead}").unwrap();
        }
        if let Some(cmt) = ctx.annotations.comment(va) {
            writeln!(self.out, "\t; {cmt}").unwrap();
        }
    }

    /// Emit a data row at `va`, after defining each auto label inside it
    /// relative to `$`, the row start.
    fn row(&mut self, va: u32, row: &DataRow) {
        for k in 1..row.len as u32 {
            let inner_va = va + k;
            if self.sym_map.auto_labels.contains(&inner_va) {
                writeln!(self.out, "{} equ $ + {k}", label_for_va(inner_va)).unwrap();
            }
        }
        writeln!(self.out, "\t{}", row.text).unwrap();
    }

    /// Emit the instruction `insn` at content offset `off`, whose label is
    /// already out, and return the bytes it covered: the instruction, or a
    /// whole jmp-over-NOP. An instruction with a label inside it is written
    /// as db bytes with the labels between them.
    fn insn(&mut self, off: usize, insn: &Instruction) -> usize {
        let (ctx, sym_map) = (self.ctx, self.sym_map);
        let content = &ctx.fw.content;
        let insns = &ctx.code.insns;
        let va = ctx.fw.offset_to_va(off);
        let insn_len = insn.len();
        if sym_map.first_label_inside(va, insn_len).is_some() {
            self.split_insn(off, insn_len);
            return insn_len;
        }
        let slice = &content[off..off + insn_len];
        if lea_nop_len(slice) == Some(insn_len) {
            writeln!(self.out, "\tNOP{insn_len}").unwrap();
            return insn_len;
        }
        // NOP_JMP: `jmp short +N` where all N bytes after the jump
        // are 0x90 NOPs that gap-filling made code.
        // Dead labels (from discover_uncovered_code with no inbound ref)
        // inside the span are allowed; they are absorbed by the macro.
        if let Some(total) = nop_jmp_len(&content[off..]) {
            let has_live_label_inside = (1..total).any(|k| {
                let va = va + k as u32;
                sym_map.is_known_va(va) && !ctx.dead_entries.contains(&va)
            });
            if !has_live_label_inside && (off + 2..off + total).all(|o| insns.contains_key(&o)) {
                writeln!(self.out, "\tNOP_JMP {}", total - 2).unwrap();
                return total;
            }
        }
        let bits = insn_bits(insn);
        let formatted = format_instruction(insn, sym_map, slice, bits, ctx.loose);
        let hex: Vec<String> = slice.iter().map(|b| format!("{b:02x}")).collect();
        let mut raw_hex = hex.join(" ");
        // Name a known EV7 CSR offset immediate after the bytes,
        // where tools/check_classification.py stops reading hex.
        // Likewise a standard PC I/O port, and the constants that
        // constants.rs can name.
        let next = insns.get(&(off + insn_len));
        let name = crate::csr::csr_immediate_name(insn)
            .map(str::to_string)
            .or_else(|| crate::ioport::io_port_name(insn, next, sym_map))
            .or_else(|| self.constants.name(ctx.fw, insns, off, sym_map));
        if let Some(name) = name {
            write!(raw_hex, "  {name}").unwrap();
        }
        // If a branch/call target has no label, NASM emits an
        // R_386_PC8/PC32 relocation against the NULL symbol, which
        // the linker cannot resolve. Force raw bytes in that case.
        let force_raw = !ctx.loose
            && is_branch(insn)
            && get_branch_target(insn).is_some_and(|t| sym_map.name_for(t).is_none());
        if ctx.loose || (!force_raw && nasm_re_encodes_identically(insn, slice)) {
            // Align the hex comment at tab-stop column 56.
            // Compute visual column by simulating 8-stop tab expansion.
            let vis: usize = formatted.chars().fold(0, |col, c| {
                if c == '\t' {
                    ((col / 8) + 1) * 8
                } else {
                    col + 1
                }
            });
            let tabs = 7usize.saturating_sub(vis / 8).max(1);
            writeln!(
                self.out,
                "{formatted}{}\t; {raw_hex}",
                "\t".repeat(tabs - 1)
            )
            .unwrap();
        } else {
            // NASM would re-encode differently (shorter form, prefix order,
            // opcode alias), or the branch target has no label.
            let cmt = format!("{}  [{}]", formatted.trim(), raw_hex);
            self.raw_with_syms(slice, insn, &cmt);
        }
        insn_len
    }

    /// Emit the `len` bytes of the instruction at `off` as one `db` each, with
    /// the labels inside it between them. The label at `off` is already out.
    fn split_insn(&mut self, off: usize, len: usize) {
        let ctx = self.ctx;
        for k in 0..len {
            if k > 0 {
                let inner_va = ctx.fw.offset_to_va(off + k);
                if ctx.symtab.symbols.contains_key(&inner_va) {
                    writeln!(self.out).unwrap();
                }
                self.label(inner_va);
            }
            writeln!(self.out, "\tdb\t{:#04x}", ctx.fw.content[off + k]).unwrap();
        }
    }

    /// Emit `slice` as `db`/`dd` directives, substituting any known firmware VA
    /// appearing as a 4-byte little-endian value in the instruction bytes with a
    /// `dd symbol` reference. Used for instructions that NASM would not
    /// re-encode to the original firmware bytes, and for branches to targets
    /// that have no label.
    fn raw_with_syms(&mut self, slice: &[u8], insn: &Instruction, comment: &str) {
        let (sym, out) = (self.sym_map, &mut self.out);
        let mem_va = find_absolute_mem_ref(insn, |v| sym.is_known_va(v));
        let imm_va = find_va_immediate(insn, |v| sym.is_known_va(v));
        let addr_va = mem_va.or(imm_va);

        let field = addr_va.and_then(|va| {
            let pos = slice.windows(4).position(|w| w == va.to_le_bytes())?;
            Some((va, pos))
        });

        // The comment goes on the first line.
        let mut comment = Some(format!("  ; {comment}"));
        let mut line = |text: String| {
            writeln!(out, "\t{text}{}", comment.take().unwrap_or_default()).unwrap();
        };
        match field {
            Some((va, pos)) => {
                if pos > 0 {
                    line(db_line(&slice[..pos]));
                }
                line(format!("dd\t{}", sym.name_or_hex(va)));
                if pos + 4 < slice.len() {
                    line(db_line(&slice[pos + 4..]));
                }
            }
            None => line(db_line(slice)),
        }
    }
}

/// Scan code instructions and return two sets of firmware VAs:
/// - f64_addrs: targets of `fld qword [abs]` (IEEE 754 double, 8 bytes)
/// - f32_addrs: targets of `fld dword [abs]` (IEEE 754 single, 4 bytes)
fn collect_fpu_float_targets(ctx: &OutputContext) -> (HashSet<u32>, HashSet<u32>) {
    let mut f64_addrs = HashSet::new();
    let mut f32_addrs = HashSet::new();
    for insn in ctx.code.insns.values() {
        if insn.mnemonic() != iced_x86::Mnemonic::Fld {
            continue;
        }
        let Some(mem_va) = find_absolute_mem_ref(insn, |v| ctx.fw.contains_va(v)) else {
            continue;
        };
        match insn.memory_size() {
            iced_x86::MemorySize::Float64 => {
                f64_addrs.insert(mem_va);
            }
            iced_x86::MemorySize::Float32 => {
                f32_addrs.insert(mem_va);
            }
            _ => {}
        }
    }
    (f64_addrs, f32_addrs)
}

/// Format a finite float as a NASM literal, with a decimal point so NASM reads
/// a float rather than an integer (`4096.0`, not `4096`). `Display` writes
/// the shortest decimal that rounds back to the same value, and never an
/// exponent, so a missing `.` means an integral value.
fn float_literal(v: impl std::fmt::Display) -> String {
    let s = v.to_string();
    if s.contains('.') { s } else { format!("{s}.0") }
}

/// NASM literal for an IEEE 754 double. NaN and infinity have no decimal
/// spelling NASM accepts, so those are emitted as a hex integer.
fn f64_literal(bits: u64) -> String {
    let v = f64::from_bits(bits);
    if v.is_finite() {
        float_literal(v)
    } else {
        format!("0x{bits:016x}")
    }
}

/// NASM literal for an IEEE 754 single; see `f64_literal`. The shortest
/// spelling for an f32 may be a rounded integer (2^30 is `1073741800`), so
/// the exact value as an f64 wins when it is no longer (`1073741824`).
fn f32_literal(bits: u32) -> String {
    let v = f32::from_bits(bits);
    if !v.is_finite() {
        return format!("0x{bits:08x}");
    }
    let (short, exact) = (float_literal(v), float_literal(f64::from(v)));
    if exact.len() <= short.len() {
        exact
    } else {
        short
    }
}

/// Convert a 3-dword 80-bit extended-precision float (in memory: mant_lo,
/// mant_hi, exp_word) to f64 for display in comments. Callers pass
/// only normal values with a biased exponent in [0x3c01, 0x43fe] or the zero
/// sentinel (zero mantissa), so denormals, infinities and NaNs never occur.
fn ext80_to_f64(exp_word: u32, mant_hi: u32, mant_lo: u32) -> f64 {
    // sign is at bit 31 of exp_word (Diab format: (sign<<31)|biased_exp)
    let sign = (exp_word >> 31) & 1;
    let biased_exp = (exp_word & 0x7fff) as i32;
    let mantissa = (u64::from(mant_hi) << 32) | u64::from(mant_lo);
    let frac = (mantissa as f64) * (2.0f64).powi(-63);
    let val = frac * (2.0f64).powi(biased_exp - 16383);
    if sign == 1 { -val } else { val }
}

/// Length of the LEA ESI alignment NOP at the start of `bytes`, which is
/// emitted with a NOPn macro. The 0x90 and jmp-over-NOP forms that
/// `padding_nop_len` also accepts are emitted as they are.
fn lea_nop_len(bytes: &[u8]) -> Option<usize> {
    let n = padding_nop_len(bytes);
    (bytes[0] == 0x8d && n > 0).then_some(n)
}

/// Walk all code offsets and build a reverse call map:
/// target_va -> ascending list of caller VAs (call instructions only).
/// Used to emit `; xref:` cross-reference comments at function labels.
fn collect_callers(ctx: &OutputContext) -> HashMap<u32, Vec<u32>> {
    let mut callers: HashMap<u32, Vec<u32>> = HashMap::new();
    for (&off, insn) in &ctx.code.insns {
        if is_call(insn)
            && let Some(target) = get_branch_target(insn)
            && ctx.fw.contains_va(target)
        {
            callers
                .entry(target)
                .or_default()
                .push(ctx.fw.offset_to_va(off));
        }
    }
    // `code.insns` is ordered, so each caller list is already ascending.
    callers
}

#[cfg(test)]
mod tests {
    use super::{f32_literal, f64_literal};

    #[test]
    fn float_literals() {
        assert_eq!(f32_literal(0.1f32.to_bits()), "0.1");
        assert_eq!(f32_literal(0x4e80_0000), "1073741824.0");
        assert_eq!(f32_literal(f32::INFINITY.to_bits()), "0x7f800000");
        assert_eq!(f64_literal(4096f64.to_bits()), "4096.0");
        assert_eq!(f64_literal(f64::NAN.to_bits()), "0x7ff8000000000000");
    }
}
