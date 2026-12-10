#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Code/data classification linter for the decompiler output.

Assembles firmware.nasm with a listing (`nasm -l`) so every source line has an
exact offset and byte length, then flags likely code-vs-data misclassifications:

  string-as-code   ASCII string disassembled as instructions
  db-in-code       run of raw `db 0xNN` inside a code region (split instruction)
  dead-label       L_0x... label with zero references (bogus discovery artifact)
  ptr-to-interior  in-range pointer/immediate that targets an instruction interior
  code-after-term  instruction right after ret/jmp/iret/hlt with no entry label
  str-no-label     ASCII string in data with no label at its start
  suspicious-loop  loopne/loopnz to a forward target (nearly always a misclassified data byte)
  imm-only-ptr-to-code  string-shaped code symbol referenced only as a data pointer
  suspicious-insn  aaa/aad/aam/aas/daa/das/enter/into or add [eax],al: instructions absent from this firmware

Usage:
  check_classification.py NASM [--base 0xADDR] [--list FILE] [--pedantic]
                               [--max-print N]

Exit status:
  0  no ERROR findings (WARN/INFO are advisory)
  1  one or more ERROR findings (or WARN too, with --pedantic)
  2  setup/usage error
"""

import argparse
import bisect
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple


def die(msg, code=2):
    print(f"check-classify: {msg}", file=sys.stderr)
    sys.exit(code)


# Data model
@dataclass(slots=True)
class Unit:
    """One non-empty source line of the listing, placed at its byte offset."""

    addr: int
    size: int  # bytes up to the next distinct offset
    src: str
    srcline: int  # nasm source line number
    code: str = field(init=False)  # src up to the first ';', stripped
    kind: str = ""
    in_data: bool = False

    def __post_init__(self):
        self.code = self.src.split(";", 1)[0].strip()


class Finding(NamedTuple):
    sev: str
    check: str
    addr: int
    detail: str


@dataclass(slots=True)
class Image:
    """Byte image of .text rebuilt from the listing, plus per-byte code flags."""

    base: int
    img: bytearray
    codeflag: bytearray
    item_starts: set  # addr of every unit with bytes

    def slice(self, a, ln):
        o = a - self.base
        return bytes(self.img[o : o + ln])

    def preview(self, a, ln):
        return "".join(
            chr(c) if 0x20 <= c <= 0x7E else "." for c in self.slice(a, min(ln, 60))
        )


@dataclass(slots=True)
class Refs:
    defs: dict  # name -> addr
    dead_labels: set  # labels annotated with "; dead": intentionally unreachable
    refcount: dict  # name -> operand references
    imm_only: dict  # name -> no call/branch reference (data-pointer use only)
    addr_to_label: dict  # addr -> label name (last one wins)
    label_addrs: list  # sorted distinct label addresses


# Listing
def text_base(args):
    """Text vaddr base: explicit, else the `. = 0x...` line of firmware.lds."""
    if args.base:
        return int(args.base, 0)
    lds = Path(os.path.abspath(args.nasm)).parent / "firmware.lds"
    if lds.exists():
        m = re.search(r"\.\s*=\s*(0x[0-9a-fA-F]+)", lds.read_text(encoding="utf-8"))
        if m:
            return int(m.group(1), 16)
    die("could not determine text base; pass --base 0xADDR")


def read_listing(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.readlines()


def load_listing(args):
    """The listing given with --list, else one assembled in a throwaway directory."""
    if args.list:
        return read_listing(args.list)
    with tempfile.TemporaryDirectory() as tmpdir:
        lst_path = Path(tmpdir) / "firmware.lst"
        cmd = [
            "nasm",
            "-f",
            "elf32",
            "-l",
            str(lst_path),
            "-o",
            str(Path(tmpdir) / "firmware.o"),
            args.nasm,
        ]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, check=False)
        except OSError as e:
            die(f"cannot run nasm: {e}")
        if r.returncode != 0:
            die("nasm failed:\n" + r.stderr)
        return read_listing(lst_path)


# NASM listing format: cols 0-5 = right-justified line number, col 6 = space,
# cols 7-14 = 8-char uppercase hex offset (or spaces if no offset), col 40+ = source.
_HEXDIGITS = frozenset("0123456789ABCDEF")
_SRCLINE_RE = re.compile(r"^\s*(\d+)\s")


def parse_listing(raw, base):
    """Return (units, section_srcline): the ordered source units, and the nasm
    line number of `section .text`, which separates the macro prelude from
    the real output."""
    section_srcline = 0
    for line in raw:
        if "section" in line and ".text" in line:
            m = _SRCLINE_RE.match(line)
            if m:
                section_srcline = int(m.group(1))
                break

    rows = []  # [offset or None, src, srcline]
    srcline = 0
    for line in raw:
        n = len(line)
        s = (line[40:].rstrip("\n") if n > 40 else "").strip()
        if not s:
            continue
        if n < 6 or not line[5].isdigit():
            # A line without a number continues the numbered line before it.
            rows.append([None, s, srcline])
            continue
        srcline = int(line[:6].lstrip())
        off = None
        if n >= 15 and line[6] == " " and line[7] in _HEXDIGITS:
            try:
                off = int(line[7:15], 16)
            except ValueError:
                pass
        rows.append([off, s, srcline])

    # A line without an offset sits at the next offset; trailing ones at the last.
    for i in range(len(rows) - 2, -1, -1):
        if rows[i][0] is None:
            rows[i][0] = rows[i + 1][0]
    last = 0
    for r in rows:
        if r[0] is None:
            r[0] = last
        else:
            last = r[0]

    # Size of each unit: distance to the next distinct offset, found right to
    # left in one pass since the listing is in order.
    units = [None] * len(rows)
    nxt = None
    for i in range(len(rows) - 1, -1, -1):
        off, s, sl = rows[i]
        if i + 1 < len(rows) and rows[i + 1][0] > off:
            nxt = rows[i + 1][0]
        units[i] = Unit(base + off, (nxt - off) if nxt is not None else 0, s, sl)
    return units, section_srcline


# Classify
_LABEL_RE = re.compile(r"^[A-Za-z_.@][\w.$@]*:")
_MACRO_RE = re.compile(r"%macro\s+(\w+)")
PAD_MACROS = {"NOP2", "NOP3", "NOP4", "NOP6", "NOP7", "NOP_JMP", "nop"}
# Macros that expand to instructions, so their lines stay "insn".
CODE_MACROS = {"STUB_FUNC", "MOV_LOAD_ABS", "MOV_STORE_ABS"}
DATA_MARK = "; data"  # code->data transition banner emitted by the decompiler


def data_macros(path):
    """The structured data macros (numeric fields are values, not standalone
    pointers): every macro the prelude in `path` defines, other than the
    padding and code ones."""
    with open(path, encoding="utf-8", errors="replace") as f:
        names = {m.group(1) for m in map(_MACRO_RE.match, f) if m}
    return names - PAD_MACROS - CODE_MACROS


def has_disasm(s):
    """True for a line carrying a `; mnem ... [bytes]` disassembly comment."""
    return "[" in s and ";" in s


def kind(s, dmacros):
    if s.startswith(";"):
        return "comment"
    if ":" in s and _LABEL_RE.match(s):
        return "label"
    if s.startswith(("BITS", "section", "%", "VXSYM_")):
        return "directive"
    if s.startswith(("global", "extern")):
        return "entry"
    w2 = s.split(None, 1)
    first = w2[0]
    if first in ("db", "dd", "dw", "dq", "times", "resb") or first in dmacros:
        if first == "db" and has_disasm(s):
            return "insn_db"
        return "data"
    if first in PAD_MACROS:
        return "pad"
    if len(w2) > 1 and w2[1].lstrip()[:3].lower() == "equ":
        return "directive"
    return "insn"


def classify(units, dmacros):
    """Set each unit's kind, and whether it sits in a `; data` region (from
    the banner up to the next instruction)."""
    in_data = False
    for u in units:
        u.kind = kind(u.src, dmacros)
        if u.kind == "comment":
            if u.src == DATA_MARK:
                in_data = True
        elif u.kind == "insn":
            in_data = False
        u.in_data = in_data


# Byte image
_INSN_DB_RE = re.compile(r"\[([0-9a-fA-F ]+)\]\s*$")
_BACKTICK_RE = re.compile(r"`([^`]*)`")
_HEX_VAL_RE = re.compile(r"0x([0-9a-fA-F]+)")


def hex_after_semi(s):
    i = s.rfind(";")
    if i < 0:
        return b""
    c = s[i + 1 :]
    j = c.rfind("[")
    if j >= 0:
        k = c.find("]", j)
        c = c[j + 1 : k] if k > j else c[j + 1 :]
    # Stop at the first token that is not a hex byte, such as a CSR name.
    toks = c.split()
    n = next((i for i, t in enumerate(toks) if len(t) != 2), len(toks))
    try:
        return bytes.fromhex(" ".join(toks[:n]))
    except ValueError:
        return b""


def bytes_of(u):
    k, ln = u.kind, u.size
    if k == "insn":
        b = hex_after_semi(u.src)
        return b if len(b) == ln else b"\xff" * ln
    if k == "insn_db":
        m = _INSN_DB_RE.search(u.src)
        if m:
            b = bytes(int(t, 16) for t in m.group(1).split())
            return (b + b"\xff" * ln)[:ln]
        return b"\xff" * ln
    if k == "data":
        w2 = u.code.split(None, 1)
        op = w2[0]
        rest = w2[1] if len(w2) > 1 else ""
        if op == "db":
            if "`" in rest:
                m = _BACKTICK_RE.search(rest)
                try:
                    txt = (
                        m.group(1).encode().decode("unicode_escape").encode("latin1")
                        if m
                        else b""
                    )
                except UnicodeError:
                    txt = b""
                return txt + b"\x00" * max(0, ln - len(txt))
            out = bytes(int(v, 16) & 0xFF for v in _HEX_VAL_RE.findall(rest))
            return out if out else b"\xff" * ln
        if op == "dd":
            out = b"".join(
                (int(v, 16) & 0xFFFFFFFF).to_bytes(4, "little")
                for v in _HEX_VAL_RE.findall(rest)
            )
            return out if len(out) == ln else b"\xff" * ln  # symbol dds opaque
        return b"\xff" * ln
    if k == "pad":
        return b"\x90" * ln
    return b"\xff" * ln


def build_image(units, base, text_hi):
    # Place each unit at its absolute offset (no running cursor, so a single
    # mis-sized unit cannot desync the rest of the image).
    size = text_hi - base
    img = bytearray(b"\xff" * size)
    codeflag = bytearray(size)
    for u in units:
        if u.size == 0:
            continue
        o = u.addr - base
        if o < 0 or o >= size:
            continue
        b = bytes_of(u)
        if len(b) != u.size:
            b = (b + b"\xff" * u.size)[: u.size]
        end = min(o + u.size, size)
        img[o:end] = b[: end - o]
        is_code = 1 if u.kind in ("insn", "insn_db", "pad") else 0
        codeflag[o:end] = bytes([is_code]) * (end - o)
    item_starts = {u.addr for u in units if u.size > 0}
    return Image(base, img, codeflag, item_starts)


# Reference counting (operand uses of L_/global symbols)
SYM_RE = re.compile(r"\bL_0x[0-9a-fA-F]+\b|\b[A-Za-z_.@][\w.$@]*\b")
BRANCH_MNEMS = frozenset(
    (
        "jmp",
        "ja",
        "jae",
        "jb",
        "jbe",
        "jc",
        "jcxz",
        "je",
        "jecxz",
        "jg",
        "jge",
        "jl",
        "jle",
        "jna",
        "jnae",
        "jnb",
        "jnbe",
        "jnc",
        "jne",
        "jng",
        "jnge",
        "jnl",
        "jnle",
        "jno",
        "jnp",
        "jns",
        "jnz",
        "jo",
        "jp",
        "jpe",
        "jpo",
        "js",
        "jz",
        "loop",
        "loope",
        "loopne",
        "loopnz",
        "loopz",
    )
)


def count_refs(units, real):
    defs = {}
    dead_labels = set()
    for u in units:
        if u.kind == "label":
            nm = u.src.split(":", 1)[0]
            defs[nm] = u.addr
            if "; dead" in u.src:
                dead_labels.add(nm)
    refcount = dict.fromkeys(defs, 0)
    imm_only = dict.fromkeys(defs, True)
    for u in units:
        if u.kind not in ("insn", "insn_db", "data"):
            continue
        parts = u.code.split(None, 1)
        if not parts:
            continue
        mnem = parts[0]
        is_flow = mnem == "call" or mnem in BRANCH_MNEMS
        for tok in SYM_RE.findall(parts[1] if len(parts) > 1 else ""):
            if tok in defs:
                refcount[tok] += 1
                if is_flow:
                    imm_only[tok] = False

    addr_to_label = {u.addr: u.src.split(":", 1)[0] for u in units if u.kind == "label"}

    # NOP_JMP N emits `jmp short $ + N + 2` then N nops. The internal jmp
    # targets the address right after the macro (addr + 2 + N). That address
    # may have an L_0x label; it counts as referenced, both for dead-label and
    # for the live inner label test of db-in-code.
    for u in real:
        if u.kind == "pad" and u.src.startswith("NOP_JMP"):
            parts = u.src.split()
            if len(parts) == 2 and parts[1].isdigit():
                nm = addr_to_label.get(u.addr + 2 + int(parts[1]))
                if nm and nm.startswith("L_0x"):
                    refcount[nm] = refcount.get(nm, 0) + 1
                    imm_only[nm] = False

    return Refs(
        defs, dead_labels, refcount, imm_only, addr_to_label, sorted(addr_to_label)
    )


# Checks
_PRINTABLE = rb"[\x09\x0a\x0d\x20-\x7e]"  # tab, LF, CR, 0x20-0x7e
_PRINTABLE_RE = re.compile(_PRINTABLE)
_PRINTABLE_SPAN_RE = re.compile(_PRINTABLE + rb"*")
# A C regex over bytes is much faster than a Python per-byte loop.
_PRINTABLE_RUN_RE = re.compile(_PRINTABLE + rb"{8,}")


def ascii_runs(image):
    """(addr, len) of every printable run of 8 bytes or more in the image."""
    return [
        (image.base + m.start(), m.end() - m.start())
        for m in _PRINTABLE_RUN_RE.finditer(image.img)
    ]


def check_string_as_code(image, runs):
    out = []
    for a, ln in runs:
        cf = image.codeflag[a - image.base : a - image.base + ln]
        frac = sum(cf) / ln
        blob = image.slice(a, ln)
        textlike = (b" " in blob or b":" in blob or b"_" in blob) and ln >= 12
        if frac > 0.30 and (textlike or ln >= 16):
            out.append(
                Finding(
                    "ERROR",
                    "string-as-code",
                    a,
                    f"{ln}B code={frac * 100:.0f}% '{image.preview(a, ln)}'",
                )
            )
    return out


def is_raw_db(u):
    return u.src.startswith("db") and not has_disasm(u.src) and "`" not in u.src


def check_db_in_code(units, real, image, refs):
    """Raw hex db runs in code regions."""
    # Bytes covered by the full span of a symbolized instruction (insn_db): the
    # decompiler emits `db <opcode> ; mnem ... [full bytes]` then the abs32/imm
    # operands as trailing `dd L_sym` / `db <imm>` continuation lines. Those
    # continuations are instruction bytes, not data.
    insn_db_cover = set()
    for u in units:
        if u.kind != "insn_db":
            continue
        m = _INSN_DB_RE.search(u.src)
        if m:
            insn_db_cover.update(range(u.addr, u.addr + len(m.group(1).split())))

    rawdb = sorted(
        (
            u
            for u in real
            if u.kind == "data"
            and not u.in_data
            and is_raw_db(u)
            and u.addr not in insn_db_cover
        ),
        key=lambda u: u.addr,
    )

    # Overlapping code: an inner L_0x label that is live (reached by a branch,
    # call, or data-pointer reference) means the db bytes are genuine code bytes
    # decoded from a different entry point, not a misclassification. Also
    # suppress when the inner label is annotated "; dead" (decompiler artifact).
    def inner_label_ok(nm):
        return nm.startswith("L_0x") and (
            refs.refcount.get(nm, 0) > 0 or nm in refs.dead_labels
        )

    out = []
    i = 0
    while i < len(rawdb):
        a0 = rawdb[i].addr
        end = a0 + rawdb[i].size
        j = i + 1
        while j < len(rawdb) and rawdb[j].addr == end:
            end = rawdb[j].addr + rawdb[j].size
            j += 1
        cnt = j - i
        i = j
        # A genuine split instruction is bracketed by code: the bytes right after
        # the db run resume as a decoded instruction. Raw db followed by *data*
        # (e.g. a string/table at a named symbol) is correctly-classified data,
        # not a broken instruction; skip it.
        eo = end - image.base
        if eo >= len(image.codeflag) or not image.codeflag[eo]:
            continue
        lo = bisect.bisect_right(refs.label_addrs, a0)
        hi = bisect.bisect_left(refs.label_addrs, end)
        inner = refs.label_addrs[lo:hi]
        if any(inner_label_ok(refs.addr_to_label[x]) for x in inner):
            continue
        out.append(
            Finding(
                "ERROR",
                "db-in-code",
                a0,
                f"{end - a0}B {cnt} db lines inner_labels={len(inner)}",
            )
        )
    return out


def check_dead_label(refs):
    """L_ labels with zero references."""
    return [
        Finding("ERROR", "dead-label", addr, nm)
        for nm, addr in refs.defs.items()
        if nm.startswith("L_0x")
        and refs.refcount.get(nm, 0) == 0
        and nm not in refs.dead_labels
    ]


# A standalone `dd 0x<addr>` pointer word.
DD_PTR_RE = re.compile(r"^dd\s+0x([0-9a-fA-F]{5,8})$")


def check_ptr_to_interior(units, image, text_hi):
    """A standalone `dd 0x<addr>` pointer word (e.g. a function-pointer / jump
    table entry) whose target lands inside a decoded instruction; the
    pointed-to code was mis-tiled, or the word is a mislabeled pointer.
    Restricted to standalone dd words: instruction immediates and macro fields
    are too often value constants (status/error codes) that coincidentally
    fall in the text VA range."""
    out = []
    for u in units:
        # Skip dd items in ; data regions: raw data can contain arbitrary
        # VA-shaped values that are not code pointers.
        if u.kind != "data" or u.in_data:
            continue
        m = DD_PTR_RE.match(u.code)
        if not m:
            continue
        v = int(m.group(1), 16)
        # item_starts holds every instruction start, so a target missing from
        # it is mid-item; codeflag says that item is code.
        if (
            image.base <= v < text_hi
            and v not in image.item_starts
            and image.codeflag[v - image.base]
        ):
            out.append(
                Finding(
                    "ERROR",
                    "ptr-to-interior",
                    v,
                    f"dd pointer at 0x{u.addr:08x} -> mid-instruction",
                )
            )
    return out


def check_imm_only_ptr_to_code(image, refs):
    """A symbol classified as code whose only references are immediate loads
    (push/mov imm32, data dd) and never call/jmp/branch (i.e. used purely as
    a *data pointer*) and whose bytes look like a string. Reference kind
    alone is not enough (function pointers are also imm-only but are valid
    code); the string-shaped payload is what proves the target should be
    data. This is the root cause behind string-as-code regions (e.g.
    FAC_SMG)."""
    out = []
    for nm, addr in refs.defs.items():
        if refs.refcount.get(nm, 0) == 0 or not refs.imm_only.get(nm, False):
            continue
        o = addr - image.base
        if o < 0 or o >= len(image.codeflag) or not image.codeflag[o]:
            continue  # target not classified as code -> already data, fine
        run = _PRINTABLE_SPAN_RE.match(image.img, o).end() - o
        if run < 8:
            continue  # not string-shaped: likely a real function pointer, skip
        out.append(
            Finding(
                "ERROR",
                "imm-only-ptr-to-code",
                addr,
                f"{nm} reached only by push/mov/dd (data pointer) but disassembled "
                f"as code; looks like a {run}B string '{image.preview(addr, run)}'",
            )
        )
    return out


_TERM_RE = re.compile(r"^(ret[nf]?|iretd?|hlt|(a32\s+|a16\s+)?jmp)\b")


def check_code_after_term(units, section_srcline):
    """An instruction right after ret/jmp/iret/hlt with no entry label."""
    out = []
    prev_term = False
    since_label = True
    for u in units:
        k = u.kind
        if k in ("label", "entry"):
            since_label = True
            prev_term = False
            continue
        if u.srcline < section_srcline:
            continue
        if k == "comment":
            if u.src == DATA_MARK:
                prev_term = False
            continue
        if k in ("directive", "pad"):
            continue
        if k == "data":
            prev_term = False
            continue
        if k in ("insn", "insn_db"):
            if prev_term and not since_label:
                out.append(Finding("WARN", "code-after-term", u.addr, u.code[:50]))
            prev_term = bool(_TERM_RE.match(u.code))
            since_label = False
    return out


# loopne/loopnz whose target is *forward* (target addr > current addr) are
# essentially never produced by a C compiler; they are a data byte 0xe0 misread
# as an instruction. Backward loopne/loopnz are legitimate polling loops, and
# loop/loope (0xe2/0xe1) are not flagged.
_LOOP_SUSP_RE = re.compile(r"^loopn[ez]\s+(L_0x[0-9a-fA-F]+)\b", re.I)
# aaa/aad/aam/aas/daa/das: BCD/ASCII adjust instructions absent from this firmware.
# enter: stack-frame setup instruction not emitted by the Diab compiler.
# into: interrupt-on-overflow (0xce) absent from this firmware.
# add [eax],al: opcode 00 00: zero-filled data region misread as code.
_SUSP_INSN_RE = re.compile(
    r"^(aaa|aad|aam|aas|daa|das|enter|into|add\s+\[eax\]\s*,\s*al)\b", re.I
)


def check_suspicious(real, refs):
    """suspicious-loop and suspicious-insn, in one pass over the instructions."""
    out = []
    for u in real:
        if u.kind not in ("insn", "insn_db"):
            continue
        m = _LOOP_SUSP_RE.match(u.code)
        if m:
            target_addr = refs.defs.get(m.group(1))
            if target_addr is not None and target_addr > u.addr:
                out.append(Finding("WARN", "suspicious-loop", u.addr, u.code[:60]))
        if _SUSP_INSN_RE.match(u.code):
            out.append(Finding("WARN", "suspicious-insn", u.addr, u.code[:60]))
    return out


def check_str_no_label(image, runs, refs):
    """An ASCII data run with no label at its start."""
    labels = refs.addr_to_label
    out = []
    for a, ln in runs:
        cf = image.codeflag[a - image.base : a - image.base + ln]
        if sum(cf) / ln > 0.30 or a in labels or ln < 12:
            continue
        if b" " not in image.slice(a, ln):
            continue
        # Allow a label to sit 1-3 bytes before the run start when the
        # intervening bytes are non-printable (e.g. a BEL prefix \x07 that
        # is part of the same string literal but not included in the run).
        prefix_labeled = any(
            (a - k) in labels and not _PRINTABLE_RE.search(image.slice(a - k, k))
            for k in range(1, 4)
        )
        if not prefix_labeled:
            out.append(
                Finding("INFO", "str-no-label", a, f"{ln}B '{image.preview(a, ln)}'")
            )
    return out


# Report
SEV_ORDER = {"ERROR": 0, "WARN": 1, "INFO": 2}


def report(findings, units, pedantic, max_print):
    """Print the summary and findings; return the exit status."""
    findings = sorted(
        findings, key=lambda f: (SEV_ORDER.get(f.sev, 9), f.check, f.addr)
    )

    # addr -> nasm source line lookup (the unit whose byte span covers addr).
    emit = [u for u in units if u.size > 0]
    starts = [u.addr for u in emit]

    def line_for(addr):
        i = bisect.bisect_right(starts, addr) - 1
        if 0 <= i < len(emit):
            u = emit[i]
            if u.addr <= addr < u.addr + u.size:
                return u.srcline
        return None

    by_sev = Counter(f.sev for f in findings)
    by_check = Counter(f"{f.sev}/{f.check}" for f in findings)
    n_err, n_warn = by_sev["ERROR"], by_sev["WARN"]
    print(f"check-classify: {n_err} errors, {n_warn} warnings, {by_sev['INFO']} info")
    for k in sorted(by_check):
        print(f"    {by_check[k]:5d}  {k}")

    # INFO is listed only with --pedantic.
    visible = [f for f in findings if pedantic or f.sev != "INFO"]
    shown = visible[: max(max_print, 0)]
    for f in shown:
        ln = line_for(f.addr)
        loc = f"firmware.nasm:{ln}" if ln is not None else "firmware.nasm:?"
        print(f"  {f.sev:5s} {f.check:16s} 0x{f.addr:08x} {loc:>11s}  {f.detail}")
    if len(visible) > len(shown):
        print(f"  ... and {len(visible) - len(shown)} more")

    fatal = n_err + (n_warn if pedantic else 0)
    if fatal:
        print(
            f"check-classify: FAIL: {fatal} classification problem(s) "
            f"({'errors+warnings' if pedantic else 'errors'})"
        )
        return 1
    print("check-classify: OK")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("nasm")
    ap.add_argument("--base", default=None, help="text vaddr base (default: from .lds)")
    ap.add_argument(
        "--list", default=None, help="pre-built nasm listing (skip assembly)"
    )
    ap.add_argument(
        "--pedantic",
        action="store_true",
        help="also fail on WARN findings (default fails on ERROR only)",
    )
    ap.add_argument("--max-print", type=int, default=60)
    args = ap.parse_args()

    base = text_base(args)
    units, section_srcline = parse_listing(load_listing(args), base)
    classify(units, data_macros(args.nasm))
    real = [u for u in units if u.srcline >= section_srcline]
    text_hi = (units[-1].addr + units[-1].size) if units else base

    image = build_image(units, base, text_hi)
    refs = count_refs(units, real)
    runs = ascii_runs(image)

    findings = [
        *check_string_as_code(image, runs),
        *check_db_in_code(units, real, image, refs),
        *check_dead_label(refs),
        *check_ptr_to_interior(units, image, text_hi),
        *check_imm_only_ptr_to_code(image, refs),
        *check_code_after_term(units, section_srcline),
        *check_suspicious(real, refs),
        *check_str_no_label(image, runs, refs),
    ]
    return report(findings, units, args.pedantic, args.max_print)


if __name__ == "__main__":
    sys.exit(main())
