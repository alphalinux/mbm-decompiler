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

# ── argument / setup ───────────────────────────────────────────────────────
ap = argparse.ArgumentParser()
ap.add_argument("nasm")
ap.add_argument("--base", default=None, help="text vaddr base (default: from .lds)")
ap.add_argument("--list", default=None, help="pre-built nasm listing (skip assembly)")
ap.add_argument(
    "--pedantic",
    action="store_true",
    help="also fail on WARN findings (default fails on ERROR only)",
)
ap.add_argument("--max-print", type=int, default=60)
args = ap.parse_args()

nasm_path = args.nasm
out_dir = os.path.dirname(os.path.abspath(nasm_path))


def die(msg, code=2):
    print(f"check-classify: {msg}", file=sys.stderr)
    sys.exit(code)


# base vaddr: explicit, else parse firmware.lds `. = 0x...`
if args.base:
    BASE = int(args.base, 0)
else:
    lds = os.path.join(out_dir, "firmware.lds")
    BASE = None
    if os.path.exists(lds):
        m = re.search(r"\.\s*=\s*(0x[0-9a-fA-F]+)", open(lds, encoding="utf-8").read())
        if m:
            BASE = int(m.group(1), 16)
    if BASE is None:
        die("could not determine text base; pass --base 0xADDR")


def read_listing(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.readlines()


# listing: use the one given, else assemble into a throwaway directory
if args.list:
    raw = read_listing(args.list)
else:
    with tempfile.TemporaryDirectory() as tmpdir:
        lst_path = os.path.join(tmpdir, "firmware.lst")
        r = subprocess.run(
            [
                "nasm",
                "-f",
                "elf32",
                "-l",
                lst_path,
                "-o",
                os.path.join(tmpdir, "firmware.o"),
                nasm_path,
            ],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            die("nasm failed:\n" + r.stderr)
        raw = read_listing(lst_path)

# ── parse listing into ordered source units ────────────────────────────────
# NASM listing format: cols 0-5 = right-justified line number, col 6 = space,
# cols 7-14 = 8-char uppercase hex offset (or spaces if no offset), col 40+ = source.
_HEXDIGITS = frozenset("0123456789ABCDEF")

# find nasm source line number of `section .text` to know macro-def cutoff
section_srcline = 0
for line in raw:
    if "section" in line and ".text" in line:
        mm = re.match(r"^\s*(\d+)\s", line)
        if mm:
            section_srcline = int(mm.group(1))
            break

tmp_units = []
for line in raw:
    n = len(line)
    s = (line[40:].rstrip("\n") if n > 40 else "").strip()
    if not s:
        continue
    if n < 6 or not line[5].isdigit():
        tmp_units.append([None, s, None])
        continue
    srcline = int(line[:6].lstrip())
    off = None
    if n >= 15 and line[6] == " " and line[7] in _HEXDIGITS:
        try:
            off = int(line[7:15], 16)
        except ValueError:
            pass
    tmp_units.append([off, s, srcline])
for i in range(len(tmp_units) - 1, -1, -1):
    if tmp_units[i][0] is None:
        tmp_units[i][0] = tmp_units[i + 1][0] if i + 1 < len(tmp_units) else None
last = 0
for u in tmp_units:
    if u[0] is None:
        u[0] = last
    else:
        last = u[0]

# O(n) next-distinct-offset: since listing is in order, scan right-to-left.
_n = len(tmp_units)
_nexts = [None] * _n
for _i in range(_n - 2, -1, -1):
    _nexts[_i] = (
        tmp_units[_i + 1][0]
        if tmp_units[_i + 1][0] > tmp_units[_i][0]
        else _nexts[_i + 1]
    )

units = []
for i, (off, s, srcline) in enumerate(tmp_units):
    nxt = _nexts[i]
    length = (nxt - off) if nxt is not None else 0
    units.append(
        {"off": off, "addr": BASE + off, "src": s, "len": length, "srcline": srcline}
    )

# addr -> nasm source line lookup (the unit whose byte span covers addr).

_emit = [u for u in units if u["len"] > 0]
_starts = [u["addr"] for u in _emit]


def line_for(addr):
    i = bisect.bisect_right(_starts, addr) - 1
    if 0 <= i < len(_emit):
        u = _emit[i]
        if u["addr"] <= addr < u["addr"] + u["len"]:
            return u["srcline"]
    return None


# ── classify ────────────────────────────────────────────────────────────────
# Structured data macros emitted by the decompiler (numeric fields are values,
# not standalone pointers). NOP* are padding, handled separately.
_LABEL_RE = re.compile(r"^[A-Za-z_.@][\w.$@]*:")
DATA_MACROS = {
    "VXSYM",
    "SMV",
    "VC_ENTRY",
    "EMU387_ENTRY",
    "EMU387_SENTINEL",
    "CTYPE_ENTRY",
    "STAT_ENTRY",
    "CMD_ENTRY",
    "CMD_GROUP",
    "CMD_SENTINEL",
    "DIAG_ENTRY",
    "DIAG_SENTINEL",
    "DIAG_PARAM",
    "DIAG_PARAM_DEFAULT",
    "FRU_ENTRY",
    "FRU_SENTINEL",
    "MBM_ENTRY",
    "PMUS_ENTRY",
    "PPP_ENTRY",
    "VTABLE_ENTRY",
    "SDR_ENTRY",
    "SDR_ENTRY_RAW",
    "LM80_ENTRY",
    "FL_DIR_ENTRY",
    "DISPATCH_ENTRY",
    "DBELEMENT_ENTRY",
    "PCO_CMD_ENTRY",
    "PCO_CMD_SENTINEL",
    "OCP_ENTRY",
}
PAD_MACROS = {"NOP2", "NOP3", "NOP4", "NOP6", "NOP7", "NOP_JMP", "nop"}


def kind(u):
    s = u["src"]
    if s.startswith(";"):
        return "comment"
    if ":" in s and _LABEL_RE.match(s):
        return "label"
    if s.startswith(("BITS", "section", "%", "VXSYM_")):
        return "directive"
    if s.startswith(("global", "extern")):
        return "entry"
    has_disasm = "[" in s and ";" in s
    w2 = s.split(None, 1)
    first = w2[0]
    if first in ("db", "dd", "dw", "dq", "times", "resb") or first in DATA_MACROS:
        if first == "db" and has_disasm:
            return "insn_db"
        return "data"
    if first in PAD_MACROS:
        return "pad"
    if len(w2) > 1 and w2[1].lstrip()[:3].lower() == "equ":
        return "directive"
    return "insn"


for u in units:
    u["kind"] = kind(u)

DATA_MARK = "; data"  # code→data transition banner emitted by the decompiler


def is_data_mark(s):
    return s == DATA_MARK


in_data = False
for u in units:
    if u["kind"] == "comment":
        if is_data_mark(u["src"]):
            in_data = True
        u["in_data"] = in_data
        continue
    if u["kind"] == "insn":
        in_data = False
    u["in_data"] = in_data

real = [u for u in units if u["srcline"] >= section_srcline]
TEXT_LO = BASE
TEXT_HI = (units[-1]["addr"] + units[-1]["len"]) if units else BASE

# ── byte image + per-byte code flag + instruction-start set ─────────────────
_INSN_DB_RE = re.compile(r"\[([0-9a-f ]+)\]\s*$")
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
    s, k, ln = u["src"], u["kind"], u["len"]
    if k == "insn":
        b = hex_after_semi(s)
        return b if len(b) == ln else b"\xff" * ln
    if k == "insn_db":
        m = _INSN_DB_RE.search(s)
        if m:
            b = bytes(int(t, 16) for t in m.group(1).split())
            return (b + b"\xff" * ln)[:ln]
        return b"\xff" * ln
    if k == "data":
        w2 = s.split(None, 1)
        op = w2[0]
        rest = (w2[1] if len(w2) > 1 else "").split(";", 1)[0]
        if op == "db":
            if "`" in rest:
                m = _BACKTICK_RE.search(rest)
                try:
                    txt = (
                        m.group(1).encode().decode("unicode_escape").encode("latin1")
                        if m
                        else b""
                    )
                except Exception:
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


# Place each unit at its absolute offset (no running cursor, so a single
# mis-sized unit cannot desync the rest of the image).
size = TEXT_HI - BASE
img = bytearray(b"\xff" * size)
codeflag = bytearray(size)
insn_starts = set()
for u in units:
    if u["len"] == 0:
        continue
    o = u["addr"] - BASE
    if o < 0 or o >= size:
        continue
    b = bytes_of(u)
    if len(b) != u["len"]:
        b = (b + b"\xff" * u["len"])[: u["len"]]
    end = min(o + u["len"], size)
    img[o:end] = b[: end - o]
    is_code = 1 if u["kind"] in ("insn", "insn_db", "pad") else 0
    codeflag[o:end] = bytes([is_code]) * (end - o)
    if u["kind"] in ("insn", "insn_db"):
        insn_starts.add(u["addr"])

item_starts = {u["addr"] for u in units if u["len"] > 0}


def imgslice(a, ln):
    o = a - BASE
    return bytes(img[o : o + ln])


# ── reference counting (operand uses of L_/global symbols) ──────────────────
defs = {}  # name -> addr
dead_labels = set()  # labels annotated with "; dead": intentionally unreachable
for u in units:
    if u["kind"] == "label":
        nm = u["src"].split(":", 1)[0]
        defs[nm] = u["addr"]
        if "; dead" in u["src"]:
            dead_labels.add(nm)
refcount = {nm: 0 for nm in defs}
imm_only = {nm: True for nm in defs}  # all refs are push/mov-imm (data-pointer use)
branch_ref = {
    nm: False for nm in defs
}  # referenced by branch (not call): overlapping code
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
for u in units:
    if u["kind"] not in ("insn", "insn_db", "data"):
        continue
    s = u["src"]
    body = s.split(";", 1)[0]
    parts = body.split(None, 1)
    if not parts:
        continue
    mnem = parts[0]
    operands = parts[1] if len(parts) > 1 else ""
    is_flow = mnem in ("call",) or mnem in BRANCH_MNEMS
    is_branch = mnem in BRANCH_MNEMS
    for tok in SYM_RE.findall(operands):
        if tok in defs:
            refcount[tok] += 1
            if is_flow:
                imm_only[tok] = False
            if is_branch:
                branch_ref[tok] = True

# ── findings ────────────────────────────────────────────────────────────────
findings = []  # (severity, check, addr, detail)


def add(sev, chk, addr, detail):
    findings.append((sev, chk, addr, detail))


# Precomputed printable lookup: tab, LF, CR, 0x20-0x7e
_P = bytearray(256)
for _b in range(0x20, 0x7F):
    _P[_b] = 1
_P[9] = _P[10] = _P[13] = 1


def printable(c):
    return bool(_P[c])


# byte image ascii runs: C regex over bytes is much faster than a Python per-byte loop
_PRINTABLE_RE = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{8,}")
_img_bytes = bytes(img)
runs = [
    (BASE + m.start(), m.end() - m.start()) for m in _PRINTABLE_RE.finditer(_img_bytes)
]
labeladdrs = {u["addr"] for u in units if u["kind"] == "label"}
addr_to_label = {
    u["addr"]: u["src"].split(":", 1)[0] for u in units if u["kind"] == "label"
}


def preview(a, ln):
    return "".join(
        chr(c) if 0x20 <= c <= 0x7E else "." for c in imgslice(a, min(ln, 60))
    )


# CHECK string-as-code
for a, ln in runs:
    cf = codeflag[a - BASE : a - BASE + ln]
    frac = sum(cf) / ln
    blob = imgslice(a, ln)
    textlike = (b" " in blob or b":" in blob or b"_" in blob) and ln >= 12
    if frac > 0.30 and (textlike or ln >= 16):
        add(
            "ERROR",
            "string-as-code",
            a,
            f"{ln}B code={frac*100:.0f}% '{preview(a,ln)}'",
        )

# Bytes covered by the FULL span of a symbolized instruction (insn_db): the
# decompiler emits `db <opcode> ; mnem ... [full bytes]` then the abs32/imm
# operands as trailing `dd L_sym` / `db <imm>` continuation lines. Those
# continuations are instruction bytes, not data.
insn_db_cover = set()
for u in units:
    if u["kind"] != "insn_db":
        continue
    m = re.search(r"\[([0-9a-fA-F ]+)\]\s*$", u["src"])
    if not m:
        continue
    full = len(m.group(1).split())
    for b in range(u["addr"], u["addr"] + full):
        insn_db_cover.add(b)


# CHECK db-in-code (raw hex db runs in code regions)
def is_raw_db(u):
    s = u["src"]
    return s.startswith("db") and not ("[" in s and ";" in s) and "`" not in s


rawdb = sorted(
    (
        u
        for u in real
        if u["kind"] == "data"
        and not u.get("in_data")
        and is_raw_db(u)
        and u["addr"] not in insn_db_cover
    ),
    key=lambda u: u["addr"],
)
i = 0
while i < len(rawdb):
    a0 = rawdb[i]["addr"]
    end = a0 + rawdb[i]["len"]
    cnt = 1
    j = i + 1
    while j < len(rawdb) and rawdb[j]["addr"] == end:
        end = rawdb[j]["addr"] + rawdb[j]["len"]
        cnt += 1
        j += 1
    i = j
    # A genuine split instruction is bracketed by code: the bytes right after
    # the db run resume as a decoded instruction. Raw db followed by *data*
    # (e.g. a string/table at a named symbol) is correctly-classified data, not
    # a broken instruction; skip it.
    eo = end - BASE
    if eo >= len(codeflag) or not codeflag[eo]:
        continue
    inner = sum(1 for x in labeladdrs if a0 < x < end)

    # Overlapping code: an inner L_0x label that is live (reached by a branch,
    # call, or data-pointer reference) means the db bytes are genuine code bytes
    # decoded from a different entry point, not a misclassification. Also
    # suppress when the inner label is annotated "; dead" (decompiler artifact).
    def _inner_label_ok(nm):
        return branch_ref.get(nm, False) or refcount.get(nm, 0) > 0 or nm in dead_labels

    if any(
        addr_to_label.get(x, "").startswith("L_0x")
        and _inner_label_ok(addr_to_label[x])
        for x in labeladdrs
        if a0 < x < end
    ):
        continue
    add("ERROR", "db-in-code", a0, f"{end-a0}B {cnt} db lines inner_labels={inner}")

# NOP_JMP N emits `jmp short $ + N + 2` then N nops. The internal jmp
# targets the address right after the macro (addr + 2 + N). That address
# may have an L_0x label; count it as referenced so it is not a dead label.
for u in real:
    if u["kind"] == "pad" and u["src"].startswith("NOP_JMP"):
        parts = u["src"].split()
        if len(parts) == 2 and parts[1].isdigit():
            target = u["addr"] + 2 + int(parts[1])
            nm = addr_to_label.get(target)
            if nm and nm.startswith("L_0x"):
                refcount[nm] = refcount.get(nm, 0) + 1

# CHECK dead-label (L_ label with zero references)
for nm, addr in defs.items():
    if nm.startswith("L_0x") and refcount.get(nm, 0) == 0 and nm not in dead_labels:
        add("ERROR", "dead-label", addr, nm)

# CHECK ptr-to-interior: a standalone `dd 0x<addr>` pointer word (e.g. a
# function-pointer / jump table entry) whose target lands inside a decoded
# instruction; the pointed-to code was mis-tiled, or the word is a mislabeled
# pointer. Restricted to standalone dd words: instruction immediates and macro
# fields are too often value constants (status/error codes) that coincidentally
# fall in the text VA range.
DD_PTR_RE = re.compile(r"^dd\s+0x([0-9a-fA-F]{5,8})$")
for u in units:
    if u["kind"] != "data":
        continue
    # Skip dd items in ; data regions: raw data can contain arbitrary VA-shaped
    # values that are not code pointers. Real jump-table errors (code region dd
    # items pointing to mid-instruction) are caught by the in_data=False path.
    if u.get("in_data"):
        continue
    body = u["src"].split(";", 1)[0].strip()
    m = DD_PTR_RE.match(body)
    if not m:
        continue
    v = int(m.group(1), 16)
    if TEXT_LO <= v < TEXT_HI and v not in item_starts:
        o = v - BASE
        if o < len(codeflag) and codeflag[o] and v not in insn_starts:
            add(
                "ERROR",
                "ptr-to-interior",
                v,
                f"dd pointer at 0x{u['addr']:08x} -> mid-instruction",
            )


# CHECK imm-only-ptr-to-code: a symbol classified as code whose ONLY references
# are immediate loads (push/mov imm32, data dd) and never call/jmp/branch (i.e.
# used purely as a *data pointer*) AND whose bytes look like a string. Reference
# kind alone is not enough (function pointers are also imm-only but are valid
# code); the string-shaped payload is what proves the target should be data.
# This is the precise root cause behind the string-as-code regions (e.g. FAC_SMG).
def printable_run_len(a):
    o = a - BASE
    n = 0
    while o + n < len(img) and printable(img[o + n]):
        n += 1
    return n


for nm, addr in defs.items():
    if refcount.get(nm, 0) == 0 or not imm_only.get(nm, False):
        continue
    o = addr - BASE
    if o < 0 or o >= len(codeflag) or not codeflag[o]:
        continue  # target not classified as code -> already data, fine
    run = printable_run_len(addr)
    if run < 8:
        continue  # not string-shaped: likely a real function pointer, skip
    add(
        "ERROR",
        "imm-only-ptr-to-code",
        addr,
        f"{nm} reached only by push/mov/dd (data pointer) but disassembled as "
        f"code; looks like a {run}B string '{preview(addr, run)}'",
    )

# CHECK code-after-term without entry label
_TERM_RE = re.compile(r"^(ret[nf]?|iretd?|hlt|(a32\s+|a16\s+)?jmp)\b")
prev_term = False
since_label = True
for u in units:
    k = u["kind"]
    if k in ("label", "entry"):
        since_label = True
        prev_term = False
        continue
    if u["srcline"] < section_srcline:
        continue
    if k == "comment":
        if is_data_mark(u["src"]):
            prev_term = False
        continue
    if k in ("directive", "pad"):
        continue
    if k == "data":
        prev_term = False
        continue
    if k in ("insn", "insn_db"):
        if prev_term and not since_label:
            add(
                "WARN",
                "code-after-term",
                u["addr"],
                u["src"].split(";")[0].strip()[:50],
            )
        prev_term = bool(_TERM_RE.match(u["src"]))
        since_label = False

# CHECK suspicious-loop and suspicious-insn in one pass over real insn units.
# loopne/loopnz whose target is *forward* (target addr > current addr) are
# essentially never produced by a C compiler; they are a data byte 0xe0 misread
# as an instruction. Backward loopne/loopnz are legitimate polling loops, and
# loop/loope (0xe2/0xe1) are not flagged.
# aaa/aad/aam/aas/daa/das: BCD/ASCII adjust instructions absent from this firmware.
# enter: stack-frame setup instruction not emitted by the Diab compiler.
# into: interrupt-on-overflow (0xce) absent from this firmware.
# add [eax],al: opcode 00 00: zero-filled data region misread as code.
_LOOP_SUSP_RE = re.compile(r"^loopn[ez]\s+(L_0x[0-9a-fA-F]+)\b", re.I)
_SUSP_INSN_RE = re.compile(
    r"^(aaa|aad|aam|aas|daa|das|enter|into|add\s+\[eax\]\s*,\s*al)\b", re.I
)
for u in real:
    if u["kind"] not in ("insn", "insn_db"):
        continue
    src_body = u["src"].split(";")[0].strip()
    m = _LOOP_SUSP_RE.match(src_body)
    if m:
        target_addr = defs.get(m.group(1))
        if target_addr is not None and target_addr > u["addr"]:
            add("WARN", "suspicious-loop", u["addr"], src_body[:60])
    if _SUSP_INSN_RE.match(src_body):
        add("WARN", "suspicious-insn", u["addr"], src_body[:60])

# CHECK str-no-label (ascii data run with no label at start)
for a, ln in runs:
    cf = codeflag[a - BASE : a - BASE + ln]
    if sum(cf) / ln <= 0.30 and a not in labeladdrs and ln >= 12:
        blob = imgslice(a, ln)
        if b" " not in blob:
            continue
        # Allow a label to sit 1-3 bytes before the run start when the
        # intervening bytes are non-printable (e.g. a BEL prefix \x07 that
        # is part of the same string literal but not included in the run).
        prefix_labeled = any(
            (a - k) in labeladdrs and not any(printable(b) for b in imgslice(a - k, k))
            for k in range(1, 4)
        )
        if not prefix_labeled:
            add("INFO", "str-no-label", a, f"{ln}B '{preview(a,ln)}'")

# ── report ──────────────────────────────────────────────────────────────────
SEV_ORDER = {"ERROR": 0, "WARN": 1, "INFO": 2}
findings.sort(key=lambda f: (SEV_ORDER.get(f[0], 9), f[1], f[2]))

by_check = Counter(f"{f[0]}/{f[1]}" for f in findings)
n_err = sum(1 for f in findings if f[0] == "ERROR")
n_warn = sum(1 for f in findings if f[0] == "WARN")
n_info = sum(1 for f in findings if f[0] == "INFO")
print(f"check-classify: {n_err} errors, {n_warn} warnings, {n_info} info")
for k in sorted(by_check):
    print(f"    {by_check[k]:5d}  {k}")

# print ERROR + WARN (skip INFO unless pedantic) up to max-print
shown = 0
for f in findings:
    if f[0] == "INFO" and not args.pedantic:
        continue
    if shown < args.max_print:
        ln = line_for(f[2])
        loc = f"firmware.nasm:{ln}" if ln is not None else "firmware.nasm:?"
        print(f"  {f[0]:5s} {f[1]:16s} 0x{f[2]:08x} {loc:>11s}  {f[3]}")
        shown += 1
remaining = (
    len([f for f in findings if not (f[0] == "INFO" and not args.pedantic)]) - shown
)
if remaining > 0:
    print(f"  ... and {remaining} more")

fatal = n_err + (n_warn if args.pedantic else 0)
if fatal:
    print(
        f"check-classify: FAIL: {fatal} classification problem(s) "
        f"({'errors+warnings' if args.pedantic else 'errors'})"
    )
    sys.exit(1)
print("check-classify: OK")
sys.exit(0)
