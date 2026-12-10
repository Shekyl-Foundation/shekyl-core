#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Constant-time branch gate over a shipped binary (CA-2, CRYPTO_AUDIT.md §2.2).

It reads a release binary built with line tables (`CARGO_PROFILE_RELEASE_DEBUG=line-tables-only`,
the shipped build's code with a line table beside it), attributes every conditional branch to the
source frames inlined at it (`addr2line -i`), and classifies every branch any of whose frames lies in
a SUBJECT, a secret-handling source region:

- `loop`: a back-edge (target inside the function, at or before the branch) on a reviewed line. A
  secret-dependent jump laid out backwards is a back-edge too, so the line must be reviewed;
- `panic`: the taken or fall-through block reaches a panic within a few instructions (a never-taken
  overflow or bounds check), on a reviewed line (the panic test is a heuristic);
- `allowed`: its innermost subject frame (file:line) is in the reviewed allowlist with a reason, and
  the source line still hashes to the entry's LINEHASH (a moved or edited line fails until reviewed);
- `UNCLASSIFIED`: anything else. That fails, unless the subject is `--report-only`.

An enforcing subject that matches no branch at all fails too: a gate asserts its subject exists
(rule 47). Why it reads the shipped binary and not the primitive compiled alone:
`docs/formal/checkct/README.md`, "Scope".

Usage:
  ct_branch_gate.py BINARY ARCH [--subject NAME ...] [--report-only NAME ...] [--allow FILE ...] [--list]
  ct_branch_gate.py --selftest
ARCH: x86_64 | aarch64 | x86_64-pe (windows-gnu) | x86_64-msvc | x86_64-macho | aarch64-macho

Omitting --subject selects the release set. Each subject carries a role — enforce,
report, or caller — and that run enforces the first and reports the second. A
caller-judged subject is absent from the set: the frame that inlined it is judged.
Every binary's release run gates every subject, wherever its region appears. A subject names
the binaries that must contain it (`ca7-spend`: the three that build a spend, the GUI wallet's
included), by file name; elsewhere a subject with no branch is not a failure, and a branch it does
have is judged like any other.
--report-only requires --subject; passing it alone is an error, so one flag cannot
narrow a release run. A caller that names --subject owns its set (the tunnel gates
fips203 only).

x86_64-msvc reads a PE linked by MSVC's toolchain, whose line tables are in the PDB beside it (the
path the PE records). LLVM's `llvm-symbolizer` reads it with LLVM's native PDB reader, which needs no
Windows component. The image has no symbol table, so functions are the ranges of its exception
directory (`.pdata`), read from the PE itself, and panic entry points are the call targets the PDB
names as panics.
"""

import argparse
import collections
import contextlib
import dataclasses
import enum
import hashlib
import io
import os
import re
import subprocess
import sys
import tempfile


class Role(enum.Enum):
    """How a run that names no --subject treats a subject.

    ENFORCE fails the run on an unclassified branch, and when the subject matches
    no branch. REPORT is printed and does not fail the run. CALLER is not a
    release subject: the frame that inlined it is judged.
    """

    ENFORCE = "enforce"
    REPORT = "report"
    CALLER = "caller"


@dataclasses.dataclass(frozen=True)
class Subject:
    """A secret-handling source region and the role the release run gives it.

    `pattern` is the compiled regex addr2line paths are matched against.
    `role` is a Role. A string cannot stand in for one: constructing a subject
    is where a new region chooses how the release run treats it.
    `required_in` names the shipped binaries that must contain the region, by
    file name without `.exe`: a non-empty subset of SHIPPED_BINARIES for an
    enforcing or reporting subject, None for a caller-judged one (it is never
    in the release set). Every shipped binary's release run gates the subject
    wherever its region appears. In a binary it names, an enforcing subject
    with no branch fails: the region is missing from a binary that must carry
    it (rule 47). Elsewhere no branch is not a failure, and a branch the region
    does have is judged as in any binary.
    """

    pattern: re.Pattern
    role: Role
    required_in: frozenset = None

    def __post_init__(self):
        if not isinstance(self.pattern, re.Pattern):
            raise TypeError(f"a subject's pattern is a compiled regex, not {type(self.pattern).__name__}")
        if not isinstance(self.role, Role):
            raise TypeError(f"a subject's role is a Role, not {type(self.role).__name__}")
        if self.role is Role.CALLER:
            if self.required_in is not None:
                raise TypeError("a caller-judged subject has no required_in: it is not in the release set")
        elif not (
            isinstance(self.required_in, frozenset)
            and self.required_in
            and self.required_in <= SHIPPED_BINARIES
        ):
            raise TypeError(
                "a release subject's required_in is a non-empty frozenset of SHIPPED_BINARIES names"
            )

    def required(self, binary):
        """Whether the shipped binary `binary` (its file name without `.exe`) must contain this region."""
        return self.required_in is not None and binary in self.required_in


# The shipped binaries, by file name without `.exe` (binary_name): the release plan's four and the
# GUI wallet's executable (`shekyl-wallet`, shekyl-gui-wallet's release job). A release run names a
# binary by its file name, so a name outside this set has no subject it must contain, and the gate
# refuses it rather than pass it on whatever regions it happens to hold.
SPEND_BINARIES = frozenset({"shekyl-cli", "shekyl-wallet-rpc", "shekyl-wallet"})
CRYPTO_BINARIES = SPEND_BINARIES | {"shekyld"}
SHIPPED_BINARIES = CRYPTO_BINARIES | {"shekyl-rpc-tunnel"}


# Secret-handling source regions, by the path addr2line reports. The role is the
# release run's treatment of that subject (CRYPTO_AUDIT.md §2.2). Order within a
# role is the order of the release set; roles are not interleaved in that set.
SUBJECTS = {
    # HelioseleneField's arithmetic (red256/red512/red1, Sub, invert, pow, sqrt) and its wrappers.
    "helioselene-field": Subject(re.compile(r"helioselene/src/field/"), Role.ENFORCE, CRYPTO_BINARIES),
    # Field25519 (shekyl-ed25519's FieldElement over fiat-crypto's curve25519_64), Helios's base field
    # and Selene's scalar field, and the rest of that crate's wrappers; fiat-crypto's own code, inlined.
    "field25519": Subject(
        re.compile(r"/shekyl-ed25519/src/|fiat-crypto-[0-9.]+/src/"), Role.ENFORCE, CRYPTO_BINARIES
    ),
    # ML-KEM (fips203): decapsulation's K-PKE decrypt/encrypt, NTT, compress/decompress, the compare.
    # The RPC tunnel carries it too (the connection's KEM).
    "fips203": Subject(re.compile(r"fips203[^ ]*/src/"), Role.ENFORCE, SHIPPED_BINARIES),
    # ML-DSA (fips204): the coefficient helpers its fork made branch-free.
    # A git dependency (the Shekyl fork) sits at `fips204-<hash>/<rev>/src/`, a registry one at
    # `fips204-<version>/src/`.
    "fips204-helpers": Subject(
        re.compile(r"fips204[^ ]*/src/(?:helpers|high_low)\.rs"), Role.ENFORCE, CRYPTO_BINARIES
    ),
    # shekyl-ec-divisors (FCMP++'s divisor code: `Divisor::merge`, the polynomial arithmetic). Its own
    # selects go through `subtle`; this subject counts the branches its source lines carry.
    "divisors": Subject(re.compile(r"/shekyl-ec-divisors/src/"), Role.ENFORCE, CRYPTO_BINARIES),
    # ff's batch inversion (inlined copies of the field arithmetic).
    "ff-batch": Subject(re.compile(r"/ff-0\.13[^/]*/src/batch\.rs"), Role.ENFORCE, CRYPTO_BINARIES),
    # The prover: the proof system (shekyl-gbp) and its circuit abstraction and EC gadgets, and the
    # FCMP++ membership proof.
    "prover": Subject(
        re.compile(r"/shekyl-(?:gbp|gbp-circuit|ec-gadgets|fcmp-membership)/src/"),
        Role.ENFORCE,
        CRYPTO_BINARIES,
    ),
    # ML-DSA signing (fips204), all of it (the `fips204-helpers` subject is its old, narrower form).
    "fips204": Subject(re.compile(r"fips204[^ ]*/src/"), Role.ENFORCE, CRYPTO_BINARIES),
    # shekyl-multiexp (serai's multi-scalar multiplication, first-party): the prover's constant-time
    # multiexps over secret openings run its `multiexp`/straus/pippenger; its `*_vartime` forms run on
    # public data, or on the inner-product argument's masked vectors (CA-5, CRYPTO_AUDIT.md §5).
    "multiexp": Subject(re.compile(r"/shekyl-multiexp/src/"), Role.ENFORCE, CRYPTO_BINARIES),
    # subtle, when inlined under a subject (ct_ne, conditional_assign): judged by its caller's frame.
    # CA-7's spend-path selection (CRYPTO_AUDIT.md §7): the pass over every held capture body
    # (store/held.rs), the open leaf chunk's slice of the held tail (client/open_tail.rs), and each
    # layer's fixed-width selection, the leaf layer's included (assemble_width.rs). It is gated in
    # every binary; the binaries that build a spend must contain it: the CLI, the wallet RPC server and
    # the GUI wallet (`shekyl-wallet`, shekyl-gui-wallet's executable).
    "ca7-spend": Subject(
        re.compile(r"shekyl-curve-tree/src/(?:store/held|client/open_tail|assemble_width)\.rs"),
        Role.ENFORCE,
        SPEND_BINARIES,
    ),
    "subtle": Subject(re.compile(r"subtle-[0-9.]+/src/"), Role.CALLER),
}
TOOLS = {
    "aarch64": ("aarch64-linux-gnu-objdump", "aarch64-linux-gnu-addr2line"),
    "x86_64": ("objdump", "addr2line"),
    # windows-gnu: a PE with DWARF line tables, read with the mingw-w64 binutils.
    "x86_64-pe": ("x86_64-w64-mingw32-objdump", "x86_64-w64-mingw32-addr2line"),
    # x86_64-apple-darwin: a Mach-O image with its DWARF in a .dSYM beside it (dsymutil), read with
    # the LLVM tools (llvm-addr2line finds <image>.dSYM by itself).
    "x86_64-macho": ("llvm-objdump", "llvm-addr2line"),
    "aarch64-macho": ("llvm-objdump", "llvm-addr2line"),
    # x86_64-pc-windows-msvc: a PE whose line tables are in its PDB (LLVM's native PDB reader).
    # llvm-symbolizer, not llvm-addr2line: Visual Studio's LLVM ships the first only. Its GNU
    # output style is addr2line's, byte for byte.
    "x86_64-msvc": ("llvm-objdump", "llvm-symbolizer"),
}
SECTION = {"x86_64-macho": "__text", "aarch64-macho": "__text"}
NM = {"x86_64-pe": "x86_64-w64-mingw32-nm", "x86_64-macho": "llvm-nm", "aarch64-macho": "llvm-nm"}
CONDITIONAL = {
    "aarch64": re.compile(r"^(b\.[a-z]+|cbz|cbnz|tbz|tbnz)$"),
    "x86_64": re.compile(r"^j(?!mp)[a-z]+$"),
    "x86_64-pe": re.compile(r"^j(?!mp)[a-z]+$"),
    "x86_64-macho": re.compile(r"^j(?!mp)[a-z]+$"),
    "aarch64-macho": re.compile(r"^(b\.[a-z]+|cbz|cbnz|tbz|tbnz)$"),
    "x86_64-msvc": re.compile(r"^j(?!mp)[a-z]+$"),
}
# A jump or call operand's target: GNU objdump prints `401234 <f+0x4>`, llvm-objdump `0x401234 <f+0x4>`.
TARGET = re.compile(r"\b(?:0x)?([0-9a-f]+)(?: <|$)")
PANIC_WINDOW = 6
PANIC_NAME = re.compile(r"core::panicking|panic_const|panic_bounds_check|slice_.*_fail|unwrap_failed|expect_failed|handle_alloc_error")
# `path:line`, where the path may begin with a Windows drive (`C:/...`): the line is after the LAST
# colon that is followed by digits or GNU addr2line's `?`.
PATH_LINE = re.compile(r"^(.*):(\d+|\?)(.*)$")


def pe_functions(binary):
    """[(start, end)] virtual addresses of a PE32+'s RUNTIME_FUNCTION entries (its `.pdata`)."""
    import struct

    data = open(binary, "rb").read()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise SystemExit(f"{binary}: not a PE image")
    nsections = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    if struct.unpack_from("<H", data, opt)[0] != 0x20B:
        raise SystemExit(f"{binary}: not PE32+")
    image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    exc_rva, exc_size = struct.unpack_from("<II", data, opt + 112 + 3 * 8)  # data directory 3: exception
    sections = []
    for i in range(nsections):
        off = opt + opt_size + 40 * i
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((va, max(vsize, rawsize), rawptr))
    for va, size, rawptr in sections:
        if va <= exc_rva < va + size:
            base = rawptr + (exc_rva - va)
            break
    else:
        raise SystemExit(f"{binary}: no exception directory")
    out = []
    for i in range(exc_size // 12):
        begin, end, _ = struct.unpack_from("<III", data, base + 12 * i)
        if begin and end > begin:
            out.append((image_base + begin, image_base + end))
    return sorted(set(out))


def disassemble(binary, arch):
    text = subprocess.run(
        [TOOLS[arch][0], "-d", "--no-show-raw-insn", "-C", "-j", SECTION.get(arch, ".text"), binary],
        check=True, capture_output=True, text=True,
    ).stdout
    functions, current = [], None
    if arch == "x86_64-msvc":
        return split_by_ranges(text, pe_functions(binary))
    for line in text.splitlines():
        header = re.match(r"^([0-9a-f]+) <(.+)>:$", line)
        if header:
            current = (int(header.group(1), 16), header.group(2), [])
            functions.append(current)
            continue
        row = re.match(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$", line)
        if row and current is not None:
            current[2].append((int(row.group(1), 16), row.group(2), row.group(3).strip()))
    return functions


def split_by_ranges(text, ranges):
    """The instruction rows of `text`, grouped into the functions `ranges` gives; a row outside every
    range (a leaf function with no unwind entry) goes into a function of its own run of such rows."""
    import bisect

    starts = [r[0] for r in ranges]
    functions, current, key = [], None, None
    for line in text.splitlines():
        row = re.match(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$", line)
        if not row:
            continue
        addr = int(row.group(1), 16)
        i = bisect.bisect_right(starts, addr) - 1
        inside = i >= 0 and addr < ranges[i][1]
        k = ranges[i][0] if inside else ("gap", ranges[i][0] if i >= 0 else 0)
        if k != key:
            key = k
            start = ranges[i][0] if inside else addr
            current = (start, f"fn@{start:#x}", [])
            functions.append(current)
        current[2].append((addr, row.group(2), row.group(3).strip()))
    return functions


def msvc_panic_targets(binary, functions):
    """The call targets the PDB names as panic entry points."""
    targets = set()
    for _, _, body in functions:
        for _, mnemonic, operands in body:
            if mnemonic in ("call", "callq", "jmp"):
                t = re.match(r"^(?:0x)?([0-9a-f]+)\b", operands)
                if t:
                    targets.add(int(t.group(1), 16))
    names = function_names(binary, sorted(targets))
    return {a for a, n in names.items() if PANIC_NAME.search(n)}, {}


def function_names(binary, addresses):
    """addr -> the outermost function name the debug information gives (no inlining)."""
    names = {}
    for start in range(0, len(addresses), 2000):
        chunk = addresses[start:start + 2000]
        out = subprocess.run(
            symbolize_cmd("x86_64-msvc", binary, inlining=False) + [hex(a) for a in chunk],
            check=True, capture_output=True, text=True,
        ).stdout.splitlines()
        for i in range(0, len(out) - 2, 3):
            names[int(out[i], 16)] = out[i + 1]
    return names


def panic_targets(binary, arch="x86_64"):
    """Addresses of panic entry points (by symbol), to recognise GOT-indirect calls too."""
    names = subprocess.run([NM.get(arch, "nm"), "-C", "--defined-only", binary], capture_output=True, text=True).stdout
    panics = set()
    for line in names.splitlines():
        parts = line.split(" ", 2)
        if len(parts) == 3 and PANIC_NAME.search(parts[2]):
            panics.add(int(parts[0], 16))
    got = {}
    if arch.endswith("-macho"):
        return panics, got  # no GOT-relative panic calls to resolve: the panic paths are local symbols
    relocs = subprocess.run(["readelf", "-rW", binary], capture_output=True, text=True).stdout
    for line in relocs.splitlines():
        m = re.match(r"^([0-9a-f]+)\s+[0-9a-f]+\s+R_(?:X86_64|AARCH64)_RELATIVE\s+([0-9a-f]+)", line.strip())
        if m and int(m.group(2), 16) in panics:
            got[int(m.group(1), 16)] = True
    return panics, got


def reaches_panic(body, index, panics, got):
    """Does the block starting at body[index] call a panic within PANIC_WINDOW instructions?"""
    for _, mnemonic, operands in body[index:index + PANIC_WINDOW]:
        if mnemonic in ("call", "callq", "bl"):
            # `call 401234 <f>` (GNU), `callq 0x401234 <f>` (llvm), or a bare `call 0x140001234`
            # where the image has no symbol table (MSVC; its panics come from the PDB).
            direct = re.search(r"\b(?:0x)?([0-9a-f]+)(?: <|$)", operands)
            if direct and int(direct.group(1), 16) in panics:
                return True
            indirect = re.search(r"# ([0-9a-f]+)", operands)
            if indirect and int(indirect.group(1), 16) in got:
                return True
            if re.search(r"panic", operands):
                return True
        if mnemonic in ("ret", "jmp", "b"):
            return False
    return False


def symbolize_cmd(arch, binary, inlining=True):
    """addr2line's `-a -f [-i] -C -e BINARY`, or llvm-symbolizer's GNU-style equivalent."""
    tool = TOOLS[arch][1]
    if os.path.basename(tool).startswith("llvm-symbolizer"):
        return [tool, "--output-style=GNU", "--addresses", "--functions=linkage",
                "--inlining" if inlining else "--no-inlines", "--demangle", f"--obj={binary}"]
    return [tool, "-a", "-f"] + (["-i"] if inlining else []) + ["-C", "-e", binary]


def frames(binary, arch, addresses):
    result = {}
    for start in range(0, len(addresses), 2000):
        chunk = addresses[start:start + 2000]
        out = subprocess.run(
            symbolize_cmd(arch, binary) + [hex(a) for a in chunk],
            check=True, capture_output=True, text=True,
        ).stdout.splitlines()
        current, i = None, 0
        while i < len(out):
            if re.match(r"^0x[0-9a-f]+$", out[i]):
                current = int(out[i], 16)
                result[current] = []
                i += 1
                continue
            result[current].append((out[i], out[i + 1].replace("\\", "/")))
            i += 2
    return result


def load_allowlist(paths):
    """Every reviewed row of the files in `paths`, as {key: {linehash: reason}}."""
    return merged_rows(row for path in paths for row in allowlist_rows(path))


def load_one(path):
    """The reviewed rows of one file, as {key: {linehash: reason}}."""
    return merged_rows(allowlist_rows(path))


def allowlist_rows(path):
    """Each KEY<TAB>LINEHASH<TAB>REASON row of `path`, with where it stands (`path:lineno`).

    LINEHASH binds the entry to the reviewed source text. A key may repeat with different hashes:
    a line-0 key (`<file>:0`) is bound to the line that inlined it, and one function is inlined
    from several lines; with nothing inlining it, to its function's name (`function_hash`)."""
    with open(path, encoding="utf-8") as rows:
        for lineno, line in enumerate(rows, 1):
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 3 or not re.fullmatch(r"[0-9a-f]{12}", parts[1]) or not parts[2].strip():
                raise SystemExit(f"allowlist entry is not KEY<TAB>LINEHASH<TAB>REASON: {line}")
            yield f"{path}:{lineno}", parts[0], parts[1], parts[2]


def merged_rows(rows):
    """{key: {linehash: reason}} from `allowlist_rows` output.

    A (key, linehash) pair is one reviewed line and has one reason. A second row for it, in the
    same file or another, is refused with both places named: kept, one reason would silently
    replace the other."""
    allowed, first_seen = {}, {}
    for where, key, linehash, reason in rows:
        first = first_seen.setdefault((key, linehash), where)
        if first != where:
            raise SystemExit(f"allowlist entry {key} {linehash} is reviewed twice, at {first} and {where}: keep one row")
        allowed.setdefault(key, {})[linehash] = reason
    return allowed


def line_hash(text):
    return hashlib.sha256(text.strip().encode()).hexdigest()[:12]


_SOURCE = {}


def source_line(path_line):
    """The source text at `path:line` as addr2line reported it, or None if the file can't be read."""
    m = PATH_LINE.match(path_line)
    if not m or not m.group(2).isdigit():
        return None
    path = m.group(1)
    if path not in _SOURCE:
        try:
            _SOURCE[path] = open(path, encoding="utf-8", errors="replace").read().split("\n")
        except OSError:
            _SOURCE[path] = None
    lines = _SOURCE[path]
    n = int(m.group(2))
    return lines[n - 1] if lines and 0 < n <= len(lines) else None


LEGACY_ESCAPES = {"SP": "@", "BP": "*", "RF": "&", "LT": "<", "GT": ">", "LP": "(", "RP": ")", "C": ","}


def legacy_decoded(name):
    """Rust's legacy symbol escapes decoded: `Fcmp$LT$C$GT$` is `Fcmp<C>`, `..` is `::`, `$u20$` a
    space. GNU's demangler decodes them; the LLVM tools the Mach-O mode reads with do not."""
    name = re.sub(r"(^|::|\.\.)_\$", r"\1$", name)
    name = re.sub(r"\$u([0-9a-f]{2})\$", lambda m: chr(int(m.group(1), 16)), name)
    name = re.sub(r"\$([A-Z]{1,2})\$", lambda m: LEGACY_ESCAPES.get(m.group(1), m.group(0)), name)
    return name.replace("..", "::")


def v0_as_legacy(name):
    """A v0-mangled Rust name (rustc 1.97's default) spelled as the legacy demangling spells it.

    v0 writes an inherent method as `<crate::S<T>>::go` and a closure as `{closure#0}`; legacy
    writes `crate::S<T>::go` and `{{closure}}`. Read with the generic-argument stripping below,
    the v0 receiver bracket would go as if it were a generic argument and leave `::go`: every
    inherent method of that name would share one binding. So a bracket that opens a path (at the
    start, or after `<` or a space) and is neither `<S as Trait>` nor `<impl …>` is unwrapped, and
    a v0 closure is spelled as legacy spells it. A legacy name passes unchanged."""
    name = re.sub(r"\{closure#\d+\}", "{{closure}}", name)
    opens, drop = [], set()
    for i, c in enumerate(name):
        if c == "<":
            opens.append(i)
        elif c == ">" and opens and name[i - 1] != "-":
            start = opens.pop()
            if start > 0 and name[start - 1] not in "< ":
                continue
            inner = re.sub(r"<[^<>]*>", "", name[start + 1:i])
            while re.search(r"<[^<>]*>", inner):
                inner = re.sub(r"<[^<>]*>", "", inner)
            if not inner.startswith("impl ") and " as " not in inner:
                drop.update((start, i))
    return "".join(c for i, c in enumerate(name) if i not in drop)


def function_hash(name):
    """A line-0 frame's binding when nothing inlined it: its function's name, with Rust's legacy
    escapes decoded, v0's spelling made legacy's (`v0_as_legacy`), generic arguments, a trailing
    `::h<hash>` and MSVC's `impl$N` numbering removed, hashed as a line is.

    Only generic arguments go. A qualified receiver (`<S as Trait>::go`) and an impl path
    (`<impl Trait for S>::go`) are angle-bracketed too, but they say which implementation the
    function is, so they stay: two implementations in one file never share a binding."""
    name = re.sub(r"::h[0-9a-f]{16}$", "", v0_as_legacy(legacy_decoded(name.strip())))
    kept = []

    def generic_or_kept(group):
        inner = group.group(0)[1:-1]
        if inner.startswith("impl ") or " as " in inner:
            kept.append(group.group(0))
            return f"\x00{len(kept) - 1}\x00"
        return ""

    while True:
        stripped = re.sub(r"<[^<>]*>", generic_or_kept, name)
        if stripped == name:
            break
        name = stripped
    while "\x00" in name:
        name = re.sub(r"\x00(\d+)\x00", lambda k: kept[int(k.group(1))], name)
    name = re.sub(r"(?:::){2,}", "::", name).removesuffix("::")
    name = re.sub(r"impl\$\d+", "impl", name)
    return line_hash("fn " + name)


def line_matches(path_line, expected):
    """Does the text at path_line hash to one of `expected` (a hash, or a collection of hashes)?"""
    text = source_line(path_line)
    if text is None:
        return False
    h = line_hash(text)
    return h == expected if isinstance(expected, str) else h in expected


def short(path_line):
    """`<crate dir>/src/<path>:<line>`, the crate dir being the segment before the LAST `/src/`.

    Registry crates sit under cargo's own `registry/src/`, so the first `/src/` is not the crate's.
    """
    m = PATH_LINE.match(path_line)
    path, rest = (m.group(1), m.group(2) + m.group(3)) if m else (path_line, "")
    if "/src/" in path:
        head, tail = path.rsplit("/src/", 1)
        return f"{head.rsplit('/', 1)[-1]}/src/{tail}:{rest.split(' ')[0]}"
    return path_line


def classify(branches, where, subjects, allowed, want_list=False, report_only=(), symbol_names=True):
    """Classify each branch by the first subject frame inlined at it.

    `branches`: (addr, function name, is back-edge, reaches panic, mnemonic). `symbol_names`: the
    function name is the image's symbol for it. It is not on MSVC, whose image has no symbol table:
    there a function is a `.pdata` range, named by its address;
    `where`: addr -> [(function, "path:line"), ...] innermost first (addr2line -i order).
    Returns (tally, unclassified, examples, listing)."""
    tally = {s: collections.Counter() for s in subjects}
    unclassified = collections.Counter()
    examples = {}
    listing = []
    for addr, name, back, panic, mnemonic in branches:
        fs = where.get(addr, [])
        hit = [(s, f) for f in fs for s in subjects if SUBJECTS[s].pattern.search(f[1])]
        if not hit:
            continue
        # The innermost frame of an ENFORCING subject takes the branch, wherever it sits in the
        # inline stack: a report-only subject's code inlined into the field is still the field's
        # branch. So what is enforced never depends on which report-only subjects a run names.
        enforcing = [h for h in hit if h[0] not in report_only]
        subject, frame = (enforcing or hit)[0]
        key = short(frame[1])
        # Line 0: code the compiler emitted with no source line (in an inlined function, often its
        # bounds checks); llvm-addr2line prints it as `:0`, GNU addr2line as `:?`. It has no text to
        # hash, so it is reviewed as `<file>:0`, bound to the text of the line that inlined it (the
        # next frame out). The tools name such a frame's function differently, so the key carries
        # none. With no outer frame (the line-0 code is the function's own, not inlined), it is
        # bound to its function instead: the hash of the function's name with generics stripped
        # (`function_hash`), which needs the function's qualified name. With no outer frame, the
        # frame's function is the branch's own. On ELF, Mach-O and PE the name comes from the
        # symbol table, because a PE frame names only `verify<…>`. MSVC has no symbol table; its
        # frame name comes from the PDB, which is qualified.
        bind = None
        if re.search(r":(?:0|\?)(?:\D|$)", frame[1]):
            key = re.sub(r":\?$", ":0", key.split(" ")[0])
            outer = fs[fs.index(frame) + 1][1] if fs.index(frame) + 1 < len(fs) else None
            if outer:
                frame = (frame[0], outer)
            else:
                bind = function_hash(name if symbol_names else frame[0])
        # A back-edge is a loop only on a reviewed line: a secret-dependent jump laid out backwards
        # is a back-edge too (53 of CA-2's carry jumps at red.rs were). A never-taken panic passes
        # only on a reviewed line too: the six-instruction panic test is a heuristic.
        ok = key in allowed and (line_matches(frame[1], allowed[key]) if bind is None else bind in allowed[key])
        if back and ok:
            cls = "loop"
        elif panic and ok:
            cls = "panic"
        elif ok:
            cls = "allowed"
        else:
            cls = "UNCLASSIFIED"
            tag = (" (back-edge)" if back else "") + (" (panic)" if panic else "") + (" (line changed)" if key in allowed else "")
            unclassified[(subject, key + tag, frame[0].split("::h")[0][-80:])] += 1
            examples.setdefault((subject, key + tag), (hex(addr), name[:100], mnemonic))
        tally[subject][cls] += 1
        if want_list and cls not in ("loop", "panic", "allowed"):
            text = source_line(frame[1])
            h = bind if bind is not None else (line_hash(text) if text is not None else "no-source")
            listing.append((subject, cls, hex(addr), mnemonic, key, h, name[:90]))
    return tally, unclassified, examples, listing


def verdict(tally, unclassified, examples, listing, subjects, report_only, out=print, optional=()):
    """Print the tallies and return the exit code: unclassified branches in an enforcing subject,
    or an enforcing subject with no branch at all, fail. `optional` names subjects this binary need
    not contain: no branch there is not a failure."""
    for s in subjects:
        t = tally[s]
        mode = " (report-only)" if s in report_only else ""
        if s in optional and sum(t.values()) == 0:
            mode += " (not in this binary)"
        out(f"  {s:<17} loop={t['loop']} panic={t['panic']} allowed={t['allowed']} UNCLASSIFIED={t['UNCLASSIFIED']}{mode}")
    for (subject, key, fn), n in sorted(unclassified.items(), key=lambda x: (-x[1], x[0])):
        ex = examples[(subject, key)]
        label = "REPORTED" if subject in report_only else "UNCLASSIFIED"
        out(f"  {label} {subject} {key} x{n}  ({fn}; e.g. {ex[2]} at {ex[0]} in {ex[1]})")
    for row in listing:
        out("  list " + " ".join(map(str, row)))
    enforcing = [s for s in subjects if s not in report_only]
    missing = [s for s in enforcing if sum(tally[s].values()) == 0 and s not in optional]
    if missing:
        out(f"FAIL: no branch attributed to subject(s) {missing}: is the subject in this binary?")
        return 1
    if any(subject not in report_only for (subject, _, _) in unclassified):
        out("FAIL: unclassified conditional branch(es) in a secret-handling subject")
        return 1
    out("PASS")
    return 0


def binary_name(path):
    """A binary's name as `Subject.required_in` spells it: the file name without `.exe`."""
    name = os.path.basename(path)
    return name[:-4] if name.endswith(".exe") else name


class SubjectSelectionError(Exception):
    """The flags do not name a usable subject set."""


def release_subjects():
    """Return (names, report_only) for a run that names no --subject.

    `names` is every ENFORCE subject, then every REPORT subject, each group in
    SUBJECTS order: every binary's release run gates all of them. CALLER
    subjects are absent. `report_only` is the REPORT names.
    """
    enforcing = [name for name, subject in SUBJECTS.items() if subject.role is Role.ENFORCE]
    report = [name for name, subject in SUBJECTS.items() if subject.role is Role.REPORT]
    return enforcing + report, set(report)


def optional_subjects(named, binary):
    """The release-set subjects `binary` need not contain (a file name; None: none is optional).

    A subject a caller names with --subject is required: the caller asked for it.
    """
    if named is not None:
        return set()
    return {name for name in release_subjects()[0] if not SUBJECTS[name].required(binary)}


def select_subjects(named, report_only):
    """Return (subjects, report_only) for a run.

    `named` is the --subject list, or None when the caller passed none.
    `report_only` is the --report-only list.

    None selects the release set. --report-only with no --subject is an error:
    that flag names the caller's own set. A list is used as given, and each
    --report-only name is added to it. An empty result, or a name that is not a
    subject, is an error.
    """
    report_only = list(report_only or [])
    if named is None:
        if report_only:
            raise SubjectSelectionError(
                "--report-only names a caller's own set; pass --subject, "
                "or omit both for the release set"
            )
        subjects, report = release_subjects()
    else:
        named = list(named)
        subjects = named + [name for name in report_only if name not in named]
        report = set(report_only)
    if not subjects:
        raise SubjectSelectionError("the subject set is empty")
    unknown = [name for name in subjects if name not in SUBJECTS]
    if unknown:
        raise SubjectSelectionError(f"unknown subject(s): {', '.join(unknown)}")
    return subjects, report


def parser():
    """The command line. Omitting --subject selects the release set."""
    names, report = release_subjects()
    enforcing = ", ".join(name for name in names if name not in report)
    reporting = ", ".join(name for name in names if name in report)
    command = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    command.add_argument("binary", nargs="?")
    command.add_argument("arch", nargs="?", choices=sorted(TOOLS))
    command.add_argument(
        "--subject",
        action="append",
        choices=sorted(SUBJECTS),
        help=(
            "subject to gate; may repeat. Omit this and --report-only for the release set "
            f"(enforce {enforcing}; report {reporting})"
        ),
    )
    command.add_argument(
        "--report-only",
        action="append",
        default=[],
        choices=sorted(SUBJECTS),
        help="with --subject, a subject that is printed and does not fail the run. Requires --subject",
    )
    command.add_argument("--allow", action="append", default=[], help="allowlist file; may repeat")
    command.add_argument("--list", action="store_true", help="print every unclassified branch with its frames")
    command.add_argument("--selftest", action="store_true")
    return command


def selftest():
    """Plant source files and synthetic branches; require each rule to hold."""
    ok = True
    # Independent of SUBJECTS. A role change or a dropped name fails here until
    # this list is edited on purpose.
    release_names = (
        "helioselene-field",
        "field25519",
        "fips203",
        "fips204-helpers",
        "divisors",
        "ff-batch",
        "prover",
        "fips204",
        "multiexp",
        "ca7-spend",
    )
    # CA-5 (Rick, 2026-11-30): the prover, the rest of fips204 and multiexp enforce once reviewed.
    release_report = frozenset()
    caller_judged = frozenset({"subtle"})
    enforcing = tuple(name for name in release_names if name not in release_report)
    by_role = {role: [] for role in Role}
    roles_are_roles = True
    for name, subject in SUBJECTS.items():
        if subject.role not in by_role:
            roles_are_roles = False
            continue
        by_role[subject.role].append(name)
    got_names, got_report = select_subjects(None, [])
    # The shipped binaries that must contain each release subject, by file name, spelled here
    # independently of SUBJECTS, as release_names is (Rick, 2026-12-10: the named list is the
    # binaries that must contain the region; every binary that contains it is gated). The binaries
    # that build a spend: the CLI, the wallet RPC server and the GUI wallet's executable. The
    # daemon carries every other subject; the RPC tunnel carries ML-KEM alone.
    spend_binaries = frozenset({"shekyl-cli", "shekyl-wallet-rpc", "shekyl-wallet"})
    crypto_binaries = spend_binaries | {"shekyld"}
    shipped = crypto_binaries | {"shekyl-rpc-tunnel"}
    expected_required_in = {
        name: (spend_binaries if name == "ca7-spend" else shipped if name == "fips203" else crypto_binaries)
        for name in release_names
    }
    optional_by_binary = {b: optional_subjects(None, b) for b in sorted(shipped)}
    named_daemon_optional = optional_subjects(["ca7-spend"], "shekyld")
    bad_binaries = []
    for binaries in (None, frozenset(), {"shekyl-cli"}, frozenset({"shekyl-cli.exe"}),
                     frozenset({"shekyl-cli", "renamed-copy"})):
        try:
            Subject(re.compile("x"), Role.ENFORCE, binaries)
            bad_binaries.append(False)
        except TypeError:
            bad_binaries.append(True)
    caller_with_binaries = False
    try:
        Subject(re.compile("x"), Role.CALLER, shipped)
    except TypeError:
        caller_with_binaries = True
    unlisted_status = None
    unlisted_err = io.StringIO()
    with contextlib.redirect_stderr(unlisted_err):
        try:
            unlisted_status = main(["dir/renamed-copy.exe", "x86_64"])
        except SystemExit as err:
            unlisted_status = err.code
        except Exception:
            # The name was not refused, and the run went on to read a binary.
            unlisted_status = None
    named_subjects, named_report = select_subjects(["fips203"], [])
    added_subjects, added_report = select_subjects(["helioselene-field"], ["prover"])
    empty_text = None
    try:
        select_subjects([], [])
    except SubjectSelectionError as err:
        empty_text = str(err)
    unknown_text = None
    try:
        select_subjects(["not-a-subject"], [])
    except SubjectSelectionError as err:
        unknown_text = str(err)
    bad_role = False
    try:
        Subject(re.compile("x"), "enforce")
    except TypeError:
        bad_role = True
    omitted = parser().parse_args(["bin", "x86_64"])
    # The action's help, not the wrapped --help rendering: textwrap splits on
    # the hyphens in flag names, so the rendered text is not the sentence.
    option_help = {
        action.option_strings[0]: action.help or ""
        for action in parser()._actions if action.option_strings
    }
    report_only_status = None
    report_only_err = io.StringIO()
    with contextlib.redirect_stderr(report_only_err):
        try:
            report_only_status = main(["missing-bin", "x86_64", "--report-only", "prover"])
        except SystemExit as err:
            report_only_status = err.code
        except Exception:
            # Selection did not refuse, and the run went on to read a binary.
            report_only_status = None
    release_cases = [
        ("no --subject selects the pinned release set",
         got_names == list(release_names) and got_report == set(release_report)),
        ("roles partition the subjects into that set",
         roles_are_roles
         and tuple(by_role[Role.ENFORCE]) == enforcing
         and frozenset(by_role[Role.REPORT]) == release_report
         and frozenset(by_role[Role.CALLER]) == caller_judged
         and set(SUBJECTS) == set(release_names) | set(caller_judged)),
        ("a subject role is a Role", bad_role),
        ("a release subject's required_in is a non-empty set of shipped binary names", all(bad_binaries)),
        ("a caller-judged subject names no binaries", caller_with_binaries),
        ("the shipped binaries are the release plan's four and the GUI wallet's",
         SHIPPED_BINARIES == shipped),
        ("each release subject names the binaries that must contain it",
         {n: SUBJECTS[n].required_in for n in release_names} == expected_required_in),
        ("the spend path must be in every binary that builds a spend, the GUI wallet's included",
         SUBJECTS["ca7-spend"].required_in == spend_binaries),
        ("a subject is optional only in a binary it does not name",
         all(optional_by_binary[b] == set() for b in spend_binaries)
         and optional_by_binary["shekyld"] == {"ca7-spend"}
         and optional_by_binary["shekyl-rpc-tunnel"] == set(release_names) - {"fips203"}),
        ("the release set refuses a binary that is not shipped, before reading it",
         unlisted_status == 2 and "renamed-copy is not a shipped binary" in unlisted_err.getvalue()),
        ("a named subject is required whatever the binary", named_daemon_optional == set()),
        ("a binary's name drops .exe and its directory",
         binary_name("C:/x/shekyl-cli.exe") == "shekyl-cli" and binary_name("a/b/shekyld") == "shekyld"),
        ("omitting --subject leaves the flag unset",
         omitted.subject is None and omitted.report_only == []),
        ("the --subject help states the release default",
         "Omit this and --report-only for the release set" in option_help["--subject"]
         and all(name in option_help["--subject"] for name in release_names)
         and "subtle" not in option_help["--subject"]
         and option_help["--report-only"].endswith("Requires --subject")),
        ("a named subject owns the set",
         named_subjects == ["fips203"] and named_report == set()),
        ("--report-only adds to a named set and does not enforce it",
         added_subjects == ["helioselene-field", "prover"] and added_report == {"prover"}),
        ("--report-only without --subject fails before the binary is read",
         report_only_status == 2 and "pass --subject" in report_only_err.getvalue()),
        ("an empty subject list is an error", empty_text == "the subject set is empty"),
        ("an unknown subject is an error",
         unknown_text is not None and unknown_text.startswith("unknown subject(s):")),
    ]
    for name, passed in release_cases:
        print(f"selftest: {name}: {'as required' if passed else 'WRONG'}")
        ok &= passed
    with tempfile.TemporaryDirectory() as t:
        src = os.path.join(t, "shekyl-helioselene", "src", "field", "verified")
        os.makedirs(src)
        red = os.path.join(src, "red.rs")
        lines = ["fn red512() {", "    let carry = carry.wrapping_neg();", "    for j in 0..4 {", "    }", "}"]
        open(red, "w").write("\n".join(lines) + "\n")
        key = lambda n: f"shekyl-helioselene/src/field/verified/red.rs:{n}"
        allowed = {key(3): {line_hash(lines[2]): "loop over a fixed count"}}
        # Frames carry `/` on every host, as frames() normalises them.
        redp = red.replace(os.sep, "/")
        fr = lambda n: [("red512", f"{redp}:{n}")]
        subj = ["helioselene-field"]

        def run(branches, where, allow=allowed, report_only=(), subjects=subj, symbol_names=True, optional=()):
            res = classify(branches, where, subjects, allow, report_only=set(report_only),
                           symbol_names=symbol_names)
            return verdict(*res, subjects, set(report_only), out=lambda *_: None, optional=set(optional))

        cases = [
            ("a carry jump on an unreviewed line fails", run([(1, "f", False, False, "jb")], {1: fr(2)}) == 1),
            ("a back-edge on an unreviewed line fails", run([(1, "f", True, False, "jb")], {1: fr(2)}) == 1),
            ("a back-edge on a reviewed line passes", run([(1, "f", True, False, "jne")], {1: fr(3)}) == 0),
            ("a reviewed key whose text changed fails",
             run([(1, "f", True, False, "jne")], {1: fr(3)}, {key(3): {"000000000000": "stale"}}) == 1),
            ("an enforcing subject with no branch fails", run([], {}) == 1),
            ("a subject the binary need not contain passes with no branch",
             run([], {}, optional=subj) == 0),
            ("a subject the binary need not contain still fails on an unreviewed branch",
             run([(1, "f", False, False, "jb")], {1: fr(2)}, optional=subj) == 1),
            ("a report-only subject's unclassified branch does not fail",
             run([(1, "f", True, False, "jne")], {1: fr(3)}) == 0
             and run([(2, "g", False, False, "jb")], {2: [("p", "/x/shekyl-fcmp-membership/src/lib.rs:9")]},
                     report_only=("prover",), subjects=["helioselene-field", "prover"]) == 1
             and run([(1, "f", True, False, "jne"), (2, "g", False, False, "jb")],
                     {1: fr(3), 2: [("p", "/x/shekyl-fcmp-membership/src/lib.rs:9")]},
                     report_only=("prover",), subjects=["helioselene-field", "prover"]) == 0),
            ("a line-0 frame binds to the line that inlined it",
             run([(1, "f", False, False, "jb")], {1: [("inner", f"{redp}:0"), ("outer", f"{redp}:3")]},
                 {key(0): {line_hash(lines[2]): "bounds check inlined at line 3"}}) == 0),
        ]
        fh = function_hash("crate::m::S<C>::verify")
        own = {key(0): {fh: "the function's own line-0 code"}}
        cases.append(("a line-0 frame with no outer frame binds to its function",
                      run([(1, "crate::m::S<C>::verify", False, False, "jb")],
                          {1: [("crate::m::S<C>::verify", f"{redp}:0")]}, own) == 0
                      and run([(1, "crate::m::S<C>::prove", False, False, "jb")],
                              {1: [("crate::m::S<C>::prove", f"{redp}:0")]}, own) == 1
                      and function_hash("crate::m::S<other::T<U>>::verify::h0123456789abcdef") == fh
                      and function_hash("crate::m::S$LT$other..T$LT$U$GT$$GT$::verify::h0123456789abcdef") == fh))
        trait_fh = function_hash("<crate::m::S<C,R> as crate::t::Tr>::go")
        cases.append(("a line-0 function binding reads the symbol table, not the frame's bare PE name",
                      run([(1, "crate::m::S<C>::verify", False, False, "je")],
                          {1: [("verify<other::T>", f"{redp}:0")]}, own) == 0))
        cases.append(("an MSVC line-0 function binding reads the PDB frame, not the .pdata label",
                      run([(1, "fn@0x140001000", False, False, "je")],
                          {1: [("crate::m::S<other::T>::verify", f"{redp}:0")]}, own,
                          symbol_names=False) == 0))
        cases.append(("two implementations of one method keep distinct bindings",
                      function_hash("<crate::Public as crate::Trait>::go") != function_hash("<crate::Secret as crate::OtherTrait>::go")
                      and function_hash("<crate::Public as crate::Trait>::go") != function_hash("<crate::Public as crate::OtherTrait>::go")
                      and function_hash("m::<impl crate::Tr for m::A<u8>>::go") != function_hash("m::<impl crate::Tr for m::B<u8>>::go")
                      and function_hash("m::<impl crate::Tr for m::A<u8>>::go") == function_hash("m::<impl crate::Tr for m::A<u16>>::go")
                      and function_hash("<crate::S<C> as crate::Tr<X>>::go") == function_hash("<crate::S<D> as crate::Tr<Y>>::go")
                      and function_hash("crate::f::<u32>") == function_hash("crate::f")))
        cases.append(("a v0 name binds as its legacy spelling does",
                      function_hash("<crate::m::S<other::T<U>>>::verify::<R>") == fh
                      and function_hash("<crate::m::S<C,R> as crate::t::Tr>::go") == trait_fh
                      and function_hash("<crate::m::S<X>>::go::{closure#1}") == function_hash("crate::m::S<C>::go::{{closure}}")
                      and function_hash("<<crate::O>::f<crate::m::S<X>>::{closure#0} as core::ops::FnOnce<()>>::call_once")
                      == function_hash("<crate::O::f<C>::{{closure}} as core::ops::FnOnce<()>>::call_once")
                      and function_hash("m::<impl crate::Tr for m::A<u8>>::go") == function_hash("m::<impl crate::Tr for m::A<u16>>::go")))
        cases.append(("two v0 inherent methods of one name keep distinct bindings",
                      function_hash("<crate::a::Public<X>>::verify::<R>") != function_hash("<crate::b::Secret<X>>::verify::<R>")
                      and function_hash("<crate::a::Public<X>>::verify") != function_hash("crate::verify")))
        cases.append(("a Mach-O name's legacy escapes decode to the GNU demangling",
                      function_hash("_$LT$crate..m..S$LT$C$C$R$GT$$u20$as$u20$crate..t..Tr$GT$::go::h0123456789abcdef") == trait_fh))
        cases.append(("an enforcing frame outside a report-only innermost frame is enforced",
                      run([(1, "f", False, False, "jb")],
                          {1: [("p", "/x/shekyl-fcmp-membership/src/lib.rs:9"), ("red512", f"{redp}:2")]},
                          report_only=("prover",), subjects=["helioselene-field", "prover"]) == 1
                      and run([(1, "f", True, False, "jne")],
                              {1: [("p", "/x/shekyl-fcmp-membership/src/lib.rs:9"), ("red512", f"{redp}:3")]},
                              report_only=("prover",), subjects=["helioselene-field", "prover"]) == 0))
        # MSVC: a drive-letter path keys and reads like a POSIX one; .pdata ranges split the
        # disassembly, and a row outside every range is a function of its own.
        drive = redp
        cases.append(("a drive-letter path keys like a POSIX one",
                      short("C:/r/.cargo/registry/src/i/fips203-0.5.0/src/k_pke.rs:260") == "fips203-0.5.0/src/k_pke.rs:260"
                      and short("D:/a/rust/shekyl-helioselene/src/field/mod.rs:0") == "shekyl-helioselene/src/field/mod.rs:0"
                      and source_line(f"{drive}:3") == lines[2]))
        text = "\n".join(["0000000140001000 <.text>:", "140001000: push %rbx", "140001004: jb 0x140001000",
                           "140001010: ret", "140001020: jne 0x140001020", "140001030: nop"])
        parts = split_by_ranges(text, [(0x140001000, 0x140001011), (0x140001030, 0x140001031)])
        listed = os.path.join(t, "a.tsv"), os.path.join(t, "b.tsv")
        row = f"{key(3)}\t{line_hash(lines[2])}\tloop over a fixed count\n"
        other = f"{key(3)}\t{line_hash(lines[1])}\tanother line's text\n"

        def refused(*texts):
            for path, text in zip(listed, texts):
                open(path, "w").write(text)
            try:
                load_allowlist(listed[:len(texts)])
            except SystemExit:
                return True
            return False
        cases.append(("a reviewed line listed twice is refused, in one file or across two",
                      refused(row + row) and refused(row, row)
                      and not refused(row + other) and not refused(row, other)))
        cases.append(("pdata ranges split the disassembly",
                      [(f[0], len(f[2])) for f in parts] == [(0x140001000, 3), (0x140001020, 1), (0x140001030, 1)]))
    for name, passed in cases:
        print(f"selftest: {name}: {'as required' if passed else 'WRONG'}")
        ok &= passed
    return 0 if ok else 1


def main(argv=None):
    command = parser()
    a = command.parse_args(argv)
    if a.selftest:
        return selftest()
    if not a.binary or not a.arch:
        command.error("BINARY and ARCH are required")
    try:
        subjects, report_only = select_subjects(a.subject, a.report_only)
    except SubjectSelectionError as err:
        command.error(str(err))
    if a.subject is None and binary_name(a.binary) not in SHIPPED_BINARIES:
        command.error(
            f"{binary_name(a.binary)} is not a shipped binary ({', '.join(sorted(SHIPPED_BINARIES))}): "
            "the release set reads which subjects a binary must contain from its file name; "
            "name the subjects with --subject"
        )
    optional = optional_subjects(a.subject, binary_name(a.binary))
    allowed = load_allowlist(a.allow)
    functions = disassemble(a.binary, a.arch)
    if a.arch == "x86_64-msvc":
        panics, got = msvc_panic_targets(a.binary, functions)
    else:
        panics, got = panic_targets(a.binary, a.arch)
    branches = []
    for start, name, body in functions:
        index_of = {addr: i for i, (addr, _, _) in enumerate(body)}
        end = body[-1][0] if body else start
        for i, (addr, mnemonic, operands) in enumerate(body):
            if not CONDITIONAL[a.arch].match(mnemonic):
                continue
            t = TARGET.search(operands)
            target = int(t.group(1), 16) if t else None
            back = target is not None and start <= target <= addr <= end
            panic = reaches_panic(body, i + 1, panics, got) or (
                target in index_of and reaches_panic(body, index_of[target], panics, got))
            branches.append((addr, name, back, panic, mnemonic))
    where = frames(a.binary, a.arch, [b[0] for b in branches])
    if not any(where.values()) or all(f[0][1].startswith("??") for f in where.values() if f):
        print("FAIL: the binary has no line tables")
        return 1
    print(f"{a.arch} {os.path.basename(a.binary)}")
    res = classify(branches, where, subjects, allowed, a.list, report_only,
                   symbol_names=a.arch != "x86_64-msvc")
    return verdict(*res, subjects, report_only, optional=optional)


if __name__ == "__main__":
    sys.exit(main())
