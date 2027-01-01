#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
# All rights reserved.
# BSD-3-Clause
"""A filtered unit can lock a page under its own filter (LS-Q9).

Rick, 2027-01-01 (`SECRET_STORAGE.md` §8): where the tunnel's unit is
exercised, a process under the unit's real `SystemCallFilter` locks a page
and reads it back as locked. This is the CI half of that check; the real
systemd 251 install run owed on #2111 is the other.

Every Linux unit in `contrib/packaging/linux/` that sets
`SystemCallFilter=` is read, and its `SystemCallFilter=`,
`SystemCallErrorNumber=` and `SystemCallArchitectures=` assignments are
passed as they stand to a transient service (`systemd-run`) that runs as
a dynamic user, so the memory-lock limit applies as it does to the unit's
own account. In it, a probe makes every libc call the arena makes on
Linux (`shekyl-locked-pages`, `src/os/unix.rs`): it reads the page length
(`sysconf`) and the lock limit (`getrlimit`), maps three pages (`mmap`),
takes every access from the first and the last (`mprotect`), locks the
middle one (`mlock`), marks it out of core dumps and wiped in a forked
child (`madvise` `MADV_DONTDUMP`, `MADV_WIPEONFORK`), reads its own
`/proc/self/smaps` back, where the page must show `Locked: 4 kB` (the page
size) and the `dd` and `wf` flags, and then unlocks (`munlock`) and unmaps
(`munmap`) as the arena's drop does. Each call must succeed.

The probe's calls are the arena's, and the check holds them so: it reads
the `libc::` calls of `unix.rs` that a Linux build compiles (each item's
`#[cfg]` judged for Linux) and fails, naming the difference either way,
when that set is not the set of `libc.` calls in the probe. A form it
cannot judge (a `use` of `libc`, `cfg!`, `cfg_attr`, a `#[cfg]` inside an
item, a predicate other than `target_os`, `unix`, `windows` and `miri`, a
`libc::` function named without being called) fails the check, naming it.
`--selftest` plants a Linux call, a macOS-only call, a dropped call and each
of those forms, and needs no root.

An empty `SystemCallFilter=` clears the list before it, as systemd reads
it, so a unit's filter is the assignments after its last empty one; a unit
whose filter is empty that way is not filtered.

Runs when a file under `contrib/packaging/` changes, or `unix.rs`, or this
file (so a change to the check runs it); otherwise it says so and passes. A range it
cannot read runs it. On a push to `dev` the range starts at the last
commit this workflow passed on (`push_scope_base.sh`), not at the push's
`before`: a newer push replaces a waiting run, and measured from `before`
the packaging change that run carried would go unchecked.

Rule 47: the tunnel's unit must be among the units read, with a filter
that is not empty. Each unit's probe must print its read-back line and
exit 0. It is also run with `@memlock` taken out of its filter
(`~@memlock`) and filtered calls answered with EPERM
(`SystemCallErrorNumber=EPERM`), and that run must print the probe's own
`mlock refused: errno 1` and exit 1: any other failure, a launch that
never reached `mlock` among them, fails the check.
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
import time
from pathlib import Path

UNIT_DIR = "contrib/packaging/linux"
TUNNEL = "shekyl-rpc-tunnel.service"
SETTINGS = ("SystemCallFilter", "SystemCallErrorNumber", "SystemCallArchitectures")
UNIX_RS = "rust/shekyl-locked-pages/src/os/unix.rs"
TRIGGERS = ("contrib/packaging/", "scripts/ci/check_unit_filter_locks.py", UNIX_RS)
# The negative run: @memlock out of the filter, filtered calls answered EPERM.
NEGATIVE = ["SystemCallFilter=~@memlock", "SystemCallErrorNumber=EPERM"]
LOCKED = "VmFlags has dd and wf"
REFUSED = "mlock refused: errno 1"

# The probe runs under the unit's filter, so it is passed inline (`-c`) and
# reads nothing from the checkout. Its exit: 0 read back locked, 1 not.
PROBE = r"""
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
size, ptr, num = ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int
class Rlimit(ctypes.Structure):
    _fields_ = [("rlim_cur", ctypes.c_uint64), ("rlim_max", ctypes.c_uint64)]
libc.sysconf.restype, libc.sysconf.argtypes = ctypes.c_long, [num]
libc.getrlimit.argtypes = [num, ctypes.POINTER(Rlimit)]
libc.mmap.restype = ptr
libc.mmap.argtypes = [ptr, size, num, num, num, ctypes.c_long]
libc.mprotect.argtypes = libc.madvise.argtypes = [ptr, size, num]
libc.mlock.argtypes = libc.munlock.argtypes = libc.munmap.argtypes = [ptr, size]
_SC_PAGESIZE, RLIMIT_MEMLOCK = 30, 8
PROT_NONE, PROT_RW, MAP_PRIVATE_ANON = 0, 3, 0x22
MADV_DONTDUMP, MADV_WIPEONFORK = 16, 18
def refused(label):
    print("%s refused: errno %d" % (label, ctypes.get_errno()))
    sys.exit(1)
page = libc.sysconf(_SC_PAGESIZE)
if page <= 0:
    refused("sysconf")
limit = Rlimit()
if libc.getrlimit(RLIMIT_MEMLOCK, ctypes.byref(limit)) != 0:
    refused("getrlimit")
base = libc.mmap(None, 3 * page, PROT_RW, MAP_PRIVATE_ANON, -1, 0)
if base in (None, ctypes.c_void_p(-1).value):
    refused("mmap")
body = base + page
steps = [
    ("mprotect first", lambda: libc.mprotect(base, page, PROT_NONE)),
    ("mprotect last", lambda: libc.mprotect(base + 2 * page, page, PROT_NONE)),
    ("mlock", lambda: libc.mlock(body, page)),
    ("madvise MADV_DONTDUMP", lambda: libc.madvise(body, page, MADV_DONTDUMP)),
    ("madvise MADV_WIPEONFORK", lambda: libc.madvise(body, page, MADV_WIPEONFORK)),
]
for label, call in steps:
    if call() != 0:
        refused(label)
ctypes.memset(body, 0x5A, page)
found, locked, flags = False, None, ""
with open("/proc/self/smaps") as smaps:
    for line in smaps:
        head = line.split()[0]
        if "-" in head and ":" not in head:
            lo, hi = (int(x, 16) for x in head.split("-"))
            found = lo <= body < hi
        elif found and line.startswith("Locked:"):
            locked = int(line.split()[1])
        elif found and line.startswith("VmFlags:"):
            flags = line.split()[1:]
want = page // 1024
if locked != want or "dd" not in flags or "wf" not in flags:
    print("read back: Locked %s kB (want %d), VmFlags %s (want dd, wf)" % (locked, want, " ".join(flags)))
    sys.exit(1)
ctypes.memset(body, 0, page)
if libc.munlock(body, page) != 0:
    refused("munlock")
if libc.munmap(base, 3 * page) != 0:
    refused("munmap")
print("read back: Locked %d kB, VmFlags has dd and wf; unlocked and unmapped" % locked)
"""


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


class Unjudged(Exception):
    """A form in `unix.rs` this check cannot judge; the message names it."""


# A string (a `\` before a newline continues it) or a character literal.
LITERAL = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\\\'])\'', re.S)


def _strip(text: str) -> str:
    """`text` without comments, lines kept in place. A string or character
    literal keeps its text, less what could read as code: `:`, `/` and
    brackets become spaces, so a `cfg` value survives and `"libc::x("` or
    `'{'` in a literal is neither a call nor a nesting."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        if text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append("\n" * text.count("\n", i, end))
            i = end
            continue
        m = LITERAL.match(text, i)
        if m:
            out.append(re.sub(r"[:/{}()\[\];]", " ", m.group(0)))
            i = m.end()
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _items(code: str) -> list[tuple[list[str], str]]:
    """Each top-level item of `code` with the attributes before it."""
    items: list[tuple[list[str], str]] = []
    attrs: list[str] = []
    i, n = 0, len(code)
    while i < n:
        if code[i].isspace():
            i += 1
            continue
        if code.startswith("#[", i) or code.startswith("#![", i):
            depth, j = 0, code.index("[", i)
            while j < n:
                depth += {"[": 1, "]": -1}.get(code[j], 0)
                j += 1
                if depth == 0:
                    break
            if not code.startswith("#!", i):
                attrs.append(code[i:j])
            i = j
            continue
        # An item runs to the `;` or the closing `}` at depth 0.
        depth, j = 0, i
        while j < n:
            c = code[j]
            if c in "{([":
                depth += 1
            elif c in "})]":
                depth -= 1
                if depth == 0 and c == "}":
                    j += 1
                    # `use a::{b, c};` ends at its `;`.
                    while j < n and code[j] in " \t":
                        j += 1
                    if j < n and code[j] == ";":
                        j += 1
                    break
            elif c == ";" and depth == 0:
                j += 1
                break
            j += 1
        items.append((attrs, code[i:j]))
        attrs, i = [], j
    return items


def _on_linux(pred: str) -> bool:
    """Whether the cfg predicate `pred` holds for a Linux build."""
    pred = pred.strip()
    m = re.fullmatch(r"(any|all|not)\s*\((.*)\)", pred, flags=re.S)
    if m:
        parts, depth, start = [], 0, 0
        body = m.group(2)
        for k, c in enumerate(body):
            depth += {"(": 1, ")": -1}.get(c, 0)
            if c == "," and depth == 0:
                parts.append(body[start:k])
                start = k + 1
        parts = [x for x in parts + [body[start:]] if x.strip()]
        values = [_on_linux(x) for x in parts]
        if m.group(1) == "not":
            if len(values) != 1:
                raise Unjudged(f"cfg not() of {len(values)} predicates: {pred}")
            return not values[0]
        return any(values) if m.group(1) == "any" else all(values)
    m = re.fullmatch(r'target_os\s*=\s*"(\w+)"', pred)
    if m:
        return m.group(1) == "linux"
    if pred in ("unix", "windows", "miri"):
        return pred == "unix"
    raise Unjudged(f"a cfg predicate this check does not judge: {pred}")


def linux_calls(text: str) -> set[str]:
    """The `libc::` functions `text` (a `unix.rs`) calls in a Linux build."""
    code = _strip(text)
    for form, what in ((r"\buse\s+libc\b", "a `use` of libc"), (r"\bcfg!\s*\(", "cfg!"),
                       (r"\bcfg_attr\b", "cfg_attr"), (r'\bextern\s*("C"\s*)?\{', "an extern block")):
        if re.search(form, code):
            raise Unjudged(f"{what}: the check reads `libc::name(` calls under item-level #[cfg] only")
    calls: set[str] = set()
    for attrs, body in _items(code):
        if re.search(r"#\[\s*cfg", body):
            raise Unjudged(f"a #[cfg] inside an item: {body.split(chr(10))[0].strip()}")
        cfgs = [m.group(1) for a in attrs for m in [re.fullmatch(r"#\[\s*cfg\s*\((.*)\)\s*\]", a, flags=re.S)] if m]
        if not all(_on_linux(c) for c in cfgs):
            continue
        for m in re.finditer(r"\blibc::([a-z_][a-z0-9_]*)\b(\s*[({]?)", body):
            name, after = m.group(1), m.group(2).strip()
            if after == "(":
                calls.add(name)
            elif after != "{":
                raise Unjudged(f"libc::{name} named without being called")
    return calls


def probe_calls(probe: str) -> set[str]:
    """The libc functions the probe calls: the probe's parsed `libc.name(...)`
    call nodes, so a call left in a comment or a string is not counted."""
    return {node.func.attr for node in ast.walk(ast.parse(probe))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name) and node.func.value.id == "libc"}


def differences(unix_text: str, probe: str) -> list[str]:
    """How the probe's calls differ from the arena's Linux calls; empty when alike."""
    try:
        arena = linux_calls(unix_text)
    except Unjudged as why:
        return [f"{UNIX_RS}: {why}"]
    made = probe_calls(probe)
    found = [f"{UNIX_RS} calls {', '.join(sorted(arena - made))} on Linux, and the probe does not"] \
        if arena - made else []
    if made - arena:
        found.append(f"the probe calls {', '.join(sorted(made - arena))}, and {UNIX_RS} does not on Linux")
    return found


def selftest(root: Path) -> int:
    """Plant each difference and each unjudged form in the real `unix.rs`."""
    real = (root / UNIX_RS).read_text()
    linux_fn = "\n#[allow(unsafe_code)]\nfn planted() {\n    let _ = unsafe { libc::mremap(a, b, c, 0) };\n}\n"
    cases = [
        ("the real file", real, ""),
        ("a Linux call added", real + linux_fn, "mremap on Linux, and the probe does not"),
        ("a call under no cfg, in a Linux item", real.replace(
            "pub(super) fn working_set()", "fn planted2() { let _ = unsafe { libc::msync(a, b, 0) }; }\n\n"
            "pub(super) fn working_set()"), "msync on Linux"),
        ("a macOS-only call added", real + "\n#[cfg(target_os = \"macos\")]" + linux_fn, ""),
        ("a FreeBSD-only call added", real + "\n#[cfg(target_os = \"freebsd\")]" + linux_fn, ""),
        ("munlock dropped", real.replace("libc::munlock(", "drop("), "the probe calls munlock"),
        ("a use of libc", real + "\nuse libc::mremap;\n", "a `use` of libc"),
        ("cfg!", real + "\nfn x() { if cfg!(target_os = \"linux\") {} }\n", "cfg!"),
        ("a cfg inside an item", real + "\nfn x() {\n    #[cfg(target_os = \"linux\")]\n    let _ = 1;\n}\n",
         "a #[cfg] inside an item"),
        ("an unjudged predicate", real + "\n#[cfg(feature = \"x\")]\nfn x() {}\n", "does not judge"),
        ("a function named, not called", real + "\nfn x() { let f = libc::mremap; }\n", "named without"),
        ("a call in a comment and in a string", real + "\n// libc::mremap(a)\n/* libc::msync(b) */\n"
         "fn x() { let _ = \"libc::mremap(c) {\"; }\n", ""),
    ]
    # The probe's side: a call it no longer makes, kept in a comment and a string.
    dropped = PROBE.replace("if libc.munlock(body, page) != 0:",
                            "if 0 != 0:  # libc.munlock(body, page)\n    'libc.munlock(body, page)'")
    cases = [(label, text, want, PROBE) for label, text, want in cases] + [
        ("a probe call left only in a comment and a string", real, "munlock on Linux, and the probe does not",
         dropped),
    ]
    failed = 0
    for label, text, want, probe in cases:
        got = differences(text, probe)
        ok = (not got) if not want else any(want in g for g in got)
        print(f"{'ok' if ok else 'FAIL'}: {label}: {got or 'alike'}")
        failed += not ok
    if linux_calls(real) != probe_calls(PROBE):
        failed += 1
    print(f"unit filter locks selftest: {len(cases)} case(s), {failed} failed")
    return 1 if failed else 0


def changed(base: str | None, head: str) -> list[str] | None:
    """The files base..head changes, or None when the range cannot be read."""
    if not base or set(base) == {"0"}:
        return None
    try:
        return [p for p in git("diff", "--name-only", f"{base}...{head}").splitlines() if p]
    except subprocess.CalledProcessError:
        return None


def filter_settings(unit: Path) -> list[str]:
    """The unit's [Service] SystemCall* assignments in effect, in order.

    An empty assignment clears that setting's list, as systemd reads it, so
    only what follows a setting's last empty assignment is kept.
    """
    section = ""
    found: list[tuple[str, str]] = []
    for raw in unit.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line
            continue
        key, sep, value = line.partition("=")
        key = key.strip()
        if not (sep and section == "[Service]" and key in SETTINGS):
            continue
        if not value.strip():
            found = [(k, v) for k, v in found if k != key]
            continue
        found.append((key, f"{key}={value.strip()}"))
    return [v for _, v in found]


def run_probe(label: str, settings: list[str]) -> tuple[int, str, float]:
    command = ["sudo", "systemd-run", "--wait", "--pipe", "--quiet", "--collect",
               "--service-type=exec", "-p", "DynamicUser=yes"]
    for setting in settings:
        command += ["-p", setting]
    command += ["/usr/bin/python3", "-I", "-c", PROBE]
    start = time.monotonic()
    done = subprocess.run(command, capture_output=True, text=True)
    took = time.monotonic() - start
    out = (done.stdout + done.stderr).strip()
    return done.returncode, out, took


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="the range's base; the check runs when it cannot be read")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--always", action="store_true", help="run whatever changed")
    parser.add_argument("--selftest", action="store_true", help="plant differences; needs no root")
    args = parser.parse_args()

    root = Path(git("rev-parse", "--show-toplevel").strip())
    if args.selftest:
        return selftest(root)
    if not args.always:
        files = changed(args.base, args.head)
        if files is not None and not any(f.startswith(TRIGGERS) or f in TRIGGERS for f in files):
            print(f"unit filter locks: no change under contrib/packaging/, to {UNIX_RS} or to this check;"
                  " not run")
            return 0

    # The probe makes the arena's calls: the same set, read from the source.
    failures = 0
    for difference in differences((root / UNIX_RS).read_text(), PROBE):
        print(f"FAIL: {difference}", file=sys.stderr)
        failures += 1

    units = sorted((root / UNIT_DIR).glob("*.service"))
    filtered = {u.name: filter_settings(u) for u in units}
    filtered = {n: s for n, s in filtered.items() if any(x.startswith("SystemCallFilter") for x in s)}
    if TUNNEL not in filtered:
        print(f"FAIL: {UNIT_DIR}/{TUNNEL} sets no SystemCallFilter, or is gone: this check's subject is absent",
              file=sys.stderr)
        return 1

    total = 0.0
    for name, settings in filtered.items():
        code, out, took = run_probe(name, settings)
        total += took
        ok = code == 0 and LOCKED in out
        verdict = "locked" if ok else f"FAIL (exit {code})"
        print(f"{name} [{'; '.join(settings)}]: {verdict} in {took:.2f} s: {out}")
        if not ok:
            failures += 1
        # Bitten red: the same filter without @memlock, its calls answered
        # with EPERM, must reach mlock and see it refused, and nothing else.
        code, out, took = run_probe(name, settings + NEGATIVE)
        total += took
        ok = code == 1 and REFUSED in out
        verdict = "refused, as it must be" if ok else (
            "FAIL: locked anyway" if code == 0 else f"FAIL: exit {code} without {REFUSED!r}")
        print(f"{name} with ~@memlock: {verdict} in {took:.2f} s: {out}")
        if not ok:
            failures += 1
    print(f"unit filter locks: {len(filtered)} filtered unit(s), {total:.2f} s in systemd-run")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
