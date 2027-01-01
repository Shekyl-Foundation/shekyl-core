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
own account. In it, a probe makes the arena's calls (`shekyl-locked-pages`
on Linux): it maps three pages, takes every access from the first and the
last (`mprotect`), locks the middle one (`mlock`), marks it out of core
dumps and wiped in a forked child (`madvise` `MADV_DONTDUMP`,
`MADV_WIPEONFORK`), then reads its own `/proc/self/smaps` back: the page
must show `Locked: 4 kB` (the page size) and the `dd` and `wf` flags.

An empty `SystemCallFilter=` clears the list before it, as systemd reads
it, so a unit's filter is the assignments after its last empty one; a unit
whose filter is empty that way is not filtered.

Runs when a file under `contrib/packaging/` changes, or this file (so a
change to the check runs it); otherwise it says so and passes. A range it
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
import subprocess
import sys
import time
from pathlib import Path

UNIT_DIR = "contrib/packaging/linux"
TUNNEL = "shekyl-rpc-tunnel.service"
SETTINGS = ("SystemCallFilter", "SystemCallErrorNumber", "SystemCallArchitectures")
TRIGGERS = ("contrib/packaging/", "scripts/ci/check_unit_filter_locks.py")
# The negative run: @memlock out of the filter, filtered calls answered EPERM.
NEGATIVE = ["SystemCallFilter=~@memlock", "SystemCallErrorNumber=EPERM"]
LOCKED = "VmFlags has dd and wf"
REFUSED = "mlock refused: errno 1"

# The probe runs under the unit's filter, so it is passed inline (`-c`) and
# reads nothing from the checkout. Its exit: 0 read back locked, 1 not.
PROBE = r"""
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
for name in ("mprotect", "mlock", "madvise"):
    getattr(libc, name).argtypes = [ctypes.c_void_p, ctypes.c_size_t] + ([ctypes.c_int] if name != "mlock" else [])
page = os.sysconf("SC_PAGE_SIZE")
PROT_NONE, PROT_RW, MAP_PRIVATE_ANON = 0, 3, 0x22
MADV_DONTDUMP, MADV_WIPEONFORK = 16, 18
base = libc.mmap(None, 3 * page, PROT_RW, MAP_PRIVATE_ANON, -1, 0)
if base in (None, ctypes.c_void_p(-1).value):
    sys.exit("mmap: errno %d" % ctypes.get_errno())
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
        print("%s refused: errno %d" % (label, ctypes.get_errno()))
        sys.exit(1)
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
print("read back: Locked %d kB, VmFlags has dd and wf" % locked)
"""


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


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
    args = parser.parse_args()

    root = Path(git("rev-parse", "--show-toplevel").strip())
    if not args.always:
        files = changed(args.base, args.head)
        if files is not None and not any(f.startswith(TRIGGERS) or f in TRIGGERS for f in files):
            print("unit filter locks: no change under contrib/packaging/ or to this check; not run")
            return 0

    units = sorted((root / UNIT_DIR).glob("*.service"))
    filtered = {u.name: filter_settings(u) for u in units}
    filtered = {n: s for n, s in filtered.items() if any(x.startswith("SystemCallFilter") for x in s)}
    if TUNNEL not in filtered:
        print(f"FAIL: {UNIT_DIR}/{TUNNEL} sets no SystemCallFilter, or is gone: this check's subject is absent",
              file=sys.stderr)
        return 1

    failures = 0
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
