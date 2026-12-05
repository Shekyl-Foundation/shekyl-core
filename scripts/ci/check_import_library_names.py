#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
# All rights reserved.
# BSD-3-Clause
"""The Windows release binaries' import-library symbols name no build folder.

rustc builds an import library for each DLL a crate links as raw-dylib, in a
temporary folder it names at random under the target directory, and dlltool
names the library's `_head_<lib>` and `<lib>_iname` symbols after the
library's path. Unhandled, that random name lands in the executable and two
builds of one commit differ (docs/FOLLOWUPS.md, the Windows reproducibility
row). The release build runs dlltool through `rust/xtask/tools/dlltool-stable-names`
(the `{dlltool}` placeholder in rust/xtask/matrix.toml), which names each
library by its file name and a hash.

Read off each staged PE's symbol table, with the MinGW toolchain's objdump:

- the subject: at least one import-library symbol in the wrapper's form,
  `<lib>_dll_imports_<16 hex>_lib`. None means the wrapper did not run, or
  the binary links no raw-dylib DLL; either way this gate checked nothing
  (rule 47).
- the check: no symbol contains the target directory's path as dlltool
  spells it (every byte that is not a letter or digit becomes `_`).

std's own raw-dylib libraries are built in Rust's CI and carry that build's
folder; they are the same in every build of one toolchain and are neither
the subject nor a finding here.

Usage: check_import_library_names.py --tool-prefix <prefix> --target-dir <dir> <exe>...
       check_import_library_names.py --selftest
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

WRAPPED = re.compile(r"_dll_imports_[0-9a-f]{16}_lib")


def dlltool_spelling(path: str) -> str:
    """A path as dlltool turns it into a symbol name."""
    return re.sub(r"[^A-Za-z0-9]", "_", path)


def symbol_names(objdump_out: str) -> list[str]:
    """The names in `objdump -t` output: the last field of each symbol row."""
    names = []
    for line in objdump_out.splitlines():
        if line.startswith("[") and "(scl" in line:
            names.append(line.split()[-1])
    return names


def findings(names: list[str], target_dir: str, label: str) -> list[str]:
    fails = []
    wrapped = [n for n in names if WRAPPED.search(n)]
    if not wrapped:
        fails.append(
            f"{label}: no import-library symbol in the wrapper's form "
            "(<lib>_dll_imports_<hash>_lib): rustc did not run "
            "rust/xtask/tools/dlltool-stable-names, so this gate checked nothing"
        )
    spelled = dlltool_spelling(target_dir.rstrip("/"))
    leaked = [n for n in names if spelled in n]
    if leaked:
        shown = ", ".join(leaked[:3])
        fails.append(
            f"{label}: {len(leaked)} symbol(s) name the build's target directory "
            f"({spelled}), so the build folder is in the binary: {shown}"
        )
    return fails


def check(tool_prefix: str, target_dir: str, binaries: list[str]) -> int:
    if not binaries:
        print("FAIL: no binary named", file=sys.stderr)
        return 2
    target = str(Path(target_dir).resolve())
    fails = []
    for binary in binaries:
        done = subprocess.run(
            [f"{tool_prefix}objdump", "-t", binary], capture_output=True, text=True
        )
        if done.returncode != 0:
            print(f"FAIL: {tool_prefix}objdump -t {binary}: {done.stderr.strip()}", file=sys.stderr)
            return 2
        names = symbol_names(done.stdout)
        if not names:
            print(f"FAIL: {binary}: objdump listed no symbols", file=sys.stderr)
            return 2
        found = findings(names, target, binary)
        fails.extend(found)
        if not found:
            print(f"ok: {binary}: {sum(1 for n in names if WRAPPED.search(n))} wrapped "
                  "import-library symbols, none naming the target directory")
    for fail in fails:
        print(f"FAIL: {fail}", file=sys.stderr)
    return 1 if fails else 0


def selftest() -> int:
    target = "/home/runner/work/shekyl-core/shekyl-core/rust/target"
    spelled = dlltool_spelling(target)
    row = "[ 4536](sec  7)(fl 0x00)(ty    0)(scl   2) (nx 0) 0x0000000000001c74 {}"
    std_head = "_head_D__a_rust_rust_build_x86_64_pc_windows_gnu_stage1_std_x86_64_pc_windows_gnu_dist_deps_rustcySIwUp_api_ms_win_core_synch_l1_2_0_dll_imports_lib"
    before = "\n".join(row.format(n) for n in [
        std_head,
        f"_head_{spelled}_x86_64_pc_windows_gnu_release_deps_rustcURCd6t_ncrypt_dll_imports_lib",
        f"__{spelled}_x86_64_pc_windows_gnu_release_deps_rustcURCd6t_ncrypt_dll_imports_lib_iname",
    ])
    after = "\n".join(row.format(n) for n in [
        std_head,
        "_head_ncrypt_dll_imports_0123456789abcdef_lib",
        "_ncrypt_dll_imports_0123456789abcdef_lib_iname",
    ])
    cases = [
        ("the unwrapped build fails both ways", before, 2),
        ("the wrapped build passes; std's fixed library is not a finding", after, 0),
        ("no import library at all fails as an absent subject",
         row.format("main") + "\n" + row.format(std_head), 1),
        ("a wrapped library beside one that names the folder fails",
         after + "\n" + row.format(f"_head_{spelled}_deps_rustcAAAAAA_x_dll_imports_lib"), 1),
    ]
    bad = 0
    for name, text, want in cases:
        got = len(findings(symbol_names(text), target, "fixture"))
        status = "ok" if got == want else "WRONG"
        bad += got != want
        print(f"selftest {status}: {name} ({got} finding(s), wanted {want})")
    if dlltool_spelling("/a-b/c.d") != "_a_b_c_d":
        print("selftest WRONG: dlltool's spelling of a path")
        bad += 1
    print(f"selftest: {'ok' if not bad else 'FAILED'} ({bad} wrong)")
    return 1 if bad else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--tool-prefix", default="")
    parser.add_argument("--target-dir")
    parser.add_argument("binaries", nargs="*")
    args = parser.parse_args()
    if args.selftest:
        return selftest()
    if not args.target_dir:
        parser.error("--target-dir is required")
    return check(args.tool_prefix, args.target_dir, args.binaries)


if __name__ == "__main__":
    sys.exit(main())
