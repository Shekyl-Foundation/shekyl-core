#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
# All rights reserved.
# BSD-3-Clause
"""The Windows release binaries' import-library symbols name no build folder.

rustc builds an import library for each DLL a crate links as raw-dylib, in a
temporary folder it names at random under the target directory, and dlltool
names the library's `_head_<lib>` and `<lib>_iname` symbols after the
library's path. Unhandled, that random name lands in the executable and two
builds of one commit differ. The release build runs dlltool through
`rust/xtask/tools/dlltool-stable-names` (the `{dlltool}` placeholder in
rust/xtask/matrix.toml), which names each library by its file name and a
hash. The hash's width is the wrapper's `name_hash_hex_digits`, read from it.

Read off each staged PE's symbol table, with the MinGW toolchain's objdump:

- the subject: at least one import-library symbol in the wrapper's form,
  `<lib>_dll_imports_<hash>_lib`. None means the wrapper did not run, or the
  binary links no raw-dylib DLL; either way this gate checked nothing
  (rule 47).
- the check: no symbol contains the target directory's path as dlltool
  spells it (every byte that is not a letter or digit becomes `_`).

std's own raw-dylib libraries are built in Rust's CI and carry that build's
folder; they are the same in every build of one toolchain and are neither
the subject nor a finding here.

The self-test runs the wrapper against a stand-in dlltool, then the checks
against symbol tables written in each form.

Usage: check_import_library_names.py --tool-prefix <prefix> --target-dir <dir> <exe>...
       check_import_library_names.py --selftest
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WRAPPER = ROOT / "rust/xtask/tools/dlltool-stable-names"
# The wrapper's declaration of its hash width, the one place it is set.
HASH_DIGITS_DECLARATION = re.compile(r"^readonly name_hash_hex_digits=(\d+)$", re.M)
# The dlltool the wrapper runs; the self-test stands one in under this name.
REAL_DLLTOOL = "x86_64-w64-mingw32-dlltool"
# An `objdump -t` symbol row: `[  n](sec ..)(fl ..)(ty ..)(scl ..) (nx ..) 0x... name`.
SYMBOL_ROW = re.compile(r"^\[\s*\d+\]\(sec.*\(scl\s+-?\d+\).*\s(\S+)$")

EXIT_FINDING = 1
EXIT_UNASKED = 2


class Unasked(Exception):
    """The question could not be asked: a tool, a file or the wrapper is missing."""


@dataclass(frozen=True)
class WrapperForm:
    """The symbol shape the wrapper gives an import library's names."""

    hash_hex_digits: int

    @classmethod
    def read(cls, wrapper: Path = WRAPPER) -> "WrapperForm":
        try:
            text = wrapper.read_text(encoding="utf-8")
        except OSError as why:
            raise Unasked(f"cannot read the wrapper {wrapper}: {why}") from None
        found = HASH_DIGITS_DECLARATION.findall(text)
        if len(found) != 1:
            raise Unasked(
                f"{wrapper} declares `readonly name_hash_hex_digits=<n>` "
                f"{len(found)} times, not once"
            )
        return cls(int(found[0]))

    @property
    def library_symbol(self) -> re.Pattern[str]:
        return re.compile(rf"_dll_imports_[0-9a-f]{{{self.hash_hex_digits}}}_lib")


def dlltool_spelling(path: str) -> str:
    """A path as dlltool turns it into a symbol name."""
    return re.sub(r"[^A-Za-z0-9]", "_", path)


def symbol_names(objdump_out: str) -> list[str]:
    """The names in `objdump -t` output."""
    return [m.group(1) for m in map(SYMBOL_ROW.match, objdump_out.splitlines()) if m]


def findings(names: list[str], target_dir: str, form: WrapperForm, label: str) -> list[str]:
    found = []
    if not any(form.library_symbol.search(name) for name in names):
        found.append(
            f"{label}: no import-library symbol in the wrapper's form "
            "(<lib>_dll_imports_<hash>_lib): rustc did not run "
            f"{WRAPPER.relative_to(ROOT)}, so this gate checked nothing"
        )
    spelled = dlltool_spelling(target_dir.rstrip("/"))
    leaked = [name for name in names if spelled in name]
    if leaked:
        found.append(
            f"{label}: {len(leaked)} symbol(s) name the build's target directory "
            f"({spelled}), so the build folder is in the binary: {', '.join(leaked[:3])}"
        )
    return found


def read_symbols(objdump: str, binary: str) -> list[str]:
    done = subprocess.run([objdump, "-t", binary], capture_output=True, text=True)
    if done.returncode != 0:
        raise Unasked(f"{objdump} -t {binary}: {done.stderr.strip()}")
    names = symbol_names(done.stdout)
    if not names:
        raise Unasked(f"{binary}: objdump listed no symbols")
    return names


def check(tool_prefix: str, target_dir: str, binaries: list[str]) -> int:
    form = WrapperForm.read()
    objdump = shutil.which(f"{tool_prefix}objdump")
    if objdump is None:
        raise Unasked(f"{tool_prefix}objdump is not on PATH")
    if not binaries:
        raise Unasked("no binary named")
    target = str(Path(target_dir).resolve())
    failed = []
    for binary in binaries:
        names = read_symbols(objdump, binary)
        found = findings(names, target, form, binary)
        failed.extend(found)
        if not found:
            wrapped = sum(1 for name in names if form.library_symbol.search(name))
            print(f"ok: {binary}: {wrapped} wrapped import-library symbols, "
                  "none naming the target directory")
    for finding in failed:
        print(f"FAIL: {finding}", file=sys.stderr)
    return EXIT_FINDING if failed else 0


# The stand-in dlltool: records its working directory and arguments, then
# writes the library it was asked for, as dlltool would.
STAND_IN = """#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$PWD" "$@" > "$STAND_IN_LOG"
while [ $# -gt 0 ]; do
  if [ "$1" = -l ]; then printf 'import library\\n' > "$2"; fi
  shift
done
"""


def selftest_wrapper(form: WrapperForm) -> list[str]:
    """The wrapper's own behaviour, against a stand-in dlltool."""
    wrong = []
    with tempfile.TemporaryDirectory() as raw:
        scratch = Path(raw)
        bin_dir = scratch / "bin"
        bin_dir.mkdir()
        stand_in = bin_dir / REAL_DLLTOOL
        stand_in.write_text(STAND_IN, encoding="utf-8")
        stand_in.chmod(stand_in.stat().st_mode | stat.S_IXUSR)
        log = scratch / "stand-in.log"
        env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
               "STAND_IN_LOG": str(log)}
        link_dir = scratch / "rustcAbC123"
        link_dir.mkdir()
        def_file = link_dir / "ncrypt.dll_imports.def"
        requested = link_dir / "ncrypt.dll_imports.lib"
        # Two .def files for one DLL. The stem is the same; only the bytes
        # differ, which is what the wrapper's hash is there to separate.
        first_def = "LIBRARY ncrypt.dll\nEXPORTS\nNCryptFreeObject\n"
        second_def = "LIBRARY ncrypt.dll\nEXPORTS\nNCryptFreeObject\nNCryptIsKeyHandle\n"
        stable_name = re.compile(
            rf"ncrypt\.dll_imports_[0-9a-f]{{{form.hash_hex_digits}}}\.lib"
        )

        def run(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run([str(WRAPPER), *args], env=env, cwd=scratch,
                                  capture_output=True, text=True)

        def stable_library(body: str) -> tuple[int, str, list[str], str]:
            def_file.write_text(body, encoding="utf-8")
            if log.exists():
                log.unlink()
            done = run("-d", str(def_file), "-D", "ncrypt.dll", "-l", str(requested),
                       "-m", "i386:x86-64")
            seen = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
            lib_arg = ""
            if "-l" in seen:
                lib_arg = seen[seen.index("-l") + 1]
            return done.returncode, lib_arg, seen, done.stderr

        code, lib_arg, seen, stderr = stable_library(first_def)
        if code != 0:
            wrong.append(f"the wrapper failed on rustc's call: {stderr.strip()}")
        elif not seen or seen[0] != str(link_dir):
            wrong.append(f"dlltool did not run from the library's folder: {seen[:1]}")
        elif not stable_name.fullmatch(lib_arg):
            wrong.append(f"dlltool was given {lib_arg!r}, not the stable relative name")
        else:
            if not requested.is_file():
                wrong.append("the library is not at the path rustc asked for")
            if (link_dir / lib_arg).exists():
                wrong.append("the stable-named library was left beside it")
        code2, lib_arg2, _seen2, stderr2 = stable_library(second_def)
        if code2 != 0:
            wrong.append(f"the wrapper failed on the second def: {stderr2.strip()}")
        elif not stable_name.fullmatch(lib_arg2):
            wrong.append(f"the second def was named {lib_arg2!r}, not the stable relative name")
        elif lib_arg and lib_arg == lib_arg2:
            wrong.append(
                "two .def files for one DLL produced the same stable name "
                f"({lib_arg}); the hash does not separate them"
            )
        refused = run("-d", str(def_file), "-D", "ncrypt.dll")
        if refused.returncode != EXIT_UNASKED or "refused" not in refused.stderr:
            wrong.append("a call with no -l was not refused")
    return wrong


def selftest() -> int:
    try:
        form = WrapperForm.read()
    except Unasked as why:
        print(f"selftest WRONG: {why}")
        return EXIT_FINDING
    target = "/home/runner/work/shekyl-core/shekyl-core/rust/target"
    spelled = dlltool_spelling(target)
    hex_hash = "0123456789abcdef0123456789abcdef"[: form.hash_hex_digits]
    row = "[ 4536](sec  7)(fl 0x00)(ty    0)(scl   2) (nx 0) 0x0000000000001c74 {}"
    std_head = ("_head_D__a_rust_rust_build_x86_64_pc_windows_gnu_stage1_std_x86_64_pc_windows_"
                "gnu_dist_deps_rustcySIwUp_api_ms_win_core_synch_l1_2_0_dll_imports_lib")
    before = "\n".join(row.format(n) for n in [
        std_head,
        f"_head_{spelled}_x86_64_pc_windows_gnu_release_deps_rustcURCd6t_ncrypt_dll_imports_lib",
        f"__{spelled}_x86_64_pc_windows_gnu_release_deps_rustcURCd6t_ncrypt_dll_imports_lib_iname",
    ])
    after = "\n".join(row.format(n) for n in [
        std_head,
        f"_head_ncrypt_dll_imports_{hex_hash}_lib",
        f"_ncrypt_dll_imports_{hex_hash}_lib_iname",
    ])
    cases = [
        ("the unwrapped build fails both ways", before, 2),
        ("the wrapped build passes; std's fixed library is not a finding", after, 0),
        ("no import library at all fails as an absent subject",
         row.format("main") + "\n" + row.format(std_head), 1),
        ("a wrapped library beside one that names the folder fails",
         after + "\n" + row.format(f"_head_{spelled}_deps_rustcAAAAAA_x_dll_imports_lib"), 1),
    ]
    wrong = 0
    for name, text, want in cases:
        got = len(findings(symbol_names(text), target, form, "fixture"))
        wrong += got != want
        print(f"selftest {'ok' if got == want else 'WRONG'}: {name} "
              f"({got} finding(s), wanted {want})")
    if dlltool_spelling("/a-b/c.d") != "_a_b_c_d":
        print("selftest WRONG: dlltool's spelling of a path")
        wrong += 1
    for problem in selftest_wrapper(form):
        print(f"selftest WRONG: the wrapper: {problem}")
        wrong += 1
    print(f"selftest: {'ok' if not wrong else 'FAILED'} ({wrong} wrong)")
    return EXIT_FINDING if wrong else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--tool-prefix", default="")
    parser.add_argument("--target-dir")
    parser.add_argument("binaries", nargs="*")
    args = parser.parse_args()
    try:
        if args.selftest:
            return selftest()
        if not args.target_dir:
            parser.error("--target-dir is required")
        return check(args.tool_prefix, args.target_dir, args.binaries)
    except Unasked as why:
        print(f"FAIL: {why}", file=sys.stderr)
        return EXIT_UNASKED


if __name__ == "__main__":
    sys.exit(main())
