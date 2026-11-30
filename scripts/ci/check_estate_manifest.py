#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""The estate rules are one text, held in shekyl-core and copied verbatim.

`.cursor/rules/ESTATE_MANIFEST` lists every estate file with its sha256: the
rules whose frontmatter says `scope: estate`, the vacated-number list, and the
three gates a consumer runs over its copies (this script, the scope gate and
the vacated-number gate). shekyl-core holds the manifest to its files; the
GUI and prism hold their copies to shekyl-core `dev`'s manifest (ruled
2026-11-19, Round 0 §7.2, and 2026-11-27: consumers check on pull requests
that touch `.cursor/rules/` and daily). The fix for any failure in a consumer
is to copy the file again from shekyl-core, never to edit the copy.

The same checker holds every other verbatim copy set. `--set ct-barrier` is
the value barrier `rust/shekyl-ct-barrier`, canonical in shekyl-core (Rick,
2026-11-29), whose `src/lib.rs`, `AUDIT.md` and `LICENSE` another repository
carries as a hash-checked copy. Its manifest is the crate's `COPY_MANIFEST`,
with paths relative to the crate; a consumer passes its copy's directory as
`--root`. A further fixed copy set is another `CopySet` value. The estate is
the one set whose membership is discovered (`scope: estate`); a second
discovered set should grow a scanner when it has a caller.

Usage:
  check_estate_manifest.py                       shekyl-core: the manifest matches the files
  check_estate_manifest.py --write               shekyl-core: rewrite the manifest
  check_estate_manifest.py --against FILE        a consumer: its copies match FILE
                                                 (shekyl-core dev's manifest)
  check_estate_manifest.py --selftest            plant a one-byte drift and more; require failures
  ... --set ct-barrier [--write | --against FILE] the barrier's copy set (default --set estate)
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass

RULES = ".cursor/rules"
MANIFEST = f"{RULES}/ESTATE_MANIFEST"
ALSO = (
    f"{RULES}/vacated-numbers.tsv",
    "scripts/ci/check_estate_manifest.py",
    "scripts/ci/check_rule_scope.py",
    "scripts/ci/check_vacated_rule_numbers.py",
)
# Fewer estate rules than this, and a green manifest would mean the gate
# checked nothing (rule 47).
MIN_ESTATE_RULES = 5
# How many digest characters a drift line shows. The compare is on the
# full digest; the prefix is only so the line stays readable.
SHOWN_DIGEST = 12
CT_BARRIER = "rust/shekyl-ct-barrier"
CT_MANIFEST = "COPY_MANIFEST"
CT_FILES = ("AUDIT.md", "LICENSE", "src/lib.rs")
CT_HEADER = (
    "# shekyl-ct-barrier's canonical files, copied verbatim into another repository's\n"
    "# copy of the barrier. sha256 and path (relative to the crate), one per line.\n"
    "# Generated: scripts/ci/check_estate_manifest.py --set ct-barrier --write. Never edit by hand.\n"
)
HEADER = (
    "# The estate files, canonical in shekyl-core, copied verbatim into\n"
    "# shekyl-gui-wallet and shekyl-prism. sha256 and path, one per line.\n"
    "# Generated: scripts/ci/check_estate_manifest.py --write. Never edit by hand.\n"
)


@dataclass(frozen=True)
class CopySet:
    """One verbatim copy set. Paths are relative to the set root.

    On the canonical side the set root is ``--root`` joined with
    ``canonical_subdir`` (empty when ``--root`` already is the set). A
    consumer passes the directory that holds the copy, so its set root is
    ``--root``. ``fixed_files`` is the whole membership of a crate-shaped
    set. ``None`` means the estate: every ``scope: estate`` rule, plus the
    companions in ``ALSO``.
    """

    key: str
    manifest_rel: str
    header: str
    canonical_subdir: str
    fixed_files: tuple[str, ...] | None
    canonical_ok: str
    consumer_ok: str
    canonical_drift: str
    consumer_drift: str
    fix_write: str
    fix_copy: str
    manifest_phrase: str

    def label(self) -> str:
        if self.canonical_subdir:
            return f"{self.canonical_subdir}/{self.manifest_rel}"
        return self.manifest_rel

    def set_root(self, repo_root: str, *, consumer: bool) -> str:
        if consumer or not self.canonical_subdir:
            return repo_root
        return os.path.join(repo_root, self.canonical_subdir)


ESTATE = CopySet(
    key="estate",
    manifest_rel=MANIFEST,
    header=HEADER,
    canonical_subdir="",
    fixed_files=None,
    canonical_ok="OK: {label} matches the {n} estate files.",
    consumer_ok="OK: all {n} estate files match shekyl-core dev.",
    canonical_drift="FAIL: {label} does not match the estate files:",
    consumer_drift="FAIL: the estate copies drifted from shekyl-core dev:",
    fix_write="Fix: scripts/ci/check_estate_manifest.py --write, in the same commit as the estate edit.",
    fix_copy="Fix: copy each file again from shekyl-core dev; never edit an estate copy here.",
    manifest_phrase="estate manifest",
)
CT_BARRIER_SET = CopySet(
    key="ct-barrier",
    manifest_rel=CT_MANIFEST,
    header=CT_HEADER,
    canonical_subdir=CT_BARRIER,
    fixed_files=CT_FILES,
    canonical_ok="OK: {label} matches the barrier's {n} files.",
    consumer_ok="OK: the barrier copy's {n} files match shekyl-core dev.",
    canonical_drift="FAIL: {label} does not match the barrier's files:",
    consumer_drift="FAIL: the barrier copy drifted from shekyl-core dev:",
    fix_write="Fix: scripts/ci/check_estate_manifest.py --set ct-barrier --write, in the same commit as the edit.",
    fix_copy="Fix: copy each file again from shekyl-core dev; never edit the copy here.",
    manifest_phrase="barrier manifest",
)
SETS = {s.key: s for s in (ESTATE, CT_BARRIER_SET)}


def sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def estate_rules(root: str) -> list[str]:
    out = []
    d = os.path.join(root, RULES)
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if not name.endswith((".mdc", ".md")):
            continue
        with open(os.path.join(d, name), encoding="utf-8") as fh:
            head = fh.read(4096)
        end = head.find("\n---\n", 4)
        if head.startswith("---\n") and end > 0 and re.search(r"^scope:\s*estate\s*$", head[4:end], re.M):
            out.append(f"{RULES}/{name}")
    return out


def members(root: str, spec: CopySet) -> list[str]:
    if spec.fixed_files is not None:
        return list(spec.fixed_files)
    return estate_rules(root) + list(ALSO)


def render(root: str, spec: CopySet, paths: list[str]) -> str:
    lines = [f"{sha256(os.path.join(root, p))}  {p}" for p in sorted(paths)]
    return spec.header + "\n".join(lines) + "\n"


def parse(text: str) -> dict[str, str]:
    rows = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        digest, path = line.split("  ", 1)
        rows[path] = digest
    return rows


def shown(digest: str) -> str:
    return digest[:SHOWN_DIGEST]


def report_drift(title: str, have: str, want: str, fix: str) -> int:
    got, expected = parse(have), parse(want)
    print(title)
    for path in sorted(set(got) | set(expected)):
        if got.get(path) != expected.get(path):
            print(f"  {path}: manifest {shown(got.get(path, 'absent'))}, file {shown(expected.get(path, 'absent'))}")
    print(fix)
    return 1


def reject_manifest(spec: CopySet, against: str, want: dict[str, str]) -> str | None:
    """A manifest that is not this set's. None when the shape is acceptable."""
    if spec.fixed_files is not None:
        found, expect = sorted(want), sorted(spec.fixed_files)
        if found != expect:
            return f"FAIL: {against} lists {found}; not shekyl-core's {spec.manifest_phrase} {expect}"
        return None
    if len(want) < MIN_ESTATE_RULES:
        return f"FAIL: {against} lists {len(want)} files; not shekyl-core's {spec.manifest_phrase}"
    return None


def check_canonical(set_root: str, spec: CopySet, write: bool) -> int:
    if spec.fixed_files is None:
        found = estate_rules(set_root)
        if len(found) < MIN_ESTATE_RULES:
            print(f"FAIL: {len(found)} estate rules found under {RULES}; the manifest would describe nothing")
            return 1
    paths = members(set_root, spec)
    for path in paths:
        if not os.path.isfile(os.path.join(set_root, path)):
            shown_path = f"{spec.canonical_subdir}/{path}" if spec.canonical_subdir else path
            print(f"FAIL: {shown_path} is missing")
            return 1
    want = render(set_root, spec, paths)
    manifest = os.path.join(set_root, spec.manifest_rel)
    if write:
        with open(manifest, "w", encoding="utf-8") as fh:
            fh.write(want)
        print(f"wrote {spec.label()}: {len(parse(want))} files")
        return 0
    have = ""
    if os.path.isfile(manifest):
        with open(manifest, encoding="utf-8") as fh:
            have = fh.read()
    if have != want:
        return report_drift(spec.canonical_drift.format(label=spec.label()), have, want, spec.fix_write)
    print(spec.canonical_ok.format(label=spec.label(), n=len(parse(want))))
    return 0


def check_consumer(set_root: str, spec: CopySet, against: str) -> int:
    with open(against, encoding="utf-8") as fh:
        want = parse(fh.read())
    foreign = reject_manifest(spec, against, want)
    if foreign:
        print(foreign)
        return 1
    fails = []
    for path, digest in sorted(want.items()):
        full = os.path.join(set_root, path)
        if not os.path.isfile(full):
            fails.append(f"{path}: missing here")
        elif sha256(full) != digest:
            fails.append(f"{path}: differs from shekyl-core dev")
    if spec.fixed_files is None:
        for path in estate_rules(set_root):
            if path not in want:
                fails.append(f"{path}: says scope: estate but shekyl-core has no such estate file")
    if fails:
        print(spec.consumer_drift)
        for line in fails:
            print("  " + line)
        print(spec.fix_copy)
        return 1
    print(spec.consumer_ok.format(n=len(want)))
    return 0


def selftest(root: str) -> int:
    ok = True
    me = os.path.abspath(__file__)

    def run(d: str, *args: str) -> int:
        return subprocess.run([sys.executable, me, "--root", d, *args], capture_output=True, text=True).returncode

    def flip(path: str) -> None:
        with open(path, "rb") as fh:
            data = bytearray(fh.read())
        data[-2] ^= 0x01
        with open(path, "wb") as fh:
            fh.write(bytes(data))

    def canonical_cycle(repo: str, args: tuple[str, ...], absent: str, clean: str, edited: str, edit_rel: str) -> None:
        nonlocal ok
        steps = []
        steps.append((absent, run(repo, *args) != 0))
        run(repo, *args, "--write")
        steps.append((clean, run(repo, *args) == 0))
        with open(os.path.join(repo, edit_rel), "a", encoding="utf-8") as fh:
            fh.write("x")
        steps.append((edited, run(repo, *args) != 0))
        run(repo, *args, "--write")
        for name, passed in steps:
            print(f"selftest: {name}: {'as required' if passed else 'WRONG'}")
            ok &= passed

    with tempfile.TemporaryDirectory() as t:
        core, cons = os.path.join(t, "core"), os.path.join(t, "cons")
        for d in (core, cons):
            os.makedirs(os.path.join(d, RULES))
            os.makedirs(os.path.join(d, "scripts/ci"))
        for i in range(6):
            body = f"---\ndescription: d\nalwaysApply: true\nscope: estate\nrepos: [core, gui, prism]\n---\n# rule {i}\n"
            with open(os.path.join(core, RULES, f"0{i}-r.mdc"), "w", encoding="utf-8") as fh:
                fh.write(body)
        with open(os.path.join(core, RULES, "106-core-only.mdc"), "w", encoding="utf-8") as fh:
            fh.write("---\ndescription: d\nscope: core\n---\n")
        for path in ALSO:
            with open(os.path.join(core, path), "w", encoding="utf-8") as fh:
                fh.write(f"stand-in for {path}\n")
        canonical_cycle(
            core, (),
            "core: no manifest",
            "core: manifest written, clean",
            "core: estate edited without --write",
            os.path.join(RULES, "03-r.mdc"),
        )
        man = os.path.join(t, "manifest")
        shutil.copy(os.path.join(core, MANIFEST), man)
        for path in parse(open(man, encoding="utf-8").read()):
            dest = os.path.join(cons, path)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy(os.path.join(core, path), dest)
        steps = [("consumer: exact copies", run(cons, "--against", man) == 0)]
        target = os.path.join(cons, RULES, "02-r.mdc")
        flip(target)
        steps.append(("consumer: one-byte edit in a copy", run(cons, "--against", man) != 0))
        shutil.copy(os.path.join(core, RULES, "02-r.mdc"), target)
        os.remove(os.path.join(cons, RULES, "04-r.mdc"))
        steps.append(("consumer: a copy missing", run(cons, "--against", man) != 0))
        shutil.copy(os.path.join(core, RULES, "04-r.mdc"), os.path.join(cons, RULES, "04-r.mdc"))
        with open(os.path.join(cons, RULES, "07-stray.mdc"), "w", encoding="utf-8") as fh:
            fh.write("---\ndescription: d\nalwaysApply: true\nscope: estate\nrepos: [gui]\n---\n")
        steps.append(("consumer: an estate file core does not have", run(cons, "--against", man) != 0))

        crate = os.path.join(core, CT_BARRIER)
        os.makedirs(os.path.join(crate, "src"))
        for path in CT_FILES:
            with open(os.path.join(crate, path), "w", encoding="utf-8") as fh:
                fh.write(f"stand-in for {path}\n")
        ct = ("--set", "ct-barrier")
        canonical_cycle(
            core, ct,
            "ct-barrier core: no manifest",
            "ct-barrier core: manifest written, clean",
            "ct-barrier core: edited without --write",
            os.path.join(CT_BARRIER, "src/lib.rs"),
        )
        ctman, copy = os.path.join(t, "ct-manifest"), os.path.join(t, "copy")
        shutil.copy(os.path.join(crate, CT_MANIFEST), ctman)
        os.makedirs(os.path.join(copy, "src"))
        for path in CT_FILES:
            shutil.copy(os.path.join(crate, path), os.path.join(copy, path))
        steps.append(("ct-barrier consumer: exact copy", run(copy, *ct, "--against", ctman) == 0))
        flip(os.path.join(copy, "AUDIT.md"))
        steps.append(("ct-barrier consumer: one edited file", run(copy, *ct, "--against", ctman) != 0))
        shutil.copy(os.path.join(crate, "AUDIT.md"), os.path.join(copy, "AUDIT.md"))
        os.remove(os.path.join(copy, "LICENSE"))
        steps.append(("ct-barrier consumer: a file missing", run(copy, *ct, "--against", ctman) != 0))
        steps.append(("ct-barrier consumer: the estate manifest given", run(copy, *ct, "--against", man) != 0))
        for name, passed in steps:
            print(f"selftest: {name}: {'as required' if passed else 'WRONG'}")
            ok &= passed
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=".")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--against")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--set", choices=tuple(SETS), default="estate")
    args = ap.parse_args()
    if args.selftest:
        return selftest(args.root)
    spec = SETS[args.set]
    set_root = spec.set_root(args.root, consumer=args.against is not None)
    if args.against:
        return check_consumer(set_root, spec, args.against)
    return check_canonical(set_root, spec, args.write)


if __name__ == "__main__":
    sys.exit(main())
