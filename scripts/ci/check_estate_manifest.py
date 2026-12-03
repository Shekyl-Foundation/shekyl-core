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

The compare is one path. It hashes the file list it is given and holds that
list to the manifest. Membership is decided before the compare. What the
compare prints is a `SetName`: the `--set` key, the noun in the sentence,
and the manifest path a person sees.

A fixed copy set is a `FixedCopy`: a subdirectory, a manifest, and the file
list. `--set ct-barrier` is the value barrier `rust/shekyl-ct-barrier`,
canonical in shekyl-core (Rick, 2026-11-29), whose `src/lib.rs`, `AUDIT.md`
and `LICENSE` another repository carries as a hash-checked copy. Paths in
its manifest are relative to the crate; a consumer passes its copy's
directory as `--root`. A further fixed copy set is another `FixedCopy`
passed to `collect_fixed`. The constructor refuses a blank field, a member
that is not a file under the set root, and the estate's name.

The estate is the one discovered set. It has a `SetName` and it is not a
`FixedCopy`. Its membership is every `scope: estate` rule plus the
companions in `COMPANIONS`. That scan, the rule floor, and the stray-file
check belong to the estate caller.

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
# Files that travel with the estate rules and are not discovered by the
# scope scan. The manifest floor is the rule floor plus this list.
COMPANIONS = (
    f"{RULES}/vacated-numbers.tsv",
    "scripts/ci/check_estate_manifest.py",
    "scripts/ci/check_rule_scope.py",
    "scripts/ci/check_vacated_rule_numbers.py",
)
# Fewer discovered estate rules, and a green canonical manifest would mean
# the gate checked nothing (rule 47).
MIN_ESTATE_RULES = 5
# A consumer file with fewer rows is not shekyl-core's estate manifest.
MIN_ESTATE_MANIFEST_ROWS = MIN_ESTATE_RULES + len(COMPANIONS)
# How many digest characters a drift line shows. The compare is on the
# full digest; the prefix is only so the line stays readable.
SHOWN_DIGEST_CHARS = 12
ESTATE_KEY = "estate"
ESTATE_NOUN = "estate"
HEADER = (
    "# The estate files, canonical in shekyl-core, copied verbatim into\n"
    "# shekyl-gui-wallet and shekyl-prism. sha256 and path, one per line.\n"
    "# Generated: scripts/ci/check_estate_manifest.py --write. Never edit by hand.\n"
)
CT_HEADER = (
    "# shekyl-ct-barrier's canonical files, copied verbatim into another repository's\n"
    "# copy of the barrier. sha256 and path (relative to the crate), one per line.\n"
    "# Generated: scripts/ci/check_estate_manifest.py --set ct-barrier --write. Never edit by hand.\n"
)


def copy_member_fault(path: str) -> str | None:
    """Why ``path`` cannot be a member of a fixed copy set, or None when it can.

    A member is a relative file under the set root. The manifest writes it
    with forward slashes on every platform, so the check is on that spelling.
    """
    if not path or path.startswith("/"):
        return "blank or absolute"
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return "not a file under the set root"
    return None


@dataclass(frozen=True)
class SetName:
    """The words one copy set prints, and whether its fix line carries ``--set``.

    ``is_default`` is the set the command runs when ``--set`` is omitted.
    A fixed copy set is never that set.
    """

    key: str
    noun: str
    label: str
    is_default: bool

    def __post_init__(self) -> None:
        missing = [
            field
            for field, value in (("key", self.key), ("noun", self.noun), ("label", self.label))
            if not value
        ]
        if missing:
            raise SystemExit(f"copy set name is missing {', '.join(missing)}")

    def canonical_ok(self, count: int) -> str:
        return f"OK: {self.label} matches the {count} {self.noun} files."

    def consumer_ok(self, count: int) -> str:
        return f"OK: {count} {self.noun} files match shekyl-core dev."

    def canonical_drift(self) -> str:
        return f"FAIL: {self.label} does not match the {self.noun} files:"

    def consumer_drift(self) -> str:
        return f"FAIL: the {self.noun} files drifted from shekyl-core dev:"

    def fix_write(self) -> str:
        flag = "" if self.is_default else f" --set {self.key}"
        return (
            "Fix: scripts/ci/check_estate_manifest.py"
            f"{flag} --write, in the same commit as the {self.noun} edit."
        )

    def fix_copy(self) -> str:
        return f"Fix: copy each file again from shekyl-core dev; never edit the {self.noun} copy here."


@dataclass(frozen=True)
class FixedCopy:
    """One verbatim copy set whose membership is a fixed file list.

    Paths are relative to the set root. On the canonical side the set root
    is the repository root joined with ``subdir``. A consumer passes the
    directory that holds the copy, so its set root is ``--root``.
    """

    key: str
    noun: str
    manifest_rel: str
    header: str
    subdir: str
    files: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.key == ESTATE_KEY:
            raise SystemExit(f"fixed copy set {self.key!r} uses the estate set's name")
        missing = [
            field
            for field, value in (
                ("key", self.key),
                ("noun", self.noun),
                ("manifest", self.manifest_rel),
                ("header", self.header),
                ("subdir", self.subdir),
            )
            if not str(value).strip()
        ]
        if not self.files:
            missing.append("files")
        if missing:
            raise SystemExit(f"fixed copy set {self.key!r} is missing {', '.join(missing)}")
        seen: set[str] = set()
        for path in self.files:
            fault = copy_member_fault(path)
            if fault:
                raise SystemExit(f"fixed copy set {self.key!r} member {path!r} is {fault}")
            if path in seen:
                raise SystemExit(f"fixed copy set {self.key!r} lists {path} twice")
            seen.add(path)

    def label(self) -> str:
        return f"{self.subdir}/{self.manifest_rel}"

    def name(self) -> SetName:
        return SetName(self.key, self.noun, self.label(), is_default=False)

    def canonical_root(self, repo_root: str) -> str:
        return os.path.join(repo_root, self.subdir)

    def missing_prefix(self) -> str:
        return f"{self.subdir}/"


def collect_fixed(*specs: FixedCopy) -> dict[str, FixedCopy]:
    """The fixed copy sets, keyed by ``--set``.

    A repeated key refuses to start. The estate is not a member: it has its
    own caller. A further fixed set is another argument.
    """
    registered: dict[str, FixedCopy] = {}
    for spec in specs:
        if spec.key in registered:
            raise SystemExit(f"fixed copy set {spec.key!r} is already registered")
        registered[spec.key] = spec
    return registered


ESTATE_NAME = SetName(ESTATE_KEY, ESTATE_NOUN, MANIFEST, is_default=True)
CT_BARRIER = FixedCopy(
    key="ct-barrier",
    noun="barrier",
    manifest_rel="COPY_MANIFEST",
    header=CT_HEADER,
    subdir="rust/shekyl-ct-barrier",
    files=("AUDIT.md", "LICENSE", "src/lib.rs"),
)
FIXED = collect_fixed(CT_BARRIER)


def sha256_file(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def estate_rules(root: str) -> list[str]:
    """Rule files under ``root`` whose frontmatter says ``scope: estate``."""
    out = []
    directory = os.path.join(root, RULES)
    for name in sorted(os.listdir(directory)) if os.path.isdir(directory) else []:
        if not name.endswith((".mdc", ".md")):
            continue
        with open(os.path.join(directory, name), encoding="utf-8") as fh:
            head = fh.read(4096)
        end = head.find("\n---\n", 4)
        if head.startswith("---\n") and end > 0 and re.search(r"^scope:\s*estate\s*$", head[4:end], re.M):
            out.append(f"{RULES}/{name}")
    return out


def render(root: str, header: str, paths: list[str]) -> str:
    """The manifest text for ``paths``, each hashed under ``root``."""
    lines = [f"{sha256_file(os.path.join(root, path))}  {path}" for path in sorted(paths)]
    return header + "\n".join(lines) + "\n"


def parse(text: str) -> dict[str, str]:
    """Digest by path. A line that is not a digest and a path, or a repeated path, is refused."""
    rows: dict[str, str] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise SystemExit(f"FAIL: manifest line is not a digest and a path: {line!r}")
        digest, path = parts
        if path in rows:
            raise SystemExit(f"FAIL: manifest lists {path} twice")
        rows[path] = digest
    return rows


def load_manifest(path: str) -> dict[str, str]:
    if not os.path.isfile(path):
        raise SystemExit(f"FAIL: {path} is missing")
    with open(path, encoding="utf-8") as fh:
        return parse(fh.read())


def read_text(path: str) -> str:
    if not os.path.isfile(path):
        return ""
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def first_missing(root: str, paths: list[str], prefix: str) -> str | None:
    """The first path that is not a file under ``root``, shown with ``prefix``."""
    for path in paths:
        if not os.path.isfile(os.path.join(root, path)):
            return f"{prefix}{path}"
    return None


def report_drift(title: str, have: str, want: str, fix: str) -> int:
    got, expected = parse(have), parse(want)
    print(title)
    for path in sorted(set(got) | set(expected)):
        if got.get(path) != expected.get(path):
            manifest_digest = got.get(path, "absent")[:SHOWN_DIGEST_CHARS]
            file_digest = expected.get(path, "absent")[:SHOWN_DIGEST_CHARS]
            print(f"  {path}: manifest {manifest_digest}, file {file_digest}")
    print(fix)
    return 1


def hash_failures(root: str, want: dict[str, str]) -> list[str]:
    """Each listed path that is missing or whose digest is not ``want``'s."""
    fails = []
    for path, digest in sorted(want.items()):
        full = os.path.join(root, path)
        if not os.path.isfile(full):
            fails.append(f"{path}: missing here")
        elif sha256_file(full) != digest:
            fails.append(f"{path}: differs from shekyl-core dev")
    return fails


def check_canonical(
    set_root: str,
    manifest_rel: str,
    header: str,
    paths: list[str],
    name: SetName,
    write: bool,
    *,
    prefix: str = "",
) -> int:
    """Hold ``paths`` to the manifest under ``set_root``, or rewrite it."""
    gone = first_missing(set_root, paths, prefix)
    if gone:
        print(f"FAIL: {gone} is missing")
        return 1
    want = render(set_root, header, paths)
    manifest = os.path.join(set_root, manifest_rel)
    if write:
        with open(manifest, "w", encoding="utf-8") as fh:
            fh.write(want)
        print(f"wrote {name.label}: {len(parse(want))} files")
        return 0
    have = read_text(manifest)
    if have != want:
        return report_drift(name.canonical_drift(), have, want, name.fix_write())
    print(name.canonical_ok(len(parse(want))))
    return 0


def check_listed(set_root: str, want: dict[str, str], name: SetName, extras: list[str]) -> int:
    """Hold ``set_root`` to the digests in ``want``. ``extras`` are failures the caller already found."""
    fails = hash_failures(set_root, want) + extras
    if fails:
        print(name.consumer_drift())
        for line in fails:
            print("  " + line)
        print(name.fix_copy())
        return 1
    print(name.consumer_ok(len(want)))
    return 0


def estate_manifest_rejection(against: str, want: dict[str, str]) -> str | None:
    """Why ``against`` is not the estate manifest, or None when its shape can be checked.

    The row floor is the rule floor plus the companions. A file that clears
    the floor and still omits a companion is not the estate manifest either:
    those companions are part of the subject.
    """
    if len(want) < MIN_ESTATE_MANIFEST_ROWS:
        return f"FAIL: {against} lists {len(want)} files; not shekyl-core's estate manifest"
    missing = [path for path in COMPANIONS if path not in want]
    if missing:
        return f"FAIL: {against} omits {missing}; not shekyl-core's estate manifest"
    return None


def check_estate_canonical(root: str, write: bool) -> int:
    found = estate_rules(root)
    if len(found) < MIN_ESTATE_RULES:
        print(f"FAIL: {len(found)} estate rules found under {RULES}; the manifest would describe nothing")
        return 1
    return check_canonical(root, MANIFEST, HEADER, found + list(COMPANIONS), ESTATE_NAME, write)


def check_estate_consumer(root: str, against: str) -> int:
    want = load_manifest(against)
    foreign = estate_manifest_rejection(against, want)
    if foreign:
        print(foreign)
        return 1
    extras = [
        f"{path}: says scope: estate but shekyl-core has no such estate file"
        for path in estate_rules(root)
        if path not in want
    ]
    return check_listed(root, want, ESTATE_NAME, extras)


def fixed_manifest_rejection(spec: FixedCopy, against: str, want: dict[str, str]) -> str | None:
    """Why ``against`` is not this fixed set's manifest, or None when the paths match."""
    found, expect = sorted(want), sorted(spec.files)
    if found != expect:
        return f"FAIL: {against} lists {found}; not shekyl-core's {spec.noun} manifest {expect}"
    return None


def check_fixed_canonical(repo_root: str, spec: FixedCopy, write: bool) -> int:
    return check_canonical(
        spec.canonical_root(repo_root),
        spec.manifest_rel,
        spec.header,
        list(spec.files),
        spec.name(),
        write,
        prefix=spec.missing_prefix(),
    )


def check_fixed_consumer(copy_root: str, spec: FixedCopy, against: str) -> int:
    want = load_manifest(against)
    foreign = fixed_manifest_rejection(spec, against, want)
    if foreign:
        print(foreign)
        return 1
    return check_listed(copy_root, want, spec.name(), [])


def selftest(root: str) -> int:
    ok = True
    me = os.path.abspath(__file__)

    def note(name: str, passed: bool) -> None:
        nonlocal ok
        print(f"selftest: {name}: {'as required' if passed else 'WRONG'}")
        ok = ok and passed

    def refused(name: str, call, needle: str) -> None:
        try:
            call()
        except SystemExit as exc:
            note(name, needle in str(exc))
            return
        note(name, False)

    note(
        "the fixed sets are the barrier, and the estate is not one of them",
        ESTATE_KEY not in FIXED and FIXED.get(CT_BARRIER.key) is CT_BARRIER,
    )
    refused("a fixed set registered twice", lambda: collect_fixed(CT_BARRIER, CT_BARRIER), "already registered")
    refused(
        "a fixed set named estate",
        lambda: FixedCopy(
            key=ESTATE_KEY, noun="estate", manifest_rel="M", header="#\n", subdir="d", files=("a",),
        ),
        "estate set's name",
    )
    refused(
        "a fixed set with no files",
        lambda: FixedCopy(
            key="empty", noun="empty", manifest_rel="M", header="#\n", subdir="d", files=(),
        ),
        "missing files",
    )
    refused(
        "a fixed member that leaves the set root",
        lambda: FixedCopy(
            key="out", noun="out", manifest_rel="M", header="#\n", subdir="d", files=("../a",),
        ),
        "set root",
    )
    refused(
        "a fixed member listed twice",
        lambda: FixedCopy(
            key="twice", noun="twice", manifest_rel="M", header="#\n", subdir="d", files=("a", "a"),
        ),
        "lists a twice",
    )
    estate_fix, barrier_fix = ESTATE_NAME.fix_write(), CT_BARRIER.name().fix_write()
    note(
        "the default set omits --set, and the barrier names itself",
        "--set" not in estate_fix
        and "estate edit" in estate_fix
        and "--set ct-barrier" in barrier_fix
        and "barrier edit" in barrier_fix,
    )

    def run(directory: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, me, "--root", directory, *args],
            capture_output=True,
            text=True,
        )

    def flip(path: str) -> None:
        with open(path, "rb") as fh:
            data = bytearray(fh.read())
        data[-2] ^= 0x01
        with open(path, "wb") as fh:
            fh.write(bytes(data))

    def canonical_cycle(
        repo: str, args: tuple[str, ...], absent: str, clean: str, edited: str, edit_rel: str,
    ) -> None:
        steps = [(absent, run(repo, *args).returncode != 0)]
        run(repo, *args, "--write")
        steps.append((clean, run(repo, *args).returncode == 0))
        with open(os.path.join(repo, edit_rel), "a", encoding="utf-8") as fh:
            fh.write("x")
        steps.append((edited, run(repo, *args).returncode != 0))
        run(repo, *args, "--write")
        for name, passed in steps:
            note(name, passed)

    with tempfile.TemporaryDirectory() as temporary:
        core, consumer = os.path.join(temporary, "core"), os.path.join(temporary, "cons")
        for directory in (core, consumer):
            os.makedirs(os.path.join(directory, RULES))
            os.makedirs(os.path.join(directory, "scripts/ci"))
        for index in range(6):
            body = (
                "---\ndescription: d\nalwaysApply: true\nscope: estate\n"
                "repos: [core, gui, prism]\n---\n"
                f"# rule {index}\n"
            )
            with open(os.path.join(core, RULES, f"0{index}-r.mdc"), "w", encoding="utf-8") as fh:
                fh.write(body)
        with open(os.path.join(core, RULES, "106-core-only.mdc"), "w", encoding="utf-8") as fh:
            fh.write("---\ndescription: d\nscope: core\n---\n")
        for path in COMPANIONS:
            with open(os.path.join(core, path), "w", encoding="utf-8") as fh:
                fh.write(f"stand-in for {path}\n")
        canonical_cycle(
            core, (),
            "core: no manifest",
            "core: manifest written, clean",
            "core: estate edited without --write",
            os.path.join(RULES, "03-r.mdc"),
        )
        manifest_copy = os.path.join(temporary, "manifest")
        shutil.copy(os.path.join(core, MANIFEST), manifest_copy)
        with open(manifest_copy, encoding="utf-8") as fh:
            listed = parse(fh.read())
        for path in listed:
            dest = os.path.join(consumer, path)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy(os.path.join(core, path), dest)
        note("consumer: exact copies", run(consumer, "--against", manifest_copy).returncode == 0)
        target = os.path.join(consumer, RULES, "02-r.mdc")
        flip(target)
        note("consumer: one-byte edit in a copy", run(consumer, "--against", manifest_copy).returncode != 0)
        shutil.copy(os.path.join(core, RULES, "02-r.mdc"), target)
        os.remove(os.path.join(consumer, RULES, "04-r.mdc"))
        note("consumer: a copy missing", run(consumer, "--against", manifest_copy).returncode != 0)
        shutil.copy(os.path.join(core, RULES, "04-r.mdc"), os.path.join(consumer, RULES, "04-r.mdc"))
        stray = os.path.join(consumer, RULES, "07-stray.mdc")
        with open(stray, "w", encoding="utf-8") as fh:
            fh.write("---\ndescription: d\nalwaysApply: true\nscope: estate\nrepos: [gui]\n---\n")
        note("consumer: an estate file core does not have", run(consumer, "--against", manifest_copy).returncode != 0)
        os.remove(stray)
        note("consumer: clean once the stray file is gone", run(consumer, "--against", manifest_copy).returncode == 0)

        crate = os.path.join(core, CT_BARRIER.subdir)
        os.makedirs(os.path.join(crate, "src"))
        for path in CT_BARRIER.files:
            with open(os.path.join(crate, path), "w", encoding="utf-8") as fh:
                fh.write(f"stand-in for {path}\n")
        barrier = ("--set", CT_BARRIER.key)
        canonical_cycle(
            core, barrier,
            "ct-barrier core: no manifest",
            "ct-barrier core: manifest written, clean",
            "ct-barrier core: edited without --write",
            os.path.join(CT_BARRIER.subdir, "src/lib.rs"),
        )
        barrier_manifest = os.path.join(temporary, "ct-manifest")
        copy = os.path.join(temporary, "copy")
        shutil.copy(os.path.join(crate, CT_BARRIER.manifest_rel), barrier_manifest)
        os.makedirs(os.path.join(copy, "src"))
        for path in CT_BARRIER.files:
            shutil.copy(os.path.join(crate, path), os.path.join(copy, path))
        note("ct-barrier consumer: exact copy", run(copy, *barrier, "--against", barrier_manifest).returncode == 0)
        flip(os.path.join(copy, "AUDIT.md"))
        note(
            "ct-barrier consumer: one edited file",
            run(copy, *barrier, "--against", barrier_manifest).returncode != 0,
        )
        shutil.copy(os.path.join(crate, "AUDIT.md"), os.path.join(copy, "AUDIT.md"))
        os.remove(os.path.join(copy, "LICENSE"))
        note(
            "ct-barrier consumer: a file missing",
            run(copy, *barrier, "--against", barrier_manifest).returncode != 0,
        )
        foreign_barrier = run(copy, *barrier, "--against", manifest_copy)
        note(
            "ct-barrier consumer: the estate manifest given",
            foreign_barrier.returncode != 0 and "not shekyl-core's barrier manifest" in foreign_barrier.stdout,
        )
        tiny = os.path.join(temporary, "tiny-manifest")
        with open(tiny, "w", encoding="utf-8") as fh:
            fh.write("# not a manifest\n")
        under_floor = run(consumer, "--against", tiny)
        note(
            "estate consumer: under the manifest floor",
            under_floor.returncode != 0 and "lists 0 files" in under_floor.stdout,
        )
        barrier_as_estate = run(consumer, "--against", barrier_manifest)
        note(
            "estate consumer: the barrier manifest given",
            barrier_as_estate.returncode != 0 and "lists 3 files" in barrier_as_estate.stdout,
        )
        with open(manifest_copy, encoding="utf-8") as fh:
            kept = [line for line in fh if "check_rule_scope.py" not in line]
        omitted = os.path.join(temporary, "omitted-companion")
        with open(omitted, "w", encoding="utf-8") as fh:
            fh.writelines(kept)
        omitted_run = run(consumer, "--against", omitted)
        note(
            "estate consumer: a companion omitted",
            omitted_run.returncode != 0
            and "omits" in omitted_run.stdout
            and "check_rule_scope.py" in omitted_run.stdout,
        )
    return 0 if ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=".")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--against")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--set", choices=(ESTATE_KEY, *FIXED), default=ESTATE_KEY)
    args = parser.parse_args()
    if args.selftest:
        return selftest(args.root)
    if args.set == ESTATE_KEY:
        if args.against:
            return check_estate_consumer(args.root, args.against)
        return check_estate_canonical(args.root, args.write)
    spec = FIXED[args.set]
    if args.against:
        return check_fixed_consumer(args.root, spec, args.against)
    return check_fixed_canonical(args.root, spec, args.write)


if __name__ == "__main__":
    sys.exit(main())
