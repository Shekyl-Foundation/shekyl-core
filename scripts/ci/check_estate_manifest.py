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

A rule's row also carries the rule's `repos:` list, and a consumer says
which repository it is (`--repo`). A rule whose list leaves that
repository out is not required there; a copy of it that is present must
still be exact. A row with no list is required everywhere: the companions,
and a rule with no `repos:` line. The consumer takes the list from
shekyl-core's manifest and never from its own copy (ruled 2026-12-25).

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
  check_estate_manifest.py --against FILE --repo NAME
                                                 a consumer: its copies match FILE
                                                 (shekyl-core dev's manifest); NAME is
                                                 the consumer as `repos:` spells it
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
# A `repos:` line this script reads: one line, a bracketed list of names.
REPOS_LINE = re.compile(r"^repos:[ \t]*\[([^\]\n]*)\][ \t]*$", re.M)
REPO_NAME = re.compile(r"[a-z][a-z0-9-]*")
ESTATE_KEY = "estate"
ESTATE_NOUN = "estate"
HEADER = (
    "# The estate files, canonical in shekyl-core, copied verbatim into\n"
    "# shekyl-gui-wallet and shekyl-prism. sha256 and path, one per line; a rule's\n"
    "# line ends with its repos list, and a repository that list leaves out need\n"
    "# not hold the file.\n"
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


def frontmatter(path: str) -> str:
    """The frontmatter of a rule file, without its fences. Empty when it has none."""
    with open(path, encoding="utf-8") as fh:
        head = fh.read(4096)
    end = head.find("\n---\n", 4)
    return head[4:end] if head.startswith("---\n") and end > 0 else ""


def repo_list(text: str, where: str) -> tuple[str, ...]:
    """The names of a comma-separated list. An empty list, a repeat or a bad name is refused."""
    names = tuple(name.strip() for name in text.split(","))
    if any(not REPO_NAME.fullmatch(name) for name in names) or len(set(names)) != len(names):
        raise SystemExit(f"FAIL: {where}: repos is not a list of distinct repository names: {text!r}")
    return names


def rule_repos(root: str, path: str) -> tuple[str, ...] | None:
    """The `repos:` list of the rule at ``path``, or None when it has no such line.

    A `repos:` key this script cannot read as one bracketed line is refused
    in shekyl-core, where the manifest is written: the row would otherwise
    say "required everywhere" for a rule that says something else.
    """
    front = frontmatter(os.path.join(root, path))
    if not re.search(r"^repos[ \t]*:", front, re.M):
        return None
    found = REPOS_LINE.findall(front)
    if len(found) != 1:
        raise SystemExit(f"FAIL: {path}: repos must be one line, a bracketed list")
    return repo_list(found[0], path)


def render(root: str, header: str, paths: list[str], repos: dict[str, tuple[str, ...]] | None = None) -> str:
    """The manifest text for ``paths``, each hashed under ``root``.

    A path in ``repos`` has its list as a third field.
    """
    lines = []
    for path in sorted(paths):
        line = f"{sha256_file(os.path.join(root, path))}  {path}"
        if repos and path in repos:
            line += "  " + ",".join(repos[path])
        lines.append(line)
    return header + "\n".join(lines) + "\n"


def parse_rows(text: str) -> dict[str, tuple[str, tuple[str, ...] | None]]:
    """Digest and repos list by path. The list is None on a row without one.

    A line that is not a digest and a path, with or without a list, or a
    repeated path, is refused.
    """
    rows: dict[str, tuple[str, tuple[str, ...] | None]] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("  ")
        if len(parts) not in (2, 3) or not all(parts):
            raise SystemExit(f"FAIL: manifest line is not a digest and a path: {line!r}")
        digest, path = parts[0], parts[1]
        if path in rows:
            raise SystemExit(f"FAIL: manifest lists {path} twice")
        rows[path] = (digest, repo_list(parts[2], path) if len(parts) == 3 else None)
    return rows


def parse(text: str) -> dict[str, str]:
    """Digest by path."""
    return {path: digest for path, (digest, _) in parse_rows(text).items()}


def load_rows(path: str) -> dict[str, tuple[str, tuple[str, ...] | None]]:
    if not os.path.isfile(path):
        raise SystemExit(f"FAIL: {path} is missing")
    with open(path, encoding="utf-8") as fh:
        return parse_rows(fh.read())


def load_manifest(path: str) -> dict[str, str]:
    return {path_: digest for path_, (digest, _) in load_rows(path).items()}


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
    repos: dict[str, tuple[str, ...]] | None = None,
) -> int:
    """Hold ``paths`` to the manifest under ``set_root``, or rewrite it."""
    gone = first_missing(set_root, paths, prefix)
    if gone:
        print(f"FAIL: {gone} is missing")
        return 1
    want = render(set_root, header, paths, repos)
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


def check_listed(
    set_root: str, want: dict[str, str], name: SetName, extras: list[str], *, also: str = "",
) -> int:
    """Hold ``set_root`` to the digests in ``want``.

    ``extras`` are failures the caller already found, and ``also`` is what
    the caller adds to the line of a pass.
    """
    fails = hash_failures(set_root, want) + extras
    if fails:
        print(name.consumer_drift())
        for line in fails:
            print("  " + line)
        print(name.fix_copy())
        return 1
    print(name.consumer_ok(len(want)) + also)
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
    repos = {}
    for path in found:
        listed = rule_repos(root, path)
        if listed is not None:
            repos[path] = listed
    return check_canonical(
        root, MANIFEST, HEADER, found + list(COMPANIONS), ESTATE_NAME, write, repos=repos,
    )


def check_estate_consumer(root: str, against: str, repo: str) -> int:
    """Hold the consumer ``repo`` to the rows of ``against`` that govern it.

    A row governs ``repo`` when it has no list or its list names ``repo``.
    Which rows those are is read from ``against`` alone. A row that does
    not govern it asks nothing when the file is absent, and an exact copy
    when it is present.
    """
    rows = load_rows(against)
    want = {path: digest for path, (digest, _) in rows.items()}
    foreign = estate_manifest_rejection(against, want)
    if foreign:
        print(foreign)
        return 1
    named = {name for _, listed in rows.values() if listed for name in listed}
    if repo not in named:
        print(f"FAIL: no row of {against} lists the repository {repo!r}; it lists {sorted(named)}")
        return 1
    required = {path: digest for path, (digest, listed) in rows.items() if listed is None or repo in listed}
    # Fewer, and a green consumer would have been held to nothing (rule 47).
    if len(required) < MIN_ESTATE_MANIFEST_ROWS:
        print(f"FAIL: {against} requires {len(required)} files of {repo}; the check would describe nothing")
        return 1
    elsewhere = {path: digest for path, digest in want.items() if path not in required}
    held = {path: digest for path, digest in elsewhere.items() if os.path.isfile(os.path.join(root, path))}
    extras = [
        f"{path}: differs from shekyl-core dev (not required of {repo}, but a copy here must be exact)"
        for path, digest in sorted(held.items())
        if sha256_file(os.path.join(root, path)) != digest
    ]
    extras += [
        f"{path}: says scope: estate but shekyl-core has no such estate file"
        for path in estate_rules(root)
        if path not in want
    ]
    also = ""
    if elsewhere:
        also = (
            f" Listed for other repositories: {len(elsewhere)}"
            f" ({len(held)} held here and exact, {len(elsewhere) - len(held)} not held)."
        )
    return check_listed(root, required, ESTATE_NAME, extras, also=also)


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
    rows = load_rows(against)
    want = {path: digest for path, (digest, _) in rows.items()}
    foreign = fixed_manifest_rejection(spec, against, want)
    if foreign:
        print(foreign)
        return 1
    if any(listed is not None for _, listed in rows.values()):
        print(f"FAIL: {against} gives a repos list; a fixed copy set is copied whole")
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
        # A rule that leaves prism out, and a rule with no repos line.
        with open(os.path.join(core, RULES, "06-gui.mdc"), "w", encoding="utf-8") as fh:
            fh.write("---\ndescription: d\nscope: estate\nrepos: [core, gui]\n---\n# for the GUI\n")
        with open(os.path.join(core, RULES, "08-bare.mdc"), "w", encoding="utf-8") as fh:
            fh.write("---\ndescription: d\nscope: estate\n---\n# no list\n")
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
        prism = ("--repo", "prism")
        shutil.copy(os.path.join(core, MANIFEST), manifest_copy)
        with open(manifest_copy, encoding="utf-8") as fh:
            listed = parse(fh.read())
        for path in listed:
            dest = os.path.join(consumer, path)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy(os.path.join(core, path), dest)
        rows = parse_rows(read_text(manifest_copy))
        note(
            "core: a rule's row carries its list, and a companion's and a bare rule's none",
            rows[f"{RULES}/06-gui.mdc"][1] == ("core", "gui")
            and rows[f"{RULES}/08-bare.mdc"][1] is None
            and all(rows[path][1] is None for path in COMPANIONS),
        )
        block = os.path.join(core, RULES, "09-block.mdc")
        with open(block, "w", encoding="utf-8") as fh:
            fh.write("---\ndescription: d\nscope: estate\nrepos:\n  - core\n---\n")
        unread = run(core)
        note("core: a repos list this script cannot read", unread.returncode != 0 and "repos must be one line" in unread.stdout + unread.stderr)
        os.remove(block)
        gui_rule = os.path.join(consumer, RULES, "06-gui.mdc")
        bare_rule = os.path.join(consumer, RULES, "08-bare.mdc")
        exact = run(consumer, *prism, "--against", manifest_copy)
        note(
            "consumer: exact copies, the other repository's rule among them",
            exact.returncode == 0 and "1 held here and exact, 0 not held" in exact.stdout,
        )
        flip(gui_rule)
        note(
            "consumer: one-byte edit in a rule for another repository",
            run(consumer, *prism, "--against", manifest_copy).returncode != 0,
        )
        os.remove(gui_rule)
        absent = run(consumer, *prism, "--against", manifest_copy)
        note(
            "consumer: a rule for another repository not held",
            absent.returncode == 0 and "0 held here and exact, 1 not held" in absent.stdout,
        )
        note(
            "consumer: the repository that rule is for must hold it",
            run(consumer, "--repo", "gui", "--against", manifest_copy).returncode != 0,
        )
        os.remove(bare_rule)
        note("consumer: a rule with no list missing", run(consumer, *prism, "--against", manifest_copy).returncode != 0)
        shutil.copy(os.path.join(core, RULES, "08-bare.mdc"), bare_rule)
        companion = os.path.join(consumer, COMPANIONS[0])
        os.remove(companion)
        note("consumer: a companion missing", run(consumer, *prism, "--against", manifest_copy).returncode != 0)
        shutil.copy(os.path.join(core, COMPANIONS[0]), companion)
        note("consumer: clean again", run(consumer, *prism, "--against", manifest_copy).returncode == 0)
        unsaid = run(consumer, "--against", manifest_copy)
        note("consumer: no repository named", unsaid.returncode != 0 and "needs --repo" in unsaid.stdout)
        unknown = run(consumer, "--repo", "prsim", "--against", manifest_copy)
        note(
            "consumer: a repository no row lists",
            unknown.returncode != 0 and "no row of" in unknown.stdout,
        )
        # Every rule moved to another repository: the companions and the
        # bare rule alone are not a check of this one.
        emptied = os.path.join(temporary, "emptied")
        with open(emptied, "w", encoding="utf-8") as fh:
            fh.write(read_text(manifest_copy).replace("  core,gui,prism\n", "  core,gui\n") + "0" * 64 + "  x.mdc  prism\n")
        hollow = run(consumer, *prism, "--against", emptied)
        note(
            "consumer: a manifest that requires almost nothing of it",
            hollow.returncode != 0 and "would describe nothing" in hollow.stdout,
        )
        note(
            "the barrier's set given a repository",
            run(consumer, "--repo", "prism", "--set", CT_BARRIER.key, "--against", manifest_copy).returncode != 0,
        )
        target = os.path.join(consumer, RULES, "02-r.mdc")
        flip(target)
        note("consumer: one-byte edit in a copy", run(consumer, *prism, "--against", manifest_copy).returncode != 0)
        shutil.copy(os.path.join(core, RULES, "02-r.mdc"), target)
        os.remove(os.path.join(consumer, RULES, "04-r.mdc"))
        note("consumer: a copy missing", run(consumer, *prism, "--against", manifest_copy).returncode != 0)
        shutil.copy(os.path.join(core, RULES, "04-r.mdc"), os.path.join(consumer, RULES, "04-r.mdc"))
        stray = os.path.join(consumer, RULES, "07-stray.mdc")
        with open(stray, "w", encoding="utf-8") as fh:
            fh.write("---\ndescription: d\nalwaysApply: true\nscope: estate\nrepos: [gui]\n---\n")
        note("consumer: an estate file core does not have", run(consumer, *prism, "--against", manifest_copy).returncode != 0)
        os.remove(stray)
        note("consumer: clean once the stray file is gone", run(consumer, *prism, "--against", manifest_copy).returncode == 0)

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
        under_floor = run(consumer, *prism, "--against", tiny)
        note(
            "estate consumer: under the manifest floor",
            under_floor.returncode != 0 and "lists 0 files" in under_floor.stdout,
        )
        barrier_as_estate = run(consumer, *prism, "--against", barrier_manifest)
        note(
            "estate consumer: the barrier manifest given",
            barrier_as_estate.returncode != 0 and "lists 3 files" in barrier_as_estate.stdout,
        )
        with open(manifest_copy, encoding="utf-8") as fh:
            kept = [line for line in fh if "check_rule_scope.py" not in line]
        omitted = os.path.join(temporary, "omitted-companion")
        with open(omitted, "w", encoding="utf-8") as fh:
            fh.writelines(kept)
        omitted_run = run(consumer, *prism, "--against", omitted)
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
    parser.add_argument("--repo", help="with --against, the consumer as the rules' repos lists spell it")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--set", choices=(ESTATE_KEY, *FIXED), default=ESTATE_KEY)
    args = parser.parse_args()
    if args.selftest:
        return selftest(args.root)
    if args.repo and not (args.against and args.set == ESTATE_KEY):
        print("FAIL: --repo goes with --against on the estate set")
        return 1
    if args.set == ESTATE_KEY:
        if args.against:
            if not args.repo:
                print("FAIL: --against needs --repo: which repository's copies these are")
                return 1
            return check_estate_consumer(args.root, args.against, args.repo)
        return check_estate_canonical(args.root, args.write)
    spec = FIXED[args.set]
    if args.against:
        return check_fixed_consumer(args.root, spec, args.against)
    return check_fixed_canonical(args.root, spec, args.write)


if __name__ == "__main__":
    sys.exit(main())
