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

A second `repos:` key is refused. The scope gate's parser keeps the last
duplicate, so recording the bracketed one would let a consumer omit a
rule that governs it. The drift line compares the whole row: a list that
disagrees with the file is named even when the digest matches.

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
import sys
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
# The scope line and the repos line both sit in this prefix. One read
# serves both, so the two scans cannot disagree about where frontmatter ends.
FRONTMATTER_BYTES = 4096
# Every repos key, and the one shape this script can write as a manifest field.
REPOS_KEY = re.compile(r"^repos[ \t]*:", re.M)
REPOS_LINE = re.compile(r"^repos:[ \t]*\[([^\]\n]*)\][ \t]*$", re.M)
REPO_NAME = re.compile(r"[a-z][a-z0-9-]*")
ESTATE_KEY = "estate"
ESTATE_NOUN = "estate"
HEADER = (
    "# The estate files, canonical in shekyl-core, copied verbatim into\n"
    "# shekyl-gui-wallet and shekyl-prism. sha256 and path, one per line; a rule's\n"
    "# line ends with its repos list, and a repository that the list leaves out\n"
    "# need not hold the file.\n"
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
class Elsewhere:
    """Rows listed for other repositories, and how many of those files this tree holds.

    Built only for a pass, and only when at least one row is listed elsewhere.
    ``held`` counts copies that are present. On the pass line each of them matched.
    """

    listed: int
    held: int

    def __post_init__(self) -> None:
        if self.listed < 1:
            raise SystemExit(f"elsewhere lists {self.listed}; listed must be at least one")
        if not 0 <= self.held <= self.listed:
            raise SystemExit(
                f"elsewhere holds {self.held} of {self.listed}; held must sit within listed"
            )


@dataclass(frozen=True)
class ManifestRow:
    """One manifest row: the file's digest, and who must hold the file.

    ``repos`` is None when the row has no list. No list means required in
    every repository. An empty list is not that fact and is refused: it
    would mean required nowhere.
    """

    digest: str
    repos: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        if self.repos is not None and len(self.repos) == 0:
            raise SystemExit(
                "a manifest row with an empty repos list must say None:"
                " no list means required everywhere"
            )

    def governs(self, repo: str) -> bool:
        """Whether ``repo`` must hold this file."""
        return self.repos is None or repo in self.repos

    def line(self, path: str) -> str:
        """The manifest line for ``path``."""
        written = f"{self.digest}  {path}"
        if self.repos is not None:
            written += "  " + ",".join(self.repos)
        return written

    def repos_phrase(self) -> str:
        """The list as the drift line prints it."""
        if self.repos is None:
            return "no list"
        return ",".join(self.repos)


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

    def consumer_ok(self, count: int, elsewhere: Elsewhere | None = None) -> str:
        """The pass line. ``elsewhere`` adds the other-repositories clause."""
        line = f"OK: {count} {self.noun} files match shekyl-core dev."
        if elsewhere is not None:
            absent = elsewhere.listed - elsewhere.held
            line += (
                f" Listed for other repositories: {elsewhere.listed}"
                f" ({elsewhere.held} held here and exact, {absent} not held)."
            )
        return line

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


def frontmatter(path: str) -> str:
    """The frontmatter of a rule file, without its fences. Empty when it has none."""
    with open(path, encoding="utf-8") as fh:
        head = fh.read(FRONTMATTER_BYTES)
    end = head.find("\n---\n", 4)
    return head[4:end] if head.startswith("---\n") and end > 0 else ""


def rule_fronts(root: str) -> list[tuple[str, str]]:
    """Each rule file under ``root``, with the frontmatter of one read.

    The frontmatter is empty when the file has none. A missing rules
    directory is an empty list: the caller applies the floor.
    """
    directory = os.path.join(root, RULES)
    if not os.path.isdir(directory):
        return []
    found = []
    for name in sorted(os.listdir(directory)):
        if name.endswith((".mdc", ".md")):
            found.append((f"{RULES}/{name}", frontmatter(os.path.join(directory, name))))
    return found


def estate_front(front: str) -> bool:
    """Whether ``front`` says ``scope: estate``."""
    return re.search(r"^scope:\s*estate\s*$", front, re.M) is not None


def estate_rules(root: str) -> list[str]:
    """Rule files under ``root`` whose frontmatter says ``scope: estate``.

    A repos line is not this scan's subject. The stray check uses it on a
    consumer tree, where a broken repos line is still an estate file core
    does not have.
    """
    return [path for path, front in rule_fronts(root) if estate_front(front)]


def repo_list(text: str, where: str) -> tuple[str, ...]:
    """The names of a comma-separated list. An empty list, a repeat or a bad name is refused."""
    names = tuple(name.strip() for name in text.split(","))
    if any(REPO_NAME.fullmatch(name) is None for name in names) or len(set(names)) != len(names):
        raise SystemExit(f"FAIL: {where}: repos is not a list of distinct repository names: {text!r}")
    return names


def repos_of(front: str, where: str) -> tuple[str, ...] | None:
    """The repos list in ``front``, or None when ``front`` has no repos key.

    None means the file is required in every repository. The scope gate
    owns which names are repositories (`check_rule_scope.py`'s `REPOS`).
    This reader records the list. It refuses a key it cannot write as one
    manifest field, and it refuses a second key: the scope gate's parser
    keeps the last duplicate, so recording the bracketed one would let a
    consumer omit a rule that governs it.
    """
    keys = REPOS_KEY.findall(front)
    if not keys:
        return None
    found = REPOS_LINE.findall(front)
    if len(keys) != 1 or len(found) != 1:
        raise SystemExit(f"FAIL: {where}: repos must be one line, a bracketed list")
    return repo_list(found[0], where)


def render(
    root: str, header: str, paths: list[str], repos: dict[str, tuple[str, ...]] | None = None,
) -> str:
    """The manifest text for ``paths``, each hashed under ``root``.

    A path in ``repos`` has its list as a third field. A path with no entry
    has no list, which means required everywhere.
    """
    lines = []
    for path in sorted(paths):
        listed = repos[path] if repos and path in repos else None
        lines.append(ManifestRow(sha256_file(os.path.join(root, path)), listed).line(path))
    return header + "\n".join(lines) + "\n"


def parse_rows(text: str) -> dict[str, ManifestRow]:
    """Rows by path. A row's repos list is None when the line has no third field.

    A line that is not a digest and a path, with or without a list, or a
    repeated path, is refused.
    """
    rows: dict[str, ManifestRow] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("  ")
        if len(parts) not in (2, 3) or not all(parts):
            raise SystemExit(f"FAIL: manifest line is not a digest and a path: {line!r}")
        digest, path = parts[0], parts[1]
        if path in rows:
            raise SystemExit(f"FAIL: manifest lists {path} twice")
        listed = repo_list(parts[2], path) if len(parts) == 3 else None
        rows[path] = ManifestRow(digest, listed)
    return rows


def load_rows(path: str) -> dict[str, ManifestRow]:
    if not os.path.isfile(path):
        raise SystemExit(f"FAIL: {path} is missing")
    with open(path, encoding="utf-8") as fh:
        return parse_rows(fh.read())


def digests(rows: dict[str, ManifestRow]) -> dict[str, str]:
    """The digest map of ``rows``. The compare of bytes does not need the lists."""
    return {path: row.digest for path, row in rows.items()}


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
    """Name every row on which ``have`` and ``want`` disagree.

    A digest mismatch names the digests. A row whose digest matches and
    whose repos list does not names both lists. The verdict that called
    this already compared the whole text.
    """
    got, expected = parse_rows(have), parse_rows(want)
    print(title)
    for path in sorted(set(got) | set(expected)):
        have_row, want_row = got.get(path), expected.get(path)
        if have_row is None or want_row is None or have_row.digest != want_row.digest:
            manifest_digest = "absent" if have_row is None else have_row.digest[:SHOWN_DIGEST_CHARS]
            file_digest = "absent" if want_row is None else want_row.digest[:SHOWN_DIGEST_CHARS]
            print(f"  {path}: manifest {manifest_digest}, file {file_digest}")
        elif have_row.repos != want_row.repos:
            print(
                f"  {path}: manifest repos {have_row.repos_phrase()},"
                f" file repos {want_row.repos_phrase()}"
            )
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
        print(f"wrote {name.label}: {len(parse_rows(want))} files")
        return 0
    have = read_text(manifest)
    if have != want:
        return report_drift(name.canonical_drift(), have, want, name.fix_write())
    print(name.canonical_ok(len(parse_rows(want))))
    return 0


def check_listed(
    set_root: str,
    want: dict[str, str],
    name: SetName,
    extras: list[str],
    *,
    elsewhere: Elsewhere | None = None,
) -> int:
    """Hold ``set_root`` to the digests in ``want``.

    ``extras`` are failures the caller already found. ``elsewhere`` is the
    pass line's account of rows listed for other repositories.
    """
    fails = hash_failures(set_root, want) + extras
    if fails:
        print(name.consumer_drift())
        for line in fails:
            print("  " + line)
        print(name.fix_copy())
        return 1
    print(name.consumer_ok(len(want), elsewhere))
    return 0


def estate_manifest_rejection(against: str, rows: dict[str, ManifestRow]) -> str | None:
    """Why ``against`` is not the estate manifest, or None when its shape can be checked.

    The row floor is the rule floor plus the companions. A file that clears
    the floor and still omits a companion is not the estate manifest either:
    those companions are part of the subject.
    """
    if len(rows) < MIN_ESTATE_MANIFEST_ROWS:
        return f"FAIL: {against} lists {len(rows)} files; not shekyl-core's estate manifest"
    missing = [path for path in COMPANIONS if path not in rows]
    if missing:
        return f"FAIL: {against} omits {missing}; not shekyl-core's estate manifest"
    return None


def check_estate_canonical(root: str, write: bool) -> int:
    """Hold core's manifest to its estate files, or rewrite it.

    Scope and repos come from one read of each rule. A repos key this
    reader cannot record is refused before a row is written.
    """
    found: list[str] = []
    repos: dict[str, tuple[str, ...]] = {}
    for path, front in rule_fronts(root):
        if not estate_front(front):
            continue
        found.append(path)
        listed = repos_of(front, path)
        if listed is not None:
            repos[path] = listed
    if len(found) < MIN_ESTATE_RULES:
        print(f"FAIL: {len(found)} estate rules found under {RULES}; the manifest would describe nothing")
        return 1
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
    foreign = estate_manifest_rejection(against, rows)
    if foreign:
        print(foreign)
        return 1
    named = {name for row in rows.values() if row.repos for name in row.repos}
    if repo not in named:
        print(f"FAIL: no row of {against} lists the repository {repo!r}; it lists {sorted(named)}")
        return 1
    required = {path: row for path, row in rows.items() if row.governs(repo)}
    # Fewer, and a green consumer would have been held to nothing (rule 47).
    if len(required) < MIN_ESTATE_MANIFEST_ROWS:
        print(f"FAIL: {against} requires {len(required)} files of {repo}; the check would describe nothing")
        return 1
    other = {path: row for path, row in rows.items() if path not in required}
    held = {
        path: row for path, row in other.items() if os.path.isfile(os.path.join(root, path))
    }
    extras = [
        f"{path}: differs from shekyl-core dev (not required of {repo}, but a copy here must be exact)"
        for path, row in sorted(held.items())
        if sha256_file(os.path.join(root, path)) != row.digest
    ]
    extras += [
        f"{path}: says scope: estate but shekyl-core has no such estate file"
        for path in estate_rules(root)
        if path not in rows
    ]
    clause = Elsewhere(len(other), len(held)) if other else None
    return check_listed(root, digests(required), ESTATE_NAME, extras, elsewhere=clause)


def fixed_manifest_rejection(
    spec: FixedCopy, against: str, rows: dict[str, ManifestRow],
) -> str | None:
    """Why ``against`` is not this fixed set's manifest, or None when the paths match."""
    found, expect = sorted(rows), sorted(spec.files)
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
    foreign = fixed_manifest_rejection(spec, against, rows)
    if foreign:
        print(foreign)
        return 1
    if any(row.repos is not None for row in rows.values()):
        print(f"FAIL: {against} gives a repos list; a fixed copy set is copied whole")
        return 1
    return check_listed(copy_root, digests(rows), spec.name(), [])


def selftest(root: str) -> int:
    """Load the self-test that lives beside this file.

    The self-test is not an estate file. Consumers copy this gate and do
    not copy the proof.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import estate_manifest_selftest

    return estate_manifest_selftest.run(root, __file__)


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
