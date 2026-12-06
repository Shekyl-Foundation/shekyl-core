#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""The upstream watch: has upstream changed code a first-party crate came from?

Crates in this workspace came from monero-oxide: its FCMP++ crypto (the
first-party round) and code forked out of its application layer
(docs/SHEKYL_OXIDE_VENDORING.md). Nothing copies upstream into them. Upstream
changes are read and ported by review, and this is what keeps the reading
honest: `rust/UPSTREAM_WATCH.toml` names upstream's repository and branch, the
last upstream commit reviewed, and which upstream path each crate came from. A
path may carry its own reviewed commit: a newly mapped path starts at the
upstream commit its crate left from. The watch resolves upstream's tip. When the
tip is past a reviewed commit, it lists every upstream commit since then that
touches a path it covers, with the crates it concerns, and fails naming them.

A red run is closed by porting each listed commit into its crate, or recording
it as rejected in that crate's README with a one-line reason, then advancing
`reviewed` to the tip that was read.

The watch fetches upstream's history without file contents (a blobless fetch)
into a temporary repository, which it deletes. It never fetches anything into a
build or the working tree.

`--stamps` reads this tree, not upstream: every crate with a source file whose
header names monero-oxide (its provenance stamp) must be mapped, so ported code
cannot sit outside the watch. It runs with the grep gates.

Exit status is the verdict (rule 46): 0 nothing unread, 1 unread commits, an
unmapped stamped crate or a refusal, 2 a usage or fetch error. `--selftest`
runs the rules on a local repository built for the purpose, with no network.
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import re
import subprocess
import sys
import tempfile
import tomllib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
WATCH_FILE = os.path.join("rust", "UPSTREAM_WATCH.toml")
SHA = re.compile(r"[0-9a-f]{40}")


@dataclasses.dataclass(frozen=True)
class Mapping:
    """An upstream path, and the first-party crates that came from it."""

    upstream: str  # a directory or file in upstream's tree, no trailing slash
    crates: tuple[str, ...]  # the crates' directories here, from the repository's root
    reviewed: str | None = None  # this path's own last reviewed commit, if not the upstream's


@dataclasses.dataclass(frozen=True)
class Watch:
    repository: str
    branch: str
    reviewed: str
    mappings: tuple[Mapping, ...]

    def mapping_for(self, path: str) -> Mapping | None:
        """The mapping an upstream file belongs to: the longest mapped path containing it."""
        best = None
        for m in self.mappings:
            if path == m.upstream or path.startswith(m.upstream + "/"):
                if best is None or len(m.upstream) > len(best.upstream):
                    best = m
        return best

    def start(self, m: Mapping) -> str:
        """The last reviewed commit for a mapping: its own, or the upstream's."""
        return m.reviewed or self.reviewed


@dataclasses.dataclass(frozen=True)
class Unread:
    """An upstream commit since the reviewed one that touches a mapped path."""

    sha: str
    date: str
    subject: str
    crates: tuple[str, ...]


class Refusal(Exception):
    """The watch file or upstream's history is not what the watch can read."""


def load(path: str, root: str) -> Watch:
    """Parse and check the watch file. Every mapped crate must exist here (rule 47)."""
    with open(path, "rb") as fh:
        doc = tomllib.load(fh)
    try:
        upstream = doc["upstream"]
        repository, branch, reviewed = upstream["repository"], upstream["branch"], upstream["reviewed"]
        raw = doc["path"]
    except KeyError as missing:
        raise Refusal(f"{path}: no {missing}") from None
    if not SHA.fullmatch(reviewed):
        raise Refusal(f"{path}: reviewed is not a full commit hash: {reviewed!r}")
    try:
        mappings = tuple(
            Mapping(m["upstream"].rstrip("/"), tuple(c.rstrip("/") for c in m["crates"]), m.get("reviewed"))
            for m in raw
        )
    except KeyError as missing:
        raise Refusal(f"{path}: a [[path]] has no {missing}") from None
    if not mappings:
        raise Refusal(f"{path}: maps no upstream path")
    seen = set()
    for m in mappings:
        if m.upstream in seen:
            raise Refusal(f"{path}: {m.upstream} is mapped twice")
        seen.add(m.upstream)
        if not m.crates:
            raise Refusal(f"{path}: {m.upstream} maps to no crate")
        if m.reviewed is not None and not SHA.fullmatch(m.reviewed):
            raise Refusal(f"{path}: {m.upstream}'s reviewed is not a full commit hash: {m.reviewed!r}")
        for crate in m.crates:
            if not os.path.isfile(os.path.join(root, crate, "Cargo.toml")):
                raise Refusal(f"{path}: {m.upstream} maps to {crate}, which is not a crate here")
    return Watch(repository, branch, reviewed, mappings)


def git(*args: str, cwd: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True).stdout


def resolve_tip(watch: Watch, scratch: str) -> str:
    out = git("ls-remote", watch.repository, f"refs/heads/{watch.branch}", cwd=scratch)
    tip = out.split()[0] if out.strip() else ""
    if not SHA.fullmatch(tip):
        raise Refusal(f"{watch.repository} has no branch {watch.branch}")
    return tip


def unread(watch: Watch, scratch: str, tip: str) -> list[Unread]:
    """The commits after a mapping's reviewed commit, up to the tip, that touch the paths it
    covers, oldest first. A commit names the crates of the files it touches whose mapping has
    not reviewed it."""
    git("init", "-q", "--bare", cwd=scratch)
    git("fetch", "-q", "--no-tags", "--filter=blob:none", watch.repository, tip, cwd=scratch)
    starts = sorted({watch.start(m) for m in watch.mappings})
    since: dict[str, set[str]] = {}
    for start in starts:
        try:
            git("merge-base", "--is-ancestor", start, tip, cwd=scratch)
        except subprocess.CalledProcessError:
            raise Refusal(
                f"the reviewed commit {start} is not on {watch.branch} at {tip}: upstream "
                "rewrote its history, or the watch file names a commit from elsewhere"
            ) from None
        since[start] = set(git("rev-list", f"{start}..{tip}", cwd=scratch).split())
    candidates: set[str] = set()
    for start in starts:
        paths = [m.upstream for m in watch.mappings if watch.start(m) == start]
        candidates |= set(git("rev-list", f"{start}..{tip}", "--", *paths, cwd=scratch).split())
    found = []
    for sha in git("rev-list", "--reverse", "--topo-order", tip, cwd=scratch).split():
        if sha not in candidates:
            continue
        files = git("diff-tree", "--no-commit-id", "--name-only", "-r", "-m", sha, cwd=scratch).split("\n")
        crates = sorted({
            c
            for f in files
            if f and (m := watch.mapping_for(f)) is not None and sha in since[watch.start(m)]
            for c in m.crates
        })
        if not crates:
            continue  # it touches only paths whose own reviewed commit already covers it
        date, subject = git("log", "-1", "--format=%as%x00%s", sha, cwd=scratch).rstrip("\n").split("\0", 1)
        found.append(Unread(sha, date, subject, tuple(crates)))
    return found


def run(watch: Watch) -> int:
    """The verdict. Nothing is unread without reading only when every mapping's reviewed commit,
    its own or the upstream's, is the tip: a path with its own older reviewed commit is read even
    when the upstream's reviewed commit is the tip, and `unread` refuses one that is off the
    branch."""
    starts = {watch.start(m) for m in watch.mappings}
    with tempfile.TemporaryDirectory(prefix="upstream-watch-") as scratch:
        tip = resolve_tip(watch, scratch)
        if starts == {tip}:
            print(f"upstream watch: {watch.branch} is at the reviewed commit {tip[:10]}; nothing unread")
            return 0
        commits = unread(watch, scratch, tip)
    if not commits:
        print(
            f"upstream watch: no commit up to {watch.branch}'s tip {tip[:10]} touches a mapped path "
            f"its reviewed commit has not covered; set `reviewed` in {WATCH_FILE} to the tip and drop "
            "each path's own `reviewed` when convenient"
        )
        return 0
    print(f"upstream watch: {len(commits)} upstream commit(s) are unread (tip {tip}):")
    for c in commits:
        print(f"  {c.sha[:10]} {c.date} {c.subject}  ->  {', '.join(c.crates)}")
    print("Port each into its crate, or record it as rejected in that crate's README with a reason;")
    print(f"then set `reviewed` in {WATCH_FILE} to {tip}, and drop each path's own `reviewed`.")
    return 1


STAMP = re.compile(r"monero-oxide")


def stamped(path: str) -> bool:
    """Whether a source file's header (its leading comment block) names monero-oxide."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            text = line.strip()
            if not text:
                continue
            if not text.startswith("//"):
                return False
            if STAMP.search(text):
                return True
    return False


def crate_of(path: str, root: str) -> str | None:
    """The crate a file belongs to: its nearest directory holding a Cargo.toml."""
    d = os.path.dirname(path)
    while d:
        if os.path.isfile(os.path.join(root, d, "Cargo.toml")):
            return d
        d = os.path.dirname(d)
    return None


def unmapped_stamps(watch: Watch, root: str, files: list[str]) -> tuple[dict[str, list[str]], int]:
    """The stamped crates no mapping names, with their stamped files; and how many crates carry
    the stamp at all."""
    mapped = {c for m in watch.mappings for c in m.crates}
    by_crate: dict[str, list[str]] = {}
    for f in files:
        if f.endswith(".rs") and stamped(os.path.join(root, f)):
            crate = crate_of(f, root)
            if crate is not None:
                by_crate.setdefault(crate, []).append(f)
    return {c: fs for c, fs in sorted(by_crate.items()) if c not in mapped}, len(by_crate)


def stamps(watch: Watch, root: str) -> int:
    files = git("ls-files", "-z", "--", "*.rs", cwd=root).split("\0")
    missing, count = unmapped_stamps(watch, root, [f for f in files if f])
    if count == 0:
        # Rule 47: the subject is gone or the stamp's wording changed; either way say so.
        print("upstream watch: REFUSED: no source file carries the monero-oxide stamp", file=sys.stderr)
        return 1
    if missing:
        print(f"upstream watch: {len(missing)} crate(s) carry the monero-oxide stamp and are not mapped "
              f"in {WATCH_FILE}:")
        for crate, fs in missing.items():
            print(f"  {crate}: {', '.join(fs[:3])}{' …' if len(fs) > 3 else ''}")
        print("Map each to the upstream path it came from, starting at the upstream commit it left from.")
        return 1
    print(f"upstream watch: all {count} crates carrying the monero-oxide stamp are mapped")
    return 0


def selftest() -> int:
    """The rules on a local upstream: nothing unread, unread commits named with their crates,
    an unmapped commit ignored, the longest mapping winning, a path with its own older reviewed
    commit listing what only it has not read, and read even when the upstream's reviewed commit is
    the tip, a rewritten history refused (for a path's own reviewed commit too), a watch file naming a
    crate that is not here refused; and the stamp check finding an unmapped stamped crate and
    refusing a tree with no stamp at all."""
    failures = 0

    def check(name: str, ok: bool) -> None:
        nonlocal failures
        print(f"selftest: {name}: {'as required' if ok else 'WRONG'}")
        failures += 0 if ok else 1

    with tempfile.TemporaryDirectory() as tmp:
        up, here = os.path.join(tmp, "upstream"), os.path.join(tmp, "here")
        os.makedirs(up)
        for crate in ("rust/a", "rust/a-sub", "rust/b", "rust/c"):
            os.makedirs(os.path.join(here, crate))
            open(os.path.join(here, crate, "Cargo.toml"), "w").close()

        def commit(path: str, subject: str) -> str:
            full = os.path.join(up, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "a") as fh:
                fh.write(subject + "\n")
            git("add", path, cwd=up)
            git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", subject, cwd=up)
            return git("rev-parse", "HEAD", cwd=up).strip()

        git("init", "-q", "-b", "main", cwd=up)
        base = commit("crypto/a/src/lib.rs", "base")
        maps = (
            Mapping("crypto/a", ("rust/a",)),
            Mapping("crypto/a/sub", ("rust/a-sub",)),
            Mapping("crypto/b", ("rust/b",)),
        )

        def watch(reviewed: str, extra: tuple[Mapping, ...] = ()) -> Watch:
            return Watch(up, "main", reviewed, maps + extra)

        def listed(reviewed: str, extra: tuple[Mapping, ...] = ()) -> list[Unread]:
            with tempfile.TemporaryDirectory() as scratch:
                w = watch(reviewed, extra)
                return unread(w, scratch, resolve_tip(w, scratch))

        check("the reviewed commit at the tip reads nothing", run(watch(base)) == 0)
        commit("README.md", "unmapped")
        check("a commit touching no mapped path is not listed", listed(base) == [])
        sub = commit("crypto/a/sub/x.rs", "into the sub-crate")
        both = commit("crypto/b/y.rs", "into b")
        found = listed(base)
        check("each unread commit is listed, oldest first", [c.sha for c in found] == [sub, both])
        check("the longest mapping wins", found[0].crates == ("rust/a-sub",))
        check("the crate is named", found[1].crates == ("rust/b",))
        check("the reviewed commit itself is not listed", listed(sub) == [found[1]])
        # A path mapped late starts at its own, older reviewed commit: the commits since then that
        # touch it are listed for its crates only, and a commit the upstream's reviewed commit
        # already covers is not listed for the other paths.
        late = (Mapping("app/c", ("rust/c", "rust/b"), base),)
        old_c = commit("app/c/z.rs", "into c, before the reviewed commit")
        both_c = commit("crypto/a/w.rs", "into a and c")
        git("rm", "-q", "crypto/a/w.rs", cwd=up)
        with open(os.path.join(up, "app/c/z.rs"), "a") as fh:
            fh.write("again\n")
        git("add", "app/c/z.rs", cwd=up)
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "a and c again", cwd=up)
        again = git("rev-parse", "HEAD", cwd=up).strip()
        found = listed(both_c, late)
        check(
            "a path with its own reviewed commit lists what only it has not read",
            [(c.sha, c.crates) for c in found]
            == [(old_c, ("rust/b", "rust/c")), (again, ("rust/a", "rust/b", "rust/c"))],
        )
        check(
            "a path with its own older reviewed commit is read when the upstream's is the tip",
            run(watch(again, late)) == 1,
        )
        at_tip = (Mapping("app/c", ("rust/c",), again),)
        check("every reviewed commit at the tip reads nothing", run(watch(again, at_tip)) == 0)
        git("checkout", "-q", "--orphan", "rewritten", cwd=up)
        rewritten = commit("crypto/a/src/lib.rs", "rewritten history")
        git("branch", "-q", "-D", "main", cwd=up)
        git("branch", "-q", "-m", "main", cwd=up)
        try:
            listed(both)
            check("a reviewed commit off the branch is refused", False)
        except Refusal:
            check("a reviewed commit off the branch is refused", True)
        try:
            run(watch(rewritten, (Mapping("app/c", ("rust/c",), both),)))
            check("a path's reviewed commit off the branch is refused when the upstream's is the tip", False)
        except Refusal:
            check("a path's reviewed commit off the branch is refused when the upstream's is the tip", True)

        bad = os.path.join(tmp, "watch.toml")
        with open(bad, "w") as fh:
            fh.write(f'[upstream]\nrepository = "{up}"\nbranch = "main"\nreviewed = "{base}"\n'
                     '[[path]]\nupstream = "crypto/d"\ncrates = ["rust/d"]\n')
        try:
            load(bad, here)
            check("a mapping to a crate not here is refused", False)
        except Refusal:
            check("a mapping to a crate not here is refused", True)
        with open(bad, "w") as fh:
            fh.write(f'[upstream]\nrepository = "{up}"\nbranch = "main"\nreviewed = "{base[:10]}"\n'
                     '[[path]]\nupstream = "crypto/a"\ncrates = ["rust/a"]\n')
        try:
            load(bad, here)
            check("an abbreviated reviewed commit is refused", False)
        except Refusal:
            check("an abbreviated reviewed commit is refused", True)

        def source(path: str, text: str) -> None:
            os.makedirs(os.path.dirname(os.path.join(here, path)), exist_ok=True)
            with open(os.path.join(here, path), "w") as fh:
                fh.write(text)

        source("rust/a/src/lib.rs", "// Copyright\n//\n// Provenance: forked from monero-oxide.\n\nfn f() {}\n")
        source("rust/c/src/x.rs", "// Adapted from monero-oxide (a wallet), MIT license.\nfn g() {}\n")
        source("rust/b/src/y.rs", "//! Ours.\nfn h() {}\n// monero-oxide, mentioned below the header\n")
        files = ["rust/a/src/lib.rs", "rust/c/src/x.rs", "rust/b/src/y.rs"]
        missing, count = unmapped_stamps(watch(base), here, files)
        check("a stamped crate no mapping names is found", list(missing) == ["rust/c"] and count == 2)
        missing, _ = unmapped_stamps(watch(base, late), here, files)
        check("a stamped crate a mapping names passes", missing == {})
        check("a mention below the header is not a stamp", not stamped(os.path.join(here, "rust/b/src/y.rs")))
        _, count = unmapped_stamps(watch(base), here, ["rust/b/src/y.rs"])
        check("a tree with no stamp at all is seen as such (the gate refuses it)", count == 0)

    print(f"selftest: {'ok' if not failures else f'FAILED ({failures} wrong)'}")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--selftest", action="store_true", help="check the rules on a local repository")
    mode.add_argument("--stamps", action="store_true",
                      help="check that every crate carrying the monero-oxide stamp is mapped (no network)")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    try:
        watch = load(os.path.join(ROOT, WATCH_FILE), ROOT)
        return stamps(watch, ROOT) if args.stamps else run(watch)
    except Refusal as why:
        print(f"upstream watch: REFUSED: {why}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as err:
        print(f"upstream watch: git {' '.join(err.cmd[1:])} failed: {err.stderr.strip()}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
