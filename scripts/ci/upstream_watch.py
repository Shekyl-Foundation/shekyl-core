#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""The upstream watch: has upstream changed code a first-party crate came from?

Six crates in this workspace came from monero-oxide's FCMP++ crypto (the
first-party round, docs/SHEKYL_OXIDE_VENDORING.md). Nothing copies upstream into
them. Upstream changes are read and ported by review, and this is what keeps
the reading honest: `rust/UPSTREAM_WATCH.toml` names upstream's repository and
branch, the last upstream commit reviewed, and which upstream path each crate
came from. The watch resolves upstream's tip. When the tip is past the reviewed
commit, it lists every upstream commit since then that touches a mapped path,
with the crates it concerns, and fails naming them.

A red run is closed by porting each listed commit into its crate, or recording
it as rejected in that crate's README with a one-line reason, then advancing
`reviewed` to the tip that was read.

The watch fetches upstream's history without file contents (a blobless fetch)
into a temporary repository, which it deletes. It never fetches anything into a
build or the working tree.

Exit status is the verdict (rule 46): 0 nothing unread, 1 unread commits or a
refusal, 2 a usage or fetch error. `--selftest` runs the rules on a local
repository built for the purpose, with no network.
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
    """An upstream path, and the first-party crate that came from it."""

    upstream: str  # a directory in upstream's tree, no trailing slash
    crate: str  # the crate's directory here, from the repository's root


@dataclasses.dataclass(frozen=True)
class Watch:
    repository: str
    branch: str
    reviewed: str
    mappings: tuple[Mapping, ...]

    def crate_for(self, path: str) -> str | None:
        """The crate an upstream file belongs to: the longest mapped directory containing it."""
        best = None
        for m in self.mappings:
            if path == m.upstream or path.startswith(m.upstream + "/"):
                if best is None or len(m.upstream) > len(best.upstream):
                    best = m
        return best.crate if best else None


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
    mappings = tuple(Mapping(m["upstream"].rstrip("/"), m["crate"].rstrip("/")) for m in raw)
    if not mappings:
        raise Refusal(f"{path}: maps no upstream path")
    seen = set()
    for m in mappings:
        if m.upstream in seen:
            raise Refusal(f"{path}: {m.upstream} is mapped twice")
        seen.add(m.upstream)
        if not os.path.isfile(os.path.join(root, m.crate, "Cargo.toml")):
            raise Refusal(f"{path}: {m.upstream} maps to {m.crate}, which is not a crate here")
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
    """The commits reviewed..tip touching a mapped path, oldest first."""
    git("init", "-q", "--bare", cwd=scratch)
    git("fetch", "-q", "--no-tags", "--filter=blob:none", watch.repository, tip, cwd=scratch)
    try:
        git("merge-base", "--is-ancestor", watch.reviewed, tip, cwd=scratch)
    except subprocess.CalledProcessError:
        raise Refusal(
            f"the reviewed commit {watch.reviewed} is not on {watch.branch} at {tip}: upstream "
            "rewrote its history, or the watch file names a commit from elsewhere"
        ) from None
    paths = [m.upstream for m in watch.mappings]
    shas = git("rev-list", "--reverse", f"{watch.reviewed}..{tip}", "--", *paths, cwd=scratch).split()
    found = []
    for sha in shas:
        date, subject = git("log", "-1", "--format=%as%x00%s", sha, cwd=scratch).rstrip("\n").split("\0", 1)
        files = git("diff-tree", "--no-commit-id", "--name-only", "-r", "-m", sha, cwd=scratch).split("\n")
        crates = sorted({c for f in files if f and (c := watch.crate_for(f))})
        found.append(Unread(sha, date, subject, tuple(crates)))
    return found


def run(watch: Watch) -> int:
    with tempfile.TemporaryDirectory(prefix="upstream-watch-") as scratch:
        tip = resolve_tip(watch, scratch)
        if tip == watch.reviewed:
            print(f"upstream watch: {watch.branch} is at the reviewed commit {tip[:10]}; nothing unread")
            return 0
        commits = unread(watch, scratch, tip)
    if not commits:
        print(
            f"upstream watch: {watch.branch} moved {watch.reviewed[:10]}..{tip[:10]} and no commit "
            "touches a mapped path; advance `reviewed` when convenient"
        )
        return 0
    print(f"upstream watch: {len(commits)} upstream commit(s) since {watch.reviewed[:10]} are unread "
          f"(tip {tip}):")
    for c in commits:
        print(f"  {c.sha[:10]} {c.date} {c.subject}  ->  {', '.join(c.crates)}")
    print("Port each into its crate, or record it as rejected in that crate's README with a reason;")
    print(f"then set `reviewed` in {WATCH_FILE} to {tip}.")
    return 1


def selftest() -> int:
    """The rules on a local upstream: nothing unread, unread commits named with their crates,
    an unmapped commit ignored, the longest mapping winning, a rewritten history refused, and
    a watch file naming a crate that is not here refused."""
    failures = 0

    def check(name: str, ok: bool) -> None:
        nonlocal failures
        print(f"selftest: {name}: {'as required' if ok else 'WRONG'}")
        failures += 0 if ok else 1

    with tempfile.TemporaryDirectory() as tmp:
        up, here = os.path.join(tmp, "upstream"), os.path.join(tmp, "here")
        os.makedirs(up)
        for crate in ("rust/a", "rust/a-sub", "rust/b"):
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
        maps = (Mapping("crypto/a", "rust/a"), Mapping("crypto/a/sub", "rust/a-sub"), Mapping("crypto/b", "rust/b"))

        def watch(reviewed: str) -> Watch:
            return Watch(up, "main", reviewed, maps)

        def listed(reviewed: str) -> list[Unread]:
            with tempfile.TemporaryDirectory() as scratch:
                return unread(watch(reviewed), scratch, resolve_tip(watch(reviewed), scratch))

        with tempfile.TemporaryDirectory() as scratch:
            check("the reviewed commit at the tip reads nothing", resolve_tip(watch(base), scratch) == base)
        commit("README.md", "unmapped")
        check("a commit touching no mapped path is not listed", listed(base) == [])
        sub = commit("crypto/a/sub/x.rs", "into the sub-crate")
        both = commit("crypto/b/y.rs", "into b")
        found = listed(base)
        check("each unread commit is listed, oldest first", [c.sha for c in found] == [sub, both])
        check("the longest mapping wins", found[0].crates == ("rust/a-sub",))
        check("the crate is named", found[1].crates == ("rust/b",))
        check("the reviewed commit itself is not listed", listed(sub) == [found[1]])
        git("checkout", "-q", "--orphan", "rewritten", cwd=up)
        commit("crypto/a/src/lib.rs", "rewritten history")
        git("branch", "-q", "-D", "main", cwd=up)
        git("branch", "-q", "-m", "main", cwd=up)
        try:
            listed(both)
            check("a reviewed commit off the branch is refused", False)
        except Refusal:
            check("a reviewed commit off the branch is refused", True)

        bad = os.path.join(tmp, "watch.toml")
        with open(bad, "w") as fh:
            fh.write(f'[upstream]\nrepository = "{up}"\nbranch = "main"\nreviewed = "{base}"\n'
                     '[[path]]\nupstream = "crypto/c"\ncrate = "rust/c"\n')
        try:
            load(bad, here)
            check("a mapping to a crate not here is refused", False)
        except Refusal:
            check("a mapping to a crate not here is refused", True)
        with open(bad, "w") as fh:
            fh.write(f'[upstream]\nrepository = "{up}"\nbranch = "main"\nreviewed = "{base[:10]}"\n'
                     '[[path]]\nupstream = "crypto/a"\ncrate = "rust/a"\n')
        try:
            load(bad, here)
            check("an abbreviated reviewed commit is refused", False)
        except Refusal:
            check("an abbreviated reviewed commit is refused", True)

    print(f"selftest: {'ok' if not failures else f'FAILED ({failures} wrong)'}")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--selftest", action="store_true", help="check the rules on a local repository")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    try:
        return run(load(os.path.join(ROOT, WATCH_FILE), ROOT))
    except Refusal as why:
        print(f"upstream watch: REFUSED: {why}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as err:
        print(f"upstream watch: git {' '.join(err.cmd[1:])} failed: {err.stderr.strip()}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
