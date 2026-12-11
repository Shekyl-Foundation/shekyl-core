#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""The upstream watch: has upstream changed code a first-party crate came from?

Crates in this workspace came from two upstreams. From monero-oxide: its FCMP++ crypto (the
first-party round) and code forked out of its application layer
(docs/SHEKYL_OXIDE_VENDORING.md). From serai: the FROST, DKG, Schnorr, multiexp, Ed25519 group,
ciphersuite and transcript crates (the first-party round's Part B). Nothing copies upstream into
them. Upstream changes are read and ported by review, and this is what keeps the reading honest.

`rust/UPSTREAM_WATCH.toml` lists the upstreams. Each names its repository and branch, the last
commit reviewed, the text its provenance stamp carries, and which upstream path each crate came
from. A path may carry its own reviewed commit: a newly mapped path starts at the upstream commit
its crate left from. A path may instead be `skipped`, with the reason: code under it that Shekyl
does not take. For each upstream the watch resolves the tip, and when the tip is past a reviewed
commit it lists every commit on the branch's first-parent line since then that touches a path it
covers, with the crates it concerns. A merge is one change, what it brings to the branch.

A crate whose upstream commit is not established (no public commit holds the sources it was
published from) is watched through its crates.io package instead: a `[[release]]` names the
package and the last version reviewed, and the watch lists every later version the crates.io
index carries, yanked ones excepted.

A pinned dependency is watched the same way: a `[[dependency]]` names a crates.io package the
workspace builds against at an exact pin (the post-quantum signature and KEM crates), the last
version read, and the document that records the reading. A release is read before the pin moves
to it: the locked version may not be newer than `reviewed`, so moving the pin without reading the
release is refused here, in this tree, with no network.

The watch fails naming what is unread. A red run is closed by porting each listed commit or
release into its crate, or recording it as rejected in that crate's README with a one-line
reason, then advancing `reviewed` to what was read. A dependency's release is read against the
pin and recorded in its record; moving the pin is its own change.

The watch fetches upstream's history without file contents (a blobless fetch) into a temporary
repository, which it deletes, and reads the crates.io index's entry for a package (its version
list, no package contents). It never fetches anything into a build or the working tree.

`--stamps` reads this tree, not upstream: every crate with a source file whose header carries an
upstream's provenance stamp must be mapped to that upstream (a path, or a release), so ported code
cannot sit outside the watch; and every pinned dependency must be in `rust/Cargo.lock` at a
version no newer than the one read. It runs with the grep gates.

Exit status is the verdict (rule 46): 0 nothing unread, 1 unread commits or releases, an unmapped
stamped crate or a refusal, 2 a usage or fetch error. `--selftest` runs the rules on a local
repository and a local index built for the purpose, with no network.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
WATCH_FILE = os.path.join("rust", "UPSTREAM_WATCH.toml")
LOCK_FILE = os.path.join("rust", "Cargo.lock")
SHA = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")
INDEX = "https://index.crates.io"


@dataclasses.dataclass(frozen=True)
class Mapping:
    """An upstream path, and the first-party crates that came from it."""

    upstream: str  # a directory or file in upstream's tree, no trailing slash
    crates: tuple[str, ...]  # the crates' directories here, from the repository's root; none if skipped
    reviewed: str | None = None  # this path's own last reviewed commit, if not the upstream's
    skipped: str | None = None  # why Shekyl takes nothing under this path


@dataclasses.dataclass(frozen=True)
class Watch:
    """One upstream repository: its branch, its last reviewed commit and its mapped paths."""

    repository: str
    branch: str
    reviewed: str
    mappings: tuple[Mapping, ...]
    name: str = "upstream"
    stamp: str = "monero-oxide"  # the text a source file's header carries when it came from here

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


@dataclasses.dataclass(frozen=True)
class Release:
    """A crates.io package a crate came from, when no upstream commit is established for it."""

    upstream: str  # the upstream whose stamp the crates carry
    package: str
    reviewed: str  # the last version read
    crates: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class Dependency:
    """A crates.io package the workspace builds against at a pin: its releases are read before the
    pin moves to one."""

    package: str
    reviewed: str  # the last version read; the locked version is never newer
    record: str  # the document, from the repository's root, that records each reading


@dataclasses.dataclass(frozen=True)
class Config:
    upstreams: tuple[Watch, ...]
    releases: tuple[Release, ...] = ()
    dependencies: tuple[Dependency, ...] = ()


class Refusal(Exception):
    """The watch file or upstream's history is not what the watch can read."""


def load(path: str, root: str) -> Config:
    """Parse and check the watch file. Every mapped crate must exist here (rule 47)."""
    with open(path, "rb") as fh:
        doc = tomllib.load(fh)
    raw_upstreams = doc.get("upstream")
    if not isinstance(raw_upstreams, list) or not raw_upstreams:
        raise Refusal(f"{path}: no [[upstream]]")
    upstreams = tuple(load_upstream(path, root, u) for u in raw_upstreams)
    names = [u.name for u in upstreams]
    if len(set(names)) != len(names):
        raise Refusal(f"{path}: an upstream is named twice")
    releases = []
    for r in doc.get("release", []):
        try:
            release = Release(r["upstream"], r["package"], r["reviewed"], tuple(c.rstrip("/") for c in r["crates"]))
        except KeyError as missing:
            raise Refusal(f"{path}: a [[release]] has no {missing}") from None
        if release.upstream not in names:
            raise Refusal(f"{path}: {release.package}'s upstream {release.upstream!r} is not an [[upstream]]")
        if not VERSION.fullmatch(release.reviewed):
            raise Refusal(f"{path}: {release.package}'s reviewed is not a version: {release.reviewed!r}")
        if not release.crates:
            raise Refusal(f"{path}: {release.package} maps to no crate")
        check_crates(path, root, release.package, release.crates)
        releases.append(release)
    dependencies = []
    for d in doc.get("dependency", []):
        try:
            dependency = Dependency(d["package"], d["reviewed"], d["record"])
        except KeyError as missing:
            raise Refusal(f"{path}: a [[dependency]] has no {missing}") from None
        if not VERSION.fullmatch(dependency.reviewed):
            raise Refusal(f"{path}: {dependency.package}'s reviewed is not a version: {dependency.reviewed!r}")
        if not os.path.isfile(os.path.join(root, dependency.record)):
            raise Refusal(f"{path}: {dependency.package}'s record {dependency.record} is not a file here")
        dependencies.append(dependency)
    packages = [r.package for r in releases] + [d.package for d in dependencies]
    if len(set(packages)) != len(packages):
        raise Refusal(f"{path}: a package is watched twice")
    return Config(upstreams, tuple(releases), tuple(dependencies))


def check_crates(path: str, root: str, what: str, crates: tuple[str, ...]) -> None:
    for crate in crates:
        if not os.path.isfile(os.path.join(root, crate, "Cargo.toml")):
            raise Refusal(f"{path}: {what} maps to {crate}, which is not a crate here")


def load_upstream(path: str, root: str, upstream: dict) -> Watch:
    try:
        name, stamp = upstream["name"], upstream["stamp"]
        repository, branch, reviewed = upstream["repository"], upstream["branch"], upstream["reviewed"]
        raw = upstream["path"]
    except KeyError as missing:
        raise Refusal(f"{path}: an [[upstream]] has no {missing}") from None
    if not SHA.fullmatch(reviewed):
        raise Refusal(f"{path}: {name}'s reviewed is not a full commit hash: {reviewed!r}")
    if not stamp.strip():
        raise Refusal(f"{path}: {name}'s stamp is empty")
    try:
        mappings = tuple(
            Mapping(
                m["upstream"].rstrip("/"),
                tuple(c.rstrip("/") for c in m["crates"]),
                m.get("reviewed"),
                m.get("skipped"),
            )
            for m in raw
        )
    except KeyError as missing:
        raise Refusal(f"{path}: a path of {name} has no {missing}") from None
    if not mappings:
        raise Refusal(f"{path}: {name} maps no upstream path")
    seen = set()
    for m in mappings:
        if m.upstream in seen:
            raise Refusal(f"{path}: {name}'s {m.upstream} is mapped twice")
        seen.add(m.upstream)
        if m.skipped is not None:
            if m.crates or m.reviewed is not None or not m.skipped.strip():
                raise Refusal(f"{path}: {name}'s skipped {m.upstream} must give a reason and no crate")
            continue
        if not m.crates:
            raise Refusal(f"{path}: {name}'s {m.upstream} maps to no crate")
        if m.reviewed is not None and not SHA.fullmatch(m.reviewed):
            raise Refusal(f"{path}: {name}'s {m.upstream}'s reviewed is not a full commit hash: {m.reviewed!r}")
        check_crates(path, root, f"{name}'s {m.upstream}", m.crates)
    return Watch(repository, branch, reviewed, mappings, name, stamp)


def git(*args: str, cwd: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True).stdout


def resolve_tip(watch: Watch, scratch: str) -> str:
    out = git("ls-remote", watch.repository, f"refs/heads/{watch.branch}", cwd=scratch)
    tip = out.split()[0] if out.strip() else ""
    if not SHA.fullmatch(tip):
        raise Refusal(f"{watch.repository} has no branch {watch.branch}")
    return tip


def unread(watch: Watch, scratch: str, tip: str) -> list[Unread]:
    """The commits on the branch's first-parent line after a mapping's reviewed commit, up to the
    tip, that touch the paths it covers, oldest first. A merge is one change: what it brings to
    the branch, its diff against its first parent; the side branch's own commits are not listed one
    by one. A commit names the crates of the files it touches whose mapping has not reviewed it."""
    git("init", "-q", "--bare", cwd=scratch)
    git("fetch", "-q", "--no-tags", "--filter=blob:none", watch.repository, tip, cwd=scratch)
    taken = [m for m in watch.mappings if m.skipped is None]
    starts = sorted({watch.start(m) for m in taken})
    since: dict[str, set[str]] = {}
    for start in starts:
        try:
            git("merge-base", "--is-ancestor", start, tip, cwd=scratch)
        except subprocess.CalledProcessError:
            raise Refusal(
                f"the reviewed commit {start} is not on {watch.branch} at {tip}: upstream "
                "rewrote its history, or the watch file names a commit from elsewhere"
            ) from None
        since[start] = set(git("rev-list", "--first-parent", f"{start}..{tip}", cwd=scratch).split())
    candidates: set[str] = set()
    for start in starts:
        paths = [m.upstream for m in taken if watch.start(m) == start]
        candidates |= set(git("rev-list", "--first-parent", f"{start}..{tip}", "--", *paths, cwd=scratch).split())
    found = []
    for sha in git("rev-list", "--reverse", "--first-parent", tip, cwd=scratch).split():
        if sha not in candidates:
            continue
        files = git("diff-tree", "--name-only", "-r", f"{sha}^1", sha, cwd=scratch).split("\n")
        crates = sorted({
            c
            for f in files
            if f and (m := watch.mapping_for(f)) is not None and m.skipped is None
            and sha in since[watch.start(m)]
            for c in m.crates
        })
        if not crates:
            continue  # it touches only skipped paths, or paths whose own reviewed commit covers it
        date, subject = git("log", "-1", "--format=%as%x00%s", sha, cwd=scratch).rstrip("\n").split("\0", 1)
        found.append(Unread(sha, date, subject, tuple(crates)))
    return found


def run_upstream(watch: Watch) -> int:
    """One upstream's verdict. Nothing is unread without reading only when every mapping's reviewed
    commit, its own or the upstream's, is the tip: a path with its own older reviewed commit is read
    even when the upstream's reviewed commit is the tip, and `unread` refuses one that is off the
    branch."""
    starts = {watch.start(m) for m in watch.mappings}
    with tempfile.TemporaryDirectory(prefix="upstream-watch-") as scratch:
        tip = resolve_tip(watch, scratch)
        if starts == {tip}:
            print(f"upstream watch: {watch.name}: {watch.branch} is at the reviewed commit {tip[:10]}; nothing unread")
            return 0
        commits = unread(watch, scratch, tip)
    if not commits:
        print(
            f"upstream watch: {watch.name}: no commit up to {watch.branch}'s tip {tip[:10]} touches a "
            f"mapped path its reviewed commit has not covered; set {watch.name}'s `reviewed` in {WATCH_FILE} "
            "to the tip and drop each path's own `reviewed` when convenient"
        )
        return 0
    print(f"upstream watch: {watch.name}: {len(commits)} upstream commit(s) are unread (tip {tip}):")
    for c in commits:
        print(f"  {c.sha[:10]} {c.date} {c.subject}  ->  {', '.join(c.crates)}")
    print("Port each into its crate, or record it as rejected in that crate's README with a reason;")
    print(f"then set {watch.name}'s `reviewed` in {WATCH_FILE} to {tip}, and drop each path's own `reviewed`.")
    return 1


def version_key(version: str) -> tuple:
    """Semantic-version order: a pre-release sorts before its release; build metadata is ignored."""
    m = VERSION.fullmatch(version)
    if m is None:
        raise Refusal(f"not a version: {version!r}")
    pre = m.group(4)
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else ()
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if pre else 1, parts)


def index_path(package: str) -> str:
    """A package's file in the crates.io index (the sparse index's layout)."""
    name = package.lower()
    if len(name) <= 2:
        return f"{len(name)}/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


def index_versions(index: str, package: str) -> list[tuple[str, bool]]:
    """Every version the index lists for a package, with whether it is yanked."""
    where = f"{index.rstrip('/')}/{index_path(package)}"
    try:
        if where.startswith(("https://", "http://")):
            request = urllib.request.Request(where, headers={"User-Agent": "shekyl-upstream-watch"})
            with urllib.request.urlopen(request, timeout=60) as response:
                body = response.read().decode()
        else:
            with open(where, encoding="utf-8") as fh:
                body = fh.read()
    except FileNotFoundError:
        raise Refusal(f"the index has no package {package}") from None
    except urllib.error.HTTPError as err:
        if err.code == 404:
            raise Refusal(f"the index has no package {package}") from None
        raise
    out = []
    for line in body.splitlines():
        if line.strip():
            entry = json.loads(line)
            out.append((entry["vers"], bool(entry.get("yanked", False))))
    return out


def unread_releases(release: Release, index: str) -> list[str]:
    """The versions after the reviewed one, yanked ones excepted, oldest first. The reviewed
    version must be in the index (rule 47): a package renamed or removed upstream is refused."""
    versions = index_versions(index, release.package)
    if release.reviewed not in {v for v, _ in versions}:
        raise Refusal(f"{release.package} {release.reviewed} is not in the index")
    floor = version_key(release.reviewed)
    return sorted((v for v, yanked in versions if not yanked and version_key(v) > floor), key=version_key)


def run_release(release: Release, index: str) -> int:
    newer = unread_releases(release, index)
    if not newer:
        print(f"upstream watch: {release.package}: {release.reviewed} is its latest release; nothing unread")
        return 0
    print(f"upstream watch: {release.package}: {len(newer)} release(s) after {release.reviewed} are unread: "
          f"{', '.join(newer)}  ->  {', '.join(release.crates)}")
    print("Read each against its crate; port or record it as rejected in the crate's README with a reason;")
    print(f"then set {release.package}'s `reviewed` in {WATCH_FILE} to {newer[-1]}.")
    return 1


def run_dependency(dependency: Dependency, index: str) -> int:
    newer = unread_releases(Release("", dependency.package, dependency.reviewed, ()), index)
    if not newer:
        print(f"upstream watch: {dependency.package}: {dependency.reviewed} is its latest release; nothing unread")
        return 0
    print(f"upstream watch: {dependency.package}: {len(newer)} release(s) after {dependency.reviewed} are unread: "
          f"{', '.join(newer)}  (a pinned dependency)")
    print(f"Read each against the pin and record the reading in {dependency.record}. Moving the pin is its")
    print("own change, and re-runs the checks docs/design/CRYPTO_AUDIT.md's standing checks name for it;")
    print(f"then set {dependency.package}'s `reviewed` in {WATCH_FILE} to {newer[-1]}.")
    return 1


def run(config: Config, index: str = INDEX) -> int:
    verdict = 0
    for watch in config.upstreams:
        verdict |= run_upstream(watch)
    for release in config.releases:
        verdict |= run_release(release, index)
    for dependency in config.dependencies:
        verdict |= run_dependency(dependency, index)
    return verdict


def locked_versions(lock: str) -> dict[str, list[str]]:
    """Every package in a Cargo.lock, with each version it is locked at."""
    with open(lock, "rb") as fh:
        doc = tomllib.load(fh)
    out: dict[str, list[str]] = {}
    for package in doc.get("package", []):
        out.setdefault(package["name"], []).append(package["version"])
    return out


def pins_ahead(config: Config, lock: str) -> list[str]:
    """Each pinned dependency the lock does not hold (rule 47: the subject is gone or renamed), or
    holds at a version newer than the one read: the pin moved without its release being read."""
    locked = locked_versions(lock)
    problems = []
    for d in config.dependencies:
        versions = locked.get(d.package)
        if not versions:
            problems.append(f"{d.package} is watched as a pinned dependency and {LOCK_FILE} does not hold it")
            continue
        ahead = [v for v in versions if version_key(v) > version_key(d.reviewed)]
        if ahead:
            problems.append(f"{d.package} is locked at {', '.join(ahead)}, after {d.reviewed}, the last release "
                            f"read: read it and record it in {d.record}, then advance `reviewed`")
    return problems


def stamped(path: str, stamp: str) -> bool:
    """Whether a source file's header (its leading comment block) carries an upstream's stamp."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            text = line.strip()
            if not text:
                continue
            if not text.startswith("//"):
                return False
            if stamp in text:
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


def unmapped_stamps(
    config: Config, watch: Watch, root: str, files: list[str]
) -> tuple[dict[str, list[str]], int]:
    """The crates carrying an upstream's stamp that neither its paths nor its releases name, with
    their stamped files; and how many crates carry that stamp at all."""
    mapped = {c for m in watch.mappings for c in m.crates}
    mapped |= {c for r in config.releases if r.upstream == watch.name for c in r.crates}
    by_crate: dict[str, list[str]] = {}
    for f in files:
        if f.endswith(".rs") and stamped(os.path.join(root, f), watch.stamp):
            crate = crate_of(f, root)
            if crate is not None:
                by_crate.setdefault(crate, []).append(f)
    return {c: fs for c, fs in sorted(by_crate.items()) if c not in mapped}, len(by_crate)


def stamps(config: Config, root: str) -> int:
    files = [f for f in git("ls-files", "-z", "--", "*.rs", cwd=root).split("\0") if f]
    verdict = 0
    if not config.dependencies:
        print(f"upstream watch: REFUSED: {WATCH_FILE} watches no pinned dependency", file=sys.stderr)
        verdict = 1
    problems = pins_ahead(config, os.path.join(root, LOCK_FILE))
    for problem in problems:
        print(f"upstream watch: {problem}")
    if problems:
        verdict = 1
    elif config.dependencies:
        print(f"upstream watch: all {len(config.dependencies)} pinned dependencies are locked at a version read")
    for watch in config.upstreams:
        missing, count = unmapped_stamps(config, watch, root, files)
        if count == 0:
            # Rule 47: the subject is gone or the stamp's wording changed; either way say so.
            print(f"upstream watch: REFUSED: no source file carries {watch.name}'s stamp ({watch.stamp!r})",
                  file=sys.stderr)
            verdict = 1
            continue
        if missing:
            print(f"upstream watch: {len(missing)} crate(s) carry {watch.name}'s stamp and are not mapped "
                  f"to it in {WATCH_FILE}:")
            for crate, fs in missing.items():
                print(f"  {crate}: {', '.join(fs[:3])}{' …' if len(fs) > 3 else ''}")
            print("Map each to the upstream path it came from, starting at the upstream commit it left from,")
            print("or, when no such commit is established, to its crates.io package as a [[release]].")
            verdict = 1
            continue
        print(f"upstream watch: all {count} crates carrying {watch.name}'s stamp are mapped")
    return verdict


def selftest() -> int:
    """The rules on a local upstream and a local index. Commits: nothing unread, unread commits
    named with their crates, an unmapped commit ignored, the longest mapping winning, a skipped
    path's commits not listed, a path with its own older reviewed commit listing what only it has
    not read and read even when the upstream's reviewed commit is the tip, a merge read as one
    change, a rewritten history refused (for a path's own reviewed commit too). Releases: later
    versions listed in order, yanked ones not, a reviewed version or package the index lacks refused. The watch file: a crate that is not
    here, an abbreviated commit, a skipped path naming a crate and a release of an unknown upstream
    refused. Stamps, per upstream: an unmapped stamped crate found, a crate mapped by a release
    passing, another upstream's mapping not counting, a tree with no stamp at all seen as such.
    Pinned dependencies: one loads with its record, a missing record, a bad version and a package
    watched twice refused; a later release listed and the latest reading nothing; the lock at or
    behind the version read passing, ahead of it or without the package refused."""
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

        check("the reviewed commit at the tip reads nothing", run_upstream(watch(base)) == 0)
        commit("README.md", "unmapped")
        check("a commit touching no mapped path is not listed", listed(base) == [])
        sub = commit("crypto/a/sub/x.rs", "into the sub-crate")
        both = commit("crypto/b/y.rs", "into b")
        found = listed(base)
        check("each unread commit is listed, oldest first", [c.sha for c in found] == [sub, both])
        check("the longest mapping wins", found[0].crates == ("rust/a-sub",))
        check("the crate is named", found[1].crates == ("rust/b",))
        check("the reviewed commit itself is not listed", listed(sub) == [found[1]])
        skip = (Mapping("crypto/a/other", (), None, "not taken"),)
        commit("crypto/a/other/v.rs", "into a skipped path")
        check("a commit touching only a skipped path is not listed", listed(both, skip) == [])
        check("without the skip, the longer mapping it falls to lists it", len(listed(both)) == 1)
        git("rm", "-q", "-r", "crypto/a/other", cwd=up)
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "drop the skipped path", cwd=up)
        both = git("rev-parse", "HEAD", cwd=up).strip()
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
            run_upstream(watch(again, late)) == 1,
        )
        at_tip = (Mapping("app/c", ("rust/c",), again),)
        check("every reviewed commit at the tip reads nothing", run_upstream(watch(again, at_tip)) == 0)
        # A side branch merged in: its commits are not listed one by one; the merge is, with what it
        # brings. A merge bringing nothing new to a mapped path is not listed.
        tip_before = git("rev-parse", "HEAD", cwd=up).strip()
        git("checkout", "-q", "-b", "side", base, cwd=up)
        commit("crypto/b/side.rs", "on the side branch")
        git("checkout", "-q", "main", cwd=up)
        git("-c", "user.name=t", "-c", "user.email=t@t", "merge", "-q", "--no-ff", "-m", "merge side", "side", cwd=up)
        merge = git("rev-parse", "HEAD", cwd=up).strip()
        git("checkout", "-q", "-b", "empty", tip_before, cwd=up)
        commit("README.md", "unmapped, on another side branch")
        git("checkout", "-q", "main", cwd=up)
        git("-c", "user.name=t", "-c", "user.email=t@t", "merge", "-q", "--no-ff", "-m", "merge empty", "empty", cwd=up)
        found = listed(tip_before)
        check("a merge is one change, listed with what it brings; a merge bringing nothing is not",
              [(c.sha, c.crates) for c in found] == [(merge, ("rust/b",))])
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
            run_upstream(watch(rewritten, (Mapping("app/c", ("rust/c",), both),)))
            check("a path's reviewed commit off the branch is refused when the upstream's is the tip", False)
        except Refusal:
            check("a path's reviewed commit off the branch is refused when the upstream's is the tip", True)

        bad = os.path.join(tmp, "watch.toml")
        head = f'[[upstream]]\nname = "up"\nstamp = "from up"\nrepository = "{up}"\nbranch = "main"\n'

        def refused(name: str, text: str) -> None:
            with open(bad, "w") as fh:
                fh.write(text)
            try:
                load(bad, here)
                check(name, False)
            except Refusal:
                check(name, True)

        a_path = '[[upstream.path]]\nupstream = "crypto/a"\ncrates = ["rust/a"]\n'
        refused("a mapping to a crate not here is refused",
                head + f'reviewed = "{base}"\n[[upstream.path]]\nupstream = "crypto/d"\ncrates = ["rust/d"]\n')
        refused("an abbreviated reviewed commit is refused", head + f'reviewed = "{base[:10]}"\n' + a_path)
        refused("a skipped path naming a crate is refused",
                head + f'reviewed = "{base}"\n' + a_path
                + '[[upstream.path]]\nupstream = "crypto/x"\ncrates = ["rust/b"]\nskipped = "not taken"\n')
        refused("a release of an unknown upstream is refused",
                head + f'reviewed = "{base}"\n' + a_path
                + '[[release]]\nupstream = "other"\npackage = "p"\nreviewed = "1.0.0"\ncrates = ["rust/b"]\n')
        with open(bad, "w") as fh:
            fh.write(head + f'reviewed = "{base}"\n' + a_path
                     + '[[upstream.path]]\nupstream = "crypto/x"\ncrates = []\nskipped = "not taken"\n'
                     + '[[release]]\nupstream = "up"\npackage = "p"\nreviewed = "1.0.0"\ncrates = ["rust/b"]\n')
        config = load(bad, here)
        check("a well-formed file loads, with its skip and its release",
              config.upstreams[0].mappings[1].skipped == "not taken" and config.releases[0].package == "p")

        # Releases, from a local index in the sparse index's layout.
        index = os.path.join(tmp, "index")

        def publish(package: str, *versions: tuple[str, bool]) -> None:
            path = os.path.join(index, index_path(package))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                for v, yanked in versions:
                    fh.write(json.dumps({"name": package, "vers": v, "yanked": yanked}) + "\n")

        publish("modular-thing", ("0.10.0", False), ("0.11.1", False), ("0.11.2", True), ("0.12.0-rc.1", False),
                ("0.11.10", False), ("0.12.0", False))
        rel = Release("up", "modular-thing", "0.11.1", ("rust/b",))
        check("later releases are listed oldest first, a yanked one not",
              unread_releases(rel, index) == ["0.11.10", "0.12.0-rc.1", "0.12.0"])
        check("the latest release reads nothing",
              unread_releases(dataclasses.replace(rel, reviewed="0.12.0"), index) == [])
        for name, r in (("a reviewed version the index lacks is refused", dataclasses.replace(rel, reviewed="0.9.0")),
                        ("a package the index lacks is refused", dataclasses.replace(rel, package="gone"))):
            try:
                unread_releases(r, index)
                check(name, False)
            except Refusal:
                check(name, True)
        # Pinned dependencies: the watch file, the index, the lock.
        open(os.path.join(here, "RECORD.md"), "w").close()
        dep = '[[dependency]]\npackage = "pinned"\nreviewed = "0.5.0"\nrecord = "RECORD.md"\n'
        base_file = head + f'reviewed = "{base}"\n' + a_path
        with open(bad, "w") as fh:
            fh.write(base_file + dep)
        config = load(bad, here)
        check("a pinned dependency loads with its record",
              config.dependencies == (Dependency("pinned", "0.5.0", "RECORD.md"),))
        refused("a pinned dependency whose record is not here is refused", base_file + dep.replace("RECORD.md", "GONE.md"))
        refused("a pinned dependency's reviewed that is not a version is refused", base_file + dep.replace("0.5.0", "0.5"))
        refused("a package watched as a release and as a dependency is refused",
                base_file + dep + '[[release]]\nupstream = "up"\npackage = "pinned"\nreviewed = "1.0.0"\ncrates = ["rust/b"]\n')
        publish("pinned", ("0.4.0", False), ("0.5.0", False), ("0.5.1", True), ("0.6.0", False))
        pinned = Dependency("pinned", "0.5.0", "RECORD.md")
        check("a pinned dependency's later release fails the run", run_dependency(pinned, index) == 1)
        check("a pinned dependency at its latest release reads nothing",
              run_dependency(dataclasses.replace(pinned, reviewed="0.6.0"), index) == 0)
        lock = os.path.join(tmp, "Cargo.lock")

        def locked(*entries: tuple[str, str]) -> list[str]:
            with open(lock, "w") as fh:
                fh.write("version = 4\n")
                for name, version in entries:
                    fh.write(f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n')
            return pins_ahead(Config((), (), (pinned,)), lock)

        check("a pin at the version read passes", locked(("pinned", "0.5.0"), ("other", "9.0.0")) == [])
        check("a pin behind the version read passes", locked(("pinned", "0.4.0")) == [])
        check("a pin ahead of the version read is refused", len(locked(("pinned", "0.4.0"), ("pinned", "0.6.0"))) == 1)
        check("a pinned dependency the lock does not hold is refused", len(locked(("other", "0.5.0"))) == 1)

        check("an index path follows the sparse layout",
              [index_path(n) for n in ("a", "ab", "abc", "Serde")] == ["1/a", "2/ab", "3/a/abc", "se/rd/serde"])

        def source(path: str, text: str) -> None:
            os.makedirs(os.path.dirname(os.path.join(here, path)), exist_ok=True)
            with open(os.path.join(here, path), "w") as fh:
                fh.write(text)

        source("rust/a/src/lib.rs", "// Copyright\n//\n// Provenance: forked from monero-oxide.\n\nfn f() {}\n")
        source("rust/c/src/x.rs", "// Adapted from monero-oxide (a wallet), MIT license.\nfn g() {}\n")
        source("rust/b/src/y.rs", "//! Ours.\nfn h() {}\n// monero-oxide, mentioned below the header\n")
        source("rust/b/src/z.rs", "// Provenance: from serai's `crypto/b`.\nfn k() {}\n")
        files = ["rust/a/src/lib.rs", "rust/c/src/x.rs", "rust/b/src/y.rs", "rust/b/src/z.rs"]
        mo = watch(base)
        serai = Watch(up, "main", base, (Mapping("crypto/q", ("rust/a",)),), "serai", "from serai's")
        alone = Config((mo, serai))
        missing, count = unmapped_stamps(alone, mo, here, files)
        check("a stamped crate no mapping names is found", list(missing) == ["rust/c"] and count == 2)
        missing, _ = unmapped_stamps(alone, watch(base, late), here, files)
        check("a stamped crate a mapping names passes", missing == {})
        check("a mention below the header is not a stamp", not stamped(os.path.join(here, "rust/b/src/y.rs"), "monero-oxide"))
        missing, count = unmapped_stamps(alone, serai, here, files)
        check("another upstream's mapping does not map a crate to this one", list(missing) == ["rust/b"] and count == 1)
        released = Config((mo, serai), (Release("serai", "b", "1.0.0", ("rust/b",)),))
        missing, _ = unmapped_stamps(released, serai, here, files)
        check("a crate its upstream's release names passes", missing == {})
        _, count = unmapped_stamps(alone, mo, here, ["rust/b/src/y.rs"])
        check("a tree with no stamp at all is seen as such (the gate refuses it)", count == 0)

    print(f"selftest: {'ok' if not failures else f'FAILED ({failures} wrong)'}")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--selftest", action="store_true", help="check the rules on a local repository")
    mode.add_argument("--stamps", action="store_true",
                      help="check that every crate carrying an upstream's stamp is mapped to it (no network)")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    try:
        config = load(os.path.join(ROOT, WATCH_FILE), ROOT)
        return stamps(config, ROOT) if args.stamps else run(config)
    except Refusal as why:
        print(f"upstream watch: REFUSED: {why}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as err:
        print(f"upstream watch: git {' '.join(err.cmd[1:])} failed: {err.stderr.strip()}", file=sys.stderr)
        return 2
    except (urllib.error.URLError, OSError, ValueError) as err:
        print(f"upstream watch: reading the crates.io index failed: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
