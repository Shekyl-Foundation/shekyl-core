#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""The snapshot key's trees are the snapshot build's own inputs.

# What a snapshot's key must cover

A chain snapshot (`CHAIN_FORGE.md` §8) is the store a replay from genesis
leaves at one event. Its key names the pinned chain, the event, the store's
schema version and a digest of source trees: any code the replay compiles
can change the bytes it leaves, under a schema that did not move. The trees
are therefore the snapshot build's inputs: `config/`, `rust/Cargo.lock`, the
workspace's build configuration (`rust/Cargo.toml`'s profiles and dependency
features, `rust/rust-toolchain.toml`'s compiler, `rust/.cargo/config.toml`'s
flags), and every workspace crate in shekyl-chain-ingest's normal and build dependency
closure, each as its tracked top-level entries less the directories its
library and binaries never read (`tests`, `benches`, `examples`, `fuzz`,
`proptest-regressions`).

The digest walks the disk, so a listed directory must hold nothing git
ignores: a fetched chain under `shekyl-chain-forge/chains/*/hosted/` is
gigabytes the build never compiles, and present on one machine and not the
next. An entry that holds a `.gitignore` is therefore listed by its tracked
files instead, and a `.gitignore` at a crate's root, which would govern
every entry, is refused.

The closure is walked in the workspace's own resolve (`cargo metadata
--locked`, every member's default features unified), the same resolve the
crypto closure check walks. That is a superset of the snapshot build's
features, so a crate is never missing from the key; one too many costs a
local rebuild, never a stale snapshot.

# What is held

The list is committed as generated Rust,
`rust/shekyl-chain-ingest/src/snapshot_key_trees.rs`, which the digest reads;
no test runs cargo. This check regenerates it from `cargo metadata` and the
tracked files and fails on any byte of difference. `--write` rewrites it.

# Rule 47

The check asserts its subject: `cargo metadata` names shekyl-chain-ingest,
its closure holds it, every fixed input is tracked, and the list it renders is
not empty. `--selftest`
walks a planted resolve and proves a dev edge is not followed, a build edge
is, a registry package is dropped, a crate's test directories are left out,
an entry holding a `.gitignore` is listed by its files, and a crate-root
`.gitignore` is refused.

Exit status is the verdict (rule 46): 0 held, 1 a difference or a refusal.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
GENERATED = "rust/shekyl-chain-ingest/src/snapshot_key_trees.rs"

# The package whose build the snapshot is.
SUBJECT = "shekyl-chain-ingest"
# Inputs outside any crate: the economics configuration and the lock file.
# The inputs every crate builds under: the consensus parameters, the lock file, and the workspace's
# build configuration (its manifest's profiles and dependency features, the compiler, cargo's flags).
FIXED_TREES = (
    "config",
    "rust/Cargo.lock",
    "rust/Cargo.toml",
    "rust/rust-toolchain.toml",
    "rust/.cargo/config.toml",
)
# A crate's directories that its library and binaries never read.
UNREAD_DIRS = frozenset({"tests", "benches", "examples", "fuzz", "proptest-regressions"})
# The file that marks a directory as holding paths git ignores.
IGNORE_FILE = ".gitignore"
# The edge kinds the build follows: normal (`null`) and build.
BUILD_EDGES = frozenset({None, "build"})


class Refusal(Exception):
    """The check could not establish its subject."""


def closure(metadata: dict) -> list[str]:
    """The workspace crates in SUBJECT's normal and build closure, as directories
    relative to the repository's root."""
    members = set(metadata["workspace_members"])
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    starts = [i for i in members if packages[i]["name"] == SUBJECT]
    if len(starts) != 1:
        raise Refusal(f"cargo metadata names {len(starts)} workspace packages called {SUBJECT}")
    seen: set[str] = set()
    stack = starts[:]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        for dep in nodes[current]["deps"]:
            if any(kind["kind"] in BUILD_EDGES for kind in dep["dep_kinds"]):
                stack.append(dep["pkg"])
    return sorted(
        os.path.relpath(os.path.dirname(packages[i]["manifest_path"]), ROOT).replace(os.sep, "/")
        for i in seen
        if i in members
    )


def crate_entries(crate: str, tracked: list[str]) -> list[str]:
    """`crate`'s tracked top-level entries, less the directories it never reads.

    An entry that holds a `.gitignore` is listed by its tracked files, so the
    digest never reads what git ignores there."""
    prefix = crate + "/"
    files = [path[len(prefix):] for path in tracked if path.startswith(prefix)]
    if IGNORE_FILE in files:
        raise Refusal(f"{crate}/{IGNORE_FILE} would govern every entry of the crate")
    by_top: dict[str, list[str]] = {}
    for path in files:
        by_top.setdefault(path.split("/", 1)[0], []).append(path)
    entries = []
    for top, held in by_top.items():
        if top in UNREAD_DIRS:
            continue
        ignores = any(path.rsplit("/", 1)[-1] == IGNORE_FILE for path in held)
        entries.extend(held if ignores else [top])
    return sorted(prefix + entry for entry in entries)


def trees(metadata: dict, tracked: list[str]) -> list[str]:
    untracked = [entry for entry in FIXED_TREES
                 if entry not in tracked and not any(path.startswith(entry + "/") for path in tracked)]
    if untracked:
        raise Refusal(f"fixed snapshot inputs not tracked: {', '.join(untracked)}")
    crates = closure(metadata)
    listed = [entry for crate in crates for entry in crate_entries(crate, tracked)]
    if not listed:
        raise Refusal(f"{SUBJECT}'s closure lists no tracked entry")
    return sorted(set(FIXED_TREES) | set(listed))


def render(listed: list[str]) -> str:
    lines = "".join(f'    "{entry}",\n' for entry in listed)
    return (
        "// Generated by scripts/ci/check_snapshot_key_trees.py --write. Do not edit: CI regenerates\n"
        "// it from the workspace's resolve and fails on any difference.\n"
        "\n"
        "/// The trees whose bytes key a snapshot, from the repository's root: `config/`, the lock\n"
        "/// file, the workspace's manifest, toolchain pin and cargo config, and each workspace\n"
        "/// crate in shekyl-chain-ingest's normal and build dependency closure, as its tracked\n"
        "/// top-level entries less `tests`, `benches`, `examples`, `fuzz` and\n"
        "/// `proptest-regressions`; an entry holding a `.gitignore` is listed by its files, so\n"
        "/// the digest never reads a fetched chain. Any code the replay compiles can move the\n"
        "/// bytes it leaves under one schema version, so the schema alone is no key\n"
        "/// (`CHAIN_FORGE.md` §8).\n"
        "pub const SNAPSHOT_KEY_TREES: &[&str] = &[\n"
        f"{lines}"
        "];\n"
    )


def metadata() -> dict:
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=os.path.join(ROOT, "rust"),
        capture_output=True,
        text=True,
    )
    if out.returncode != 0:
        raise Refusal(f"cargo metadata failed:\n{out.stderr}")
    return json.loads(out.stdout)


def tracked_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", "rust", *FIXED_TREES], cwd=ROOT, capture_output=True, check=True
    )
    return [path for path in out.stdout.decode().split("\0") if path]


def gate(write: bool) -> int:
    try:
        listed = trees(metadata(), tracked_files())
    except Refusal as err:
        print(f"snapshot key trees: REFUSED: {err}", file=sys.stderr)
        return 1
    expected = render(listed)
    path = os.path.join(ROOT, GENERATED)
    if write:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(expected)
        print(f"snapshot key trees: wrote {GENERATED}")
        return 0
    try:
        with open(path, encoding="utf-8") as fh:
            committed = fh.read()
    except FileNotFoundError:
        committed = ""
    if committed != expected:
        print(f"snapshot key trees: {GENERATED} is not the snapshot build's inputs.")
        old = {line for line in committed.splitlines() if line.strip()}
        new = {line for line in expected.splitlines() if line.strip()}
        for line in sorted(new - old):
            print(f"  missing: {line.strip()}")
        for line in sorted(old - new):
            print(f"  extra:   {line.strip()}")
        print("Regenerate with: python3 scripts/ci/check_snapshot_key_trees.py --write")
        return 1
    print(f"snapshot key trees: {GENERATED} names the snapshot build's {len(listed)} trees")
    return 0


def selftest() -> int:
    wrong = 0

    def expect(name: str, ok: bool) -> None:
        nonlocal wrong
        print(f"selftest: {name}: {'as required' if ok else 'WRONG'}")
        wrong += 0 if ok else 1

    def package(name: str, member: bool = True) -> dict:
        manifest = os.path.join(ROOT, "rust" if member else "registry", name, "Cargo.toml")
        return {"id": f"{name} 0.1", "name": name, "manifest_path": manifest}

    def edge(name: str, *kinds: str | None) -> dict:
        return {"pkg": f"{name} 0.1", "dep_kinds": [{"kind": kind} for kind in kinds]}

    names = ["shekyl-chain-ingest", "a", "b", "c", "d"]
    planted = {
        "workspace_members": [f"{n} 0.1" for n in names],
        "packages": [package(n) for n in names] + [package("serde", member=False)],
        "resolve": {"nodes": [
            {"id": "shekyl-chain-ingest 0.1",
             "deps": [edge("a", None), edge("b", "build"), edge("c", "dev"), edge("serde", None)]},
            {"id": "a 0.1", "deps": [edge("d", None, "dev")]},
            {"id": "b 0.1", "deps": []},
            {"id": "c 0.1", "deps": []},
            {"id": "d 0.1", "deps": []},
            {"id": "serde 0.1", "deps": []},
        ]},
    }
    walked = closure(planted)
    expect("a normal edge is followed, transitively", "rust/a" in walked and "rust/d" in walked)
    expect("a build edge is followed", "rust/b" in walked)
    expect("a dev-only edge is not", "rust/c" not in walked)
    expect("a registry package is not a tree", all(t.startswith("rust/") for t in walked))
    tracked = ["rust/a/Cargo.toml", "rust/a/src/lib.rs", "rust/a/tests/t.rs", "rust/a/benches/b.rs",
               "rust/a/fuzz/Cargo.toml", "rust/a/genesis/block.bin", "rust/ab/src/lib.rs"]
    expect("a crate's tests, benches and fuzz are left out; its data is kept",
           crate_entries("rust/a", tracked) == ["rust/a/Cargo.toml", "rust/a/genesis", "rust/a/src"])
    fetched = ["rust/a/src/lib.rs", "rust/a/chains/.gitignore", "rust/a/chains/x/blocks.txt"]
    expect("an entry holding a .gitignore is listed by its tracked files",
           crate_entries("rust/a", fetched)
           == ["rust/a/chains/.gitignore", "rust/a/chains/x/blocks.txt", "rust/a/src"])
    try:
        crate_entries("rust/a", ["rust/a/.gitignore", "rust/a/src/lib.rs"])
        expect("a crate-root .gitignore is refused", False)
    except Refusal:
        expect("a crate-root .gitignore is refused", True)
    inputs = ["config/economics.toml", "rust/Cargo.lock", "rust/Cargo.toml", "rust/rust-toolchain.toml",
              "rust/.cargo/config.toml"]
    crates = ["rust/shekyl-chain-ingest/src/lib.rs", "rust/a/src/lib.rs", "rust/b/src/lib.rs",
              "rust/d/src/lib.rs"]
    expect("the workspace's build configuration is in the key",
           set(FIXED_TREES) <= set(trees(planted, inputs + crates)))
    try:
        trees(planted, [path for path in inputs if path != "rust/Cargo.toml"] + crates)
        expect("an untracked fixed input is refused", False)
    except Refusal:
        expect("an untracked fixed input is refused", True)
    planted["workspace_members"].remove("shekyl-chain-ingest 0.1")
    try:
        closure(planted)
        expect("a resolve without the subject is refused", False)
    except Refusal:
        expect("a resolve without the subject is refused", True)
    print(f"selftest: {'ok' if not wrong else f'FAILED ({wrong} wrong)'}")
    return 1 if wrong else 0


def main(argv: list[str]) -> int:
    if argv == ["--selftest"]:
        return selftest()
    if argv == ["--write"]:
        return gate(write=True)
    if argv == []:
        return gate(write=False)
    print("usage: check_snapshot_key_trees.py [--selftest | --write]", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
