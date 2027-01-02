#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""The staking service's two halves are held apart by what they link
(STAKING_SERVICE.md STS-Q17, Rick, 2026-12-26).

The custody half, `shekyl-stakerd`, holds every persona key but two and
runs no Tor. The serving half, `shekyl-shardd`, faces the network: it runs
the personas' Tor and serves their shards. STS-Q17 rules that a gate holds
the two apart: the serving binary's dependency tree has no transaction
builder or proof crate, and custody's has no Tor control client or shard
server. Each is one `Cargo.toml` line away from false, and the code would
compile either way.

How it reads the graph: the manifests, not `cargo metadata`, with
`check_p_fetch_dep_cut.py`'s closure (imported): path dependencies followed
transitively over `[dependencies]`, `[build-dependencies]` and every
`[target.*]` variant of both, optional edges included (the reachability
question, answered conservatively), dev-dependencies not followed, since a
test build is not a shipped graph. An external crate is matched by name on
the same edges. The bundled grep-gates job has no toolchain.

The crates each half must not reach are named, not inferred: a new crate of
either kind is added here in the change that makes it. Rule 47: each half
must be a root of the release matrix (`rust/xtask/matrix.toml`, read as
every gate reads it) and must reach the shell both share,
`shekyl-staking-shell`, and each crate named below must be a workspace
member, so a rename cannot empty a list. `--selftest` plants each forbidden
edge, directly and through a shared crate, on synthetic manifests and shows
the check sees it.

Usage: check_staking_halves_apart.py [--selftest]
Exit 0 when the halves are apart; 1 naming each edge that joins them; 2 when
the subject is not there to judge.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_p_fetch_dep_cut as graph  # noqa: E402

CUSTODY = "shekyl-stakerd"
SERVING = "shekyl-shardd"
SHELL = "shekyl-staking-shell"

# STS-Q17: the serving half's tree has no transaction builder or proof
# crate. The builder, and each crate that makes a transaction's proofs.
# `shekyl-gbp` is not here: it is the proof system's arithmetic, which
# `shekyl-curve-generators` takes for the generators every curve crate
# reads, `shekyl-crypto-pq` among them; a half holding any key reaches it.
SERVING_MUST_NOT_REACH = (
    "shekyl-tx-builder",
    "shekyl-proofs",
    "shekyl-fcmp-proofs",
    "shekyl-bulletproofs",
)

# STS-Q17: custody's tree has no Tor control client or shard server. The
# control client, the supervisor that drives it, the daemon's Tor crate,
# the shard server and the persona host that runs it.
CUSTODY_MUST_NOT_REACH = (
    "shekyl-tor-control-client",
    "shekyl-tor-supervisor",
    "shekyl-tor",
    "shekyl-p-serve",
    "shekyl-p-host",
)

RULES = (
    (SERVING, SERVING_MUST_NOT_REACH, "a transaction builder or proof crate"),
    (CUSTODY, CUSTODY_MUST_NOT_REACH, "a Tor control client or shard server"),
)


def path_to(root: str, dep: str, members: dict, workspace_deps: dict) -> list[str] | None:
    """One chain of shipped-kind edges from `root` to `dep`, or None."""
    parents: dict[str, str | None] = {root: None}
    stack = [root]
    while stack:
        name = stack.pop()
        if name not in members:
            continue
        for edge in graph.edges(members[name], graph.SHIPPED_KINDS, workspace_deps):
            if edge.name in parents:
                continue
            parents[edge.name] = name
            if edge.name == dep:
                chain = [dep]
                at = name
                while at is not None:
                    chain.append(at)
                    at = parents[at]
                return list(reversed(chain))
            stack.append(edge.name)
    return None


def check(members: dict, workspace_deps: dict, roots: list[str]) -> tuple[list[str], list[str]]:
    """(failures, subject faults): an edge that joins the halves is a
    failure; a missing subject is a fault."""
    faults: list[str] = []
    failures: list[str] = []
    for half in (CUSTODY, SERVING):
        if half not in roots:
            faults.append(f"{half} is not a root of the release matrix")
        if half not in members:
            faults.append(f"{half} is not a workspace member")
        elif not graph.reaches(half, SHELL, members, workspace_deps):
            faults.append(f"{half} does not reach {SHELL}: the reading is not of the halves")
    for _, forbidden, _ in RULES:
        for name in forbidden:
            if name not in members:
                faults.append(f"{name} is not a workspace member: the list has drifted")
    if faults:
        return failures, faults
    for half, forbidden, kind in RULES:
        for name in forbidden:
            chain = path_to(half, name, members, workspace_deps)
            if chain is not None:
                failures.append(
                    f"{half} reaches {name}, {kind} (STS-Q17): " + " -> ".join(chain)
                )
    return failures, faults


def selftest() -> int:
    def manifest(name: str, deps: list[str], target: list[str] | None = None) -> dict:
        m = {"package": {"name": name}, "dependencies": {d: {"path": f"../{d}"} for d in deps}}
        if target:
            m["target"] = {"cfg(unix)": {"dependencies": {d: {"path": f"../{d}"} for d in target}}}
        return m

    forbidden = set(SERVING_MUST_NOT_REACH) | set(CUSTODY_MUST_NOT_REACH)

    def world(extra: dict[str, list[str]], unix_only: dict[str, list[str]] | None = None) -> dict:
        deps = {CUSTODY: [SHELL], SERVING: [SHELL], SHELL: ["shekyl-options"], "shekyl-options": []}
        for name in forbidden:
            deps[name] = []
        for name, more in extra.items():
            deps[name] = deps.get(name, []) + more
        unix_only = unix_only or {}
        return {name: manifest(name, d, unix_only.get(name)) for name, d in deps.items()}

    roots = [CUSTODY, SERVING, "shekyld"]
    cases = [
        ("apart halves pass", world({}), roots, 0, 0),
        ("the serving half linking the builder fails", world({SERVING: ["shekyl-tx-builder"]}), roots, 1, 0),
        ("custody linking the control client through the shell fails",
         world({SHELL: ["shekyl-tor-control-client"]}), roots, 1, 0),
        ("a Unix-only edge to the shard server fails",
         world({}, {CUSTODY: ["shekyl-p-serve"]}), roots, 1, 0),
        ("custody may link the builder", world({CUSTODY: ["shekyl-tx-builder"]}), roots, 0, 0),
        ("a half missing from the matrix is a fault", world({}), [CUSTODY], 0, 1),
        ("a half that does not reach the shell is a fault",
         {k: v for k, v in world({}).items()} | {SERVING: manifest(SERVING, [])}, roots, 0, 1),
    ]
    dropped = world({})
    del dropped["shekyl-p-host"]
    cases.append(("a named crate that is not a member is a fault", dropped, roots, 0, 1))
    failed = 0
    for label, members, case_roots, want_failures, want_faults in cases:
        failures, faults = check(members, {}, case_roots)
        ok = (len(failures) >= 1) == (want_failures >= 1) and (len(faults) >= 1) == (want_faults >= 1)
        print(f"{'ok  ' if ok else 'FAIL'} {label}: {failures or faults or 'clean'}")
        failed += 0 if ok else 1
    print("selftest: " + ("passed" if failed == 0 else f"{failed} failure(s)"))
    return 1 if failed else 0


def main() -> int:
    if sys.argv[1:] == ["--selftest"]:
        return selftest()
    if sys.argv[1:]:
        print(__doc__)
        return 2
    members, workspace_deps = graph.workspace_members()
    roots = graph.shipped_roots(graph.BUILD_RUST.read_text(encoding="utf-8"))
    failures, faults = check(members, workspace_deps, roots)
    for fault in faults:
        print(f"FAIL (subject): {fault}")
    if faults:
        return 2
    for failure in failures:
        print(f"FAIL: {failure}")
    if failures:
        return 1
    print(
        f"staking halves apart: {SERVING} reaches none of {len(SERVING_MUST_NOT_REACH)} builder and "
        f"proof crates, {CUSTODY} none of {len(CUSTODY_MUST_NOT_REACH)} Tor and shard-server crates"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
