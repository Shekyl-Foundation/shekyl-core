#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Does this change reach the constant-time branch gate's subjects? (CA-2, CRYPTO_AUDIT.md §2.2)

The gate (`scripts/ci/ct_branch_gate.py`) reads the shipped binaries, because the field's carry
masks became branches only where they were inlined into callers. So a change can move the gate's
verdict without touching the field: any crate that inlines it does. The per-PR `ct-gate` job runs
when the change touches any of:

- a crate in the reverse-dependency closure, over normal edges, of the subject crates
  (shekyl-helioselene, shekyl-ed25519 and fiat-crypto, shekyl-ct-barrier, fips203, fips204,
  shekyl-ec-divisors, and since CA-5 the prover's shekyl-gbp, shekyl-fcmp-membership,
  shekyl-ec-gadgets and shekyl-gbp-circuit, and shekyl-multiexp, and since CA-7
  shekyl-curve-tree, whose spend-path selection is the `ca7-spend` subject; it already sits in
  the closure through shekyl-fcmp, so naming it costs no run, and keeps the scope when that edge
  moves): the subjects are inlined into it;
- a local crate in the subjects' own dependency closure, over normal edges (shekyl-ciphersuite and
  shekyl-transcript among them): it is inlined into the subjects. A registry dependency changes
  only through the lock, which is below; a local one has no lock entry to change;
- `rust/Cargo.lock`, `rust/rust-toolchain.toml`, `rust/Cargo.toml` (the profiles), any Cargo
  config (`.cargo/config*`), `rust/xtask/matrix.toml`;
- the gate itself: this script, `ct_branch_gate.py`, its allowlists, the Memcheck probe, the
  workflow;
- the crypto closure the job holds the probe's lock to: its record
  (`rust/.cargo/crypto-closure.toml`) and its script (`check_crypto_closure.py`). The job is the
  only check of that lock, so a change that can move its verdict runs it.

It fails closed: anything it cannot compute (no base, a git or cargo failure) prints `run=true`.

Usage: ct_gate_scope.py --base SHA --head SHA     (writes run=true|false to $GITHUB_OUTPUT, and prints it)
       ct_gate_scope.py --selftest
"""

import argparse
import json
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SUBJECT_CRATES = (
    "shekyl-helioselene",
    "shekyl-ed25519",
    "fiat-crypto",
    "shekyl-ct-barrier",
    "fips203",
    "fips204",
    "shekyl-ec-divisors",
    "shekyl-gbp",
    "shekyl-fcmp-membership",
    "shekyl-ec-gadgets",
    "shekyl-gbp-circuit",
    "shekyl-multiexp",
    "shekyl-curve-tree",
)
ALWAYS = (
    "rust/Cargo.lock",
    "rust/rust-toolchain.toml",
    "rust/Cargo.toml",
    "rust/xtask/matrix.toml",
    "scripts/ci/ct_gate_scope.py",
    "scripts/ci/ct_branch_gate.py",
    ".github/workflows/ct-gate.yml",
    "rust/.cargo/crypto-closure.toml",
    "scripts/ci/check_crypto_closure.py",
)
ALWAYS_PREFIXES = ("scripts/ci/ct-branch-gate/", "docs/formal/checkct/ctprobe/")


def _walk(start, edges):
    seen = set(start)
    todo = list(start)
    while todo:
        for nxt in edges.get(todo.pop(), ()):
            if nxt not in seen:
                seen.add(nxt)
                todo.append(nxt)
    return seen


def closure_dirs(metadata):
    """Repository-relative directories of the local crates whose code can meet a subject's in one
    function: those whose normal-edge closure reaches a subject crate, and those in a subject's own
    normal-edge closure (the subjects' own local directories included)."""
    pkgs = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    deps, rdeps = {}, {}
    for node in nodes.values():
        for dep in node["deps"]:
            if any(k.get("kind") is None for k in dep["dep_kinds"]):
                deps.setdefault(node["id"], set()).add(dep["pkg"])
                rdeps.setdefault(dep["pkg"], set()).add(node["id"])
    subjects = [i for i, p in pkgs.items() if p["name"] in SUBJECT_CRATES]
    seen = _walk(subjects, rdeps) | _walk(subjects, deps)
    dirs = set()
    for i in seen:
        p = pkgs[i]
        if p.get("source") is None:  # local crates only; a registry crate changes through the lock
            d = os.path.relpath(os.path.dirname(p["manifest_path"]), ROOT)
            dirs.add(d.replace(os.sep, "/") + "/")
    return dirs


def decide(changed, dirs):
    for f in changed:
        if f in ALWAYS or f.startswith(ALWAYS_PREFIXES):
            return True, f
        if "/.cargo/config" in "/" + f:
            return True, f
        if any(f.startswith(d) for d in dirs):
            return True, f
    return False, None


def emit(run, why):
    line = f"run={'true' if run else 'false'}"
    print(line + (f"  ({why})" if why else ""))
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def selftest():
    meta = {
        "packages": [
            {"id": "h", "name": "shekyl-helioselene", "source": None, "manifest_path": f"{ROOT}/rust/shekyl-helioselene/Cargo.toml"},
            {"id": "f", "name": "shekyl-fcmp", "source": None, "manifest_path": f"{ROOT}/rust/shekyl-fcmp/Cargo.toml"},
            {"id": "w", "name": "shekyl-wire", "source": None, "manifest_path": f"{ROOT}/rust/shekyl-wire/Cargo.toml"},
            {"id": "b", "name": "shekyl-build-only", "source": None, "manifest_path": f"{ROOT}/rust/shekyl-build-only/Cargo.toml"},
            {"id": "c", "name": "shekyl-ciphersuite", "source": None, "manifest_path": f"{ROOT}/rust/shekyl-ciphersuite/Cargo.toml"},
            {"id": "t", "name": "shekyl-test-only", "source": None, "manifest_path": f"{ROOT}/rust/shekyl-test-only/Cargo.toml"},
            {"id": "r", "name": "subtle", "source": "registry+https://github.com/rust-lang/crates.io-index", "manifest_path": "/registry/subtle/Cargo.toml"},
        ],
        "resolve": {"nodes": [
            {"id": "h", "deps": [{"pkg": "c", "dep_kinds": [{"kind": None}]},
                                 {"pkg": "t", "dep_kinds": [{"kind": "dev"}]},
                                 {"pkg": "r", "dep_kinds": [{"kind": None}]}]},
            {"id": "c", "deps": []},
            {"id": "t", "deps": []},
            {"id": "r", "deps": []},
            {"id": "f", "deps": [{"pkg": "h", "dep_kinds": [{"kind": None}]}]},
            {"id": "w", "deps": []},
            {"id": "b", "deps": [{"pkg": "h", "dep_kinds": [{"kind": "build"}]}]},
        ]},
    }
    dirs = closure_dirs(meta)
    cases = [
        ("the field itself", decide(["rust/shekyl-helioselene/src/field/mod.rs"], dirs)[0]),
        ("a crate that inlines it", decide(["rust/shekyl-fcmp/src/proof.rs"], dirs)[0]),
        ("an unrelated crate", not decide(["rust/shekyl-wire/src/lib.rs"], dirs)[0]),
        ("a build-only dependent", not decide(["rust/shekyl-build-only/src/lib.rs"], dirs)[0]),
        ("a local crate the field links", decide(["rust/shekyl-ciphersuite/src/lib.rs"], dirs)[0]),
        ("a dev-only dependency of the field", not decide(["rust/shekyl-test-only/src/lib.rs"], dirs)[0]),
        ("the lockfile", decide(["rust/Cargo.lock"], dirs)[0]),
        ("the toolchain", decide(["rust/rust-toolchain.toml"], dirs)[0]),
        ("a cargo config", decide([".cargo/config.toml"], dirs)[0] and decide(["rust/.cargo/config.toml"], dirs)[0]),
        ("the gate's allowlist", decide(["scripts/ci/ct-branch-gate/allowlist.tsv"], dirs)[0]),
        ("the crypto closure record", decide(["rust/.cargo/crypto-closure.toml"], dirs)[0]),
        ("the crypto closure script", decide(["scripts/ci/check_crypto_closure.py"], dirs)[0]),
        ("a docs-only change", not decide(["docs/README.md"], dirs)[0]),
    ]
    ok = True
    for name, passed in cases:
        print(f"selftest: {name}: {'as required' if passed else 'WRONG'}")
        ok &= passed
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base")
    ap.add_argument("--head")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.base or not a.head:
        emit(True, "no base: fail closed")
        return 0
    try:
        changed = subprocess.run(["git", "-C", ROOT, "diff", "--name-only", f"{a.base}...{a.head}"],
                                 check=True, capture_output=True, text=True).stdout.split()
        meta = json.loads(subprocess.run(["cargo", "metadata", "--locked", "--format-version", "1"],
                                         cwd=os.path.join(ROOT, "rust"), check=True,
                                         capture_output=True, text=True).stdout)
        run, why = decide(changed, closure_dirs(meta))
    except (subprocess.CalledProcessError, OSError, ValueError, KeyError) as e:
        emit(True, f"fail closed: {e}")
        return 0
    emit(run, why)
    return 0


if __name__ == "__main__":
    sys.exit(main())
