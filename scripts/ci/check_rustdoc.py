#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Every doc link in the workspace resolves.

# The policy

The docs are written for the maintainers who read the source, not for a
published API, so they document private items too and may link to them.
What they may not do is link to a name that does not exist: a link is a
claim about the code, and a renamed, deleted or test-only item leaves a
claim nobody checks. The gate documents every library and binary in the
workspace with private items included (`--document-private-items`), and fails on any
rustdoc warning (`-D warnings`) except `rustdoc::private_intra_doc_links`,
which is the lint that forbids linking a private item.

# Coverage

Every library and binary target in the workspace is documented, except the
crates in `EXCLUDED`, each with its reason, and a target its manifest marks
`doc = false`, which the gate names each run. A crate or a binary that lands
joins the gate the day it lands; there is no list to add it to. One
`cargo doc` documents the libraries and binaries. It skips a binary that
shares its package's library's name, since both would be written to one
folder, and a binary whose `required-features` it does not turn on; each of
those is documented on its own (`cargo rustdoc --bin`, with the features
the binary requires).

Rule 47: cargo reports a doc artifact for each target it documented, fresh or
rebuilt. The gate fails when a target it expected has none, since that
target was graded by nothing.

# Use

    check_rustdoc.py                     the workspace, from rust/
    check_rustdoc.py --package NAME ...  only these crates, one flag each (the Windows job
                                         documents `shekyl-win-sec` this way)
    check_rustdoc.py --selftest          the policy's own cases, on fixtures

The selftest runs rustdoc with these same flags over small fixture crates:
a missing name must fail in a public doc and in a private one, a link to a
private item and a clean crate must pass.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
RUST = os.path.join(ROOT, "rust")

# Every rustdoc warning fails, except a link to a private item: these docs
# are for maintainers, and private items are documented.
RUSTDOCFLAGS = ["-D", "warnings", "-A", "rustdoc::private_intra_doc_links"]
DOC_ARGS = ["--locked", "--no-deps", "--document-private-items"]
LIB_KINDS = {"lib", "rlib", "proc-macro"}

EXCLUDED = {
    # `cfg(windows)`: on Linux it compiles to nothing, so documenting it here
    # would grade an empty crate and pass forever. build.yml's Windows job
    # runs this gate on it (`--package shekyl-win-sec`), where its docs exist.
    "shekyl-win-sec": "cfg(windows); gated on the Windows job in build.yml",
}

# A documented target: its package, "lib" or "bin", and the target's name.
Target = tuple[str, str, str]


def workspace() -> tuple[dict[str, str], list[Target], list[Target], dict[Target, list[str]]]:
    """Package ids to names; every lib and bin target the workspace's
    manifests document; the targets a manifest marks `doc = false`; and
    each target's `required-features`, where it has any."""
    meta = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"],
            cwd=RUST,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    members = set(meta["workspace_members"])
    names = {}
    documented: list[Target] = []
    undocumented: list[Target] = []
    required: dict[Target, list[str]] = {}
    for package in meta["packages"]:
        if package["id"] not in members:
            continue
        names[package["id"]] = package["name"]
        for target in package["targets"]:
            kinds = set(target["kind"])
            kind = "lib" if kinds & LIB_KINDS else "bin" if "bin" in kinds else None
            if kind is None:
                continue
            entry = (package["name"], kind, target["name"])
            (documented if target.get("doc", True) else undocumented).append(entry)
            if target.get("required-features"):
                required[entry] = target["required-features"]
    return names, documented, undocumented, required


def on_their_own(targets: list[Target], required: dict[Target, list[str]]) -> list[Target]:
    """The binaries one `cargo doc` skips, which the gate documents each on
    its own: one that shares its package's lib's name (one `cargo doc` would
    write both to one folder, so it documents the lib alone), and one that
    needs features (`required-features`) a plain `cargo doc` does not turn
    on."""
    libs = {(package, name) for package, kind, name in targets if kind == "lib"}
    return [
        (package, kind, name)
        for package, kind, name in targets
        if kind == "bin"
        and ((package, name.replace("-", "_")) in libs or (package, kind, name) in required)
    ]


def run_cargo(args: list[str], names: dict[str, str], documented: set[Target]) -> tuple[int, int]:
    """Run a cargo doc command; print rustdoc's findings; add each target it
    documented to `documented`. Its exit status, and its error count."""
    env = dict(os.environ, RUSTDOCFLAGS=" ".join(RUSTDOCFLAGS))
    proc = subprocess.Popen(
        # The format before any `--`, which hands the rest to rustdoc.
        ["cargo", args[0], "--message-format=json", *args[1:]],
        cwd=RUST,
        env=env,
        stdout=subprocess.PIPE,
        text=True,
    )
    findings = 0
    assert proc.stdout is not None
    for line in proc.stdout:
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if message.get("reason") == "compiler-message":
            rendered = message["message"].get("rendered")
            if rendered:
                sys.stdout.write(rendered)
            if message["message"]["level"] == "error":
                findings += 1
        elif message.get("reason") == "compiler-artifact":
            package = names.get(message["package_id"])
            kinds = set(message["target"]["kind"])
            kind = "lib" if kinds & LIB_KINDS else "bin" if "bin" in kinds else None
            index = os.path.join("doc", message["target"]["name"].replace("-", "_"), "index.html")
            if package and kind and any(f.endswith(index) for f in message["filenames"]):
                documented.add((package, kind, message["target"]["name"]))
    return proc.wait(), findings


def run_gate(packages: list[str]) -> int:
    names, targets, undocumented, required = workspace()
    crates = {package for package, _, _ in targets}
    for name in EXCLUDED:
        if name not in crates:
            print(f"::error::{name} is excluded but is not a documented workspace crate; drop it from EXCLUDED")
            return 1
    if packages:
        unknown = [p for p in packages if p not in crates]
        if unknown:
            print(f"::error::not documented workspace crates: {', '.join(unknown)}")
            return 1
        expected = [t for t in targets if t[0] in packages]
        selection = [arg for p in packages for arg in ("-p", p)]
    else:
        expected = [t for t in targets if t[0] not in EXCLUDED]
        selection = ["--workspace"] + [arg for p in sorted(EXCLUDED) for arg in ("--exclude", p)]
    documented: set[Target] = set()
    status, findings = run_cargo(["doc", *DOC_ARGS, *selection], names, documented)
    for target in on_their_own(expected, required):
        package, _, name = target
        features = ["--features", ",".join(required[target])] if target in required else []
        more, found = run_cargo(
            ["rustdoc", "--locked", "-p", package, "--bin", name, *features, "--", "--document-private-items"],
            names,
            documented,
        )
        status = status or more
        findings += found
    if status != 0:
        print(f"::error::rustdoc failed ({findings} errors above): every doc link must resolve")
        return 1
    missing = sorted(f"{p} ({k} {n})" for p, k, n in expected if (p, k, n) not in documented)
    if missing:
        print(f"::error::cargo documented no artifact for {', '.join(missing)}; the gate graded nothing there")
        return 1
    libs = sum(1 for _, kind, _ in expected if kind == "lib")
    bins = len(expected) - libs
    print(
        f"rustdoc: {libs} {'library' if libs == 1 else 'libraries'} and {bins} "
        f"{'binary' if bins == 1 else 'binaries'} documented with private items, every link resolves"
    )
    skipped = [f"{p} ({k} {n})" for p, k, n in undocumented if not packages or p in packages]
    if skipped:
        print(f"rustdoc: not documented, by their manifests' `doc = false`: {', '.join(skipped)}")
    return 0


FIXTURES = {
    "a missing name in a public doc": (
        "/// Points at [`Nowhere`].\npub fn shown() {}\n",
        False,
    ),
    "a missing name in a private doc": (
        "/// Points at [`Nowhere`].\nfn hidden() {}\npub fn shown() { hidden() }\n",
        False,
    ),
    "a missing name in a private module's doc": (
        "mod inner {\n    //! Points at [`Nowhere`].\n    pub(crate) fn f() {}\n}\npub fn shown() { inner::f() }\n",
        False,
    ),
    "a public doc linking a private item": (
        "/// Calls [`hidden`].\npub fn shown() { hidden() }\nfn hidden() {}\n",
        True,
    ),
    "a private doc linking a private item": (
        "/// Calls [`other`].\nfn hidden() { other() }\nfn other() {}\npub fn shown() { hidden() }\n",
        True,
    ),
    "a clean crate": (
        "/// Plain.\npub fn shown() {}\n",
        True,
    ),
    "a missing name in a binary's doc": (
        "/// Points at [`Nowhere`].\nfn hidden() {}\nfn main() { hidden() }\n",
        False,
    ),
    "a clean binary": (
        "/// Plain.\nfn hidden() {}\nfn main() { hidden() }\n",
        True,
    ),
}


def selftest() -> int:
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        for label, (source, should_pass) in FIXTURES.items():
            src = os.path.join(tmp, "fixture.rs")
            with open(src, "w", encoding="utf-8") as handle:
                handle.write("//! Fixture.\n" + source)
            # rustdoc from rust/, so rust-toolchain.toml picks the same
            # toolchain the gate's cargo doc uses.
            # A fixture with a `main` is a binary, as a `[[bin]]` target is.
            crate_type = "bin" if "fn main()" in source else "lib"
            proc = subprocess.run(
                ["rustdoc", "--edition", "2021", "--crate-type", crate_type, "--crate-name", "fixture",
                 "--document-private-items", *RUSTDOCFLAGS, "-o", os.path.join(tmp, "doc"), src],
                cwd=RUST,
                capture_output=True,
                text=True,
            )
            # A fixture that must fail must fail on its missing name, not on
            # some other error (a rustdoc that did not run fails too).
            if should_pass:
                ok = proc.returncode == 0
            else:
                ok = proc.returncode != 0 and "unresolved link to `Nowhere`" in proc.stderr
            if not ok:
                want = "pass" if should_pass else "fail on `Nowhere`"
                print(f"selftest FAIL: {label}: rustdoc exited {proc.returncode}, want {want}\n{proc.stderr}")
                failed = 1
    if not failed:
        print(f"selftest: {len(FIXTURES)} cases")
    return failed


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        return selftest()
    packages = [argv[i + 1] for i, a in enumerate(argv) if a == "--package" and i + 1 < len(argv)]
    return run_gate(packages)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
