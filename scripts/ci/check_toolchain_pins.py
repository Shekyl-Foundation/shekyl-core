#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Every workspace in the tree builds on the shipped toolchain.

# Why

`rust/rust-toolchain.toml` pins the compiler the release ships from. A
workspace beside it (a harness under `docs/formal/`, an equivalence test under
`tests/`) carries its own `rust-toolchain.toml`, because rustup reads the
nearest one, and that workspace builds code from `rust/`. Its pin must be the
shipped one: a constant-time row or an equivalence verdict is a statement about
the compiler that produced it, and a harness on another compiler measures a
binary nobody ships. Below the workspace's `rust-version` it does not build at
all; on 2026-12-06 the field-equivalence harness still named 1.94.0 after the
pin moved to 1.97.1, and its documented command failed cargo's MSRV check.

# What is held

Every tracked `rust-toolchain.toml` other than `rust/`'s pins a channel, read as
rustup reads it (`[toolchain] channel`, parsed as TOML), and it is `rust/`'s
channel. The pins are found from `git ls-files`,
not listed here, so a new workspace is held the day it lands.

# Rule 47

The check asserts its subjects: the shipped pin parses, and discovery finds the
constant-time harness's dynamic crate (`ANCHOR`), whose pin CI builds with every
PR, so a pattern that stopped matching is red rather than an empty pass.
`--selftest` plants a matching pin in each TOML spelling of it, a drifted one, one with no
channel, one with a channel outside `[toolchain]`, one that is not TOML, and an
empty set, and proves each verdict; it then runs discovery in a
scratch repository, which must find a nested tracked pin, skip an untracked one
and the shipped one, and refuse when the anchor is absent.

Exit status is the verdict (rule 46): 0 held, 1 a drift or a refusal.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHIPPED = "rust/rust-toolchain.toml"
PIN_FILE = "rust-toolchain.toml"
# A pin discovery must find: the dynamic constant-time crate, which
# rust-audit-test.yml builds on every PR.
ANCHOR = "docs/formal/checkct/dynamic/rust-toolchain.toml"


class Refusal(Exception):
    """The check could not establish its subject."""


def channel(path: Path) -> str:
    """The channel `path` pins: its `[toolchain] channel`, as rustup reads it."""
    if not path.is_file():
        raise Refusal(f"{path} is missing")
    try:
        pin = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as err:
        raise Refusal(f"{path} is not TOML: {err}") from None
    toolchain = pin.get("toolchain")
    named = toolchain.get("channel") if isinstance(toolchain, dict) else None
    if not isinstance(named, str) or not named:
        raise Refusal(f"{path} pins no [toolchain] channel")
    return named


def tracked_pins(root: Path) -> list[str]:
    """Every tracked toolchain pin but the shipped one, relative to `root`."""
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", f"*{PIN_FILE}"], cwd=root, capture_output=True, check=True
    )
    paths = [p for p in out.stdout.decode().split("\0") if p]
    pins = sorted(p for p in paths if p != SHIPPED and Path(p).name == PIN_FILE)
    if ANCHOR not in pins:
        raise Refusal(f"discovery did not find {ANCHOR}; the pin search is broken")
    return pins


def drifted(root: Path, shipped: str, pins: list[str]) -> list[str]:
    """The pins that do not name `root`'s shipped channel, each with what it names."""
    if not pins:
        raise Refusal("no workspace pin besides rust/'s was found")
    return [f"{p} names {named}" for p in pins if (named := channel(root / p)) != shipped]


def gate() -> int:
    try:
        shipped = channel(ROOT / SHIPPED)
        pins = tracked_pins(ROOT)
        wrong = drifted(ROOT, shipped, pins)
    except Refusal as err:
        print(f"toolchain pins: REFUSED: {err}", file=sys.stderr)
        return 1
    if wrong:
        print(f"toolchain pins: {SHIPPED} names {shipped}, and these workspaces do not:")
        for line in wrong:
            print(f"  {line}")
        print("A workspace builds on the shipped toolchain: set its channel to the shipped one.")
        return 1
    print(f"toolchain pins: all {len(pins)} workspace pins name the shipped {shipped}")
    return 0


def selftest() -> int:
    wrong = 0

    def expect(name: str, ok: bool) -> None:
        nonlocal wrong
        print(f"selftest: {name}: {'as required' if ok else 'WRONG'}")
        wrong += 0 if ok else 1

    def verdict(pins: dict[str, str]) -> str:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for rel, text in pins.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8")
            try:
                return "drift" if drifted(root, "1.97.1", sorted(pins)) else "held"
            except Refusal:
                return "refused"

    on = '[toolchain]\nchannel = "1.97.1"\n'
    expect("a pin on the shipped channel is held", verdict({"a/rust-toolchain.toml": on}) == "held")
    expect("a pin on another channel drifts",
           verdict({"a/rust-toolchain.toml": on, "b/rust-toolchain.toml": '[toolchain]\nchannel = "1.94.0"\n'}) == "drift")
    expect("each TOML spelling of the shipped channel is held",
           verdict({"a/rust-toolchain.toml": "[toolchain]\nchannel = '1.97.1'  # the floor\n",
                    "b/rust-toolchain.toml": 'toolchain = { channel = "1.97.1" }\n'}) == "held")
    expect("a pin with no channel is refused", verdict({"a/rust-toolchain.toml": "[toolchain]\n"}) == "refused")
    expect("a channel outside [toolchain] is refused",
           verdict({"a/rust-toolchain.toml": 'channel = "1.97.1"\n'}) == "refused")
    expect("a pin that is not TOML (a channel given twice) is refused",
           verdict({"a/rust-toolchain.toml": on + 'channel = "1.94.0"\n'}) == "refused")
    expect("no pin besides the shipped one is refused", verdict({}) == "refused")

    def discovered(files: dict[str, bool]) -> list[str] | None:
        """`tracked_pins` over a scratch repository holding `files` (path: tracked)."""
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            for rel, tracked in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(on, encoding="utf-8")
                if tracked:
                    subprocess.run(["git", "add", "--", rel], cwd=root, check=True)
            try:
                return tracked_pins(root)
            except Refusal:
                return None

    nested = "tests/deep/harness/rust-toolchain.toml"
    expect("discovery finds a nested tracked pin and skips the shipped and an untracked one",
           discovered({SHIPPED: True, ANCHOR: True, nested: True, "scratch/rust-toolchain.toml": False})
           == sorted([ANCHOR, nested]))
    expect("discovery without the anchor is refused", discovered({SHIPPED: True, nested: True}) is None)
    print(f"selftest: {'ok' if not wrong else f'FAILED ({wrong} wrong)'}")
    return 1 if wrong else 0


def main(argv: list[str]) -> int:
    if argv == ["--selftest"]:
        return selftest()
    if argv == []:
        return gate()
    print("usage: check_toolchain_pins.py [--selftest]", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
