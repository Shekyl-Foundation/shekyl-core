#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# A toolchain bump re-measures the constant-time harness (CA-1).
#
# The cargo-checkct verdicts in docs/formal/checkct/results/ are statements
# about one compiler: on 2026-10-24 the same crypto-bigint 0.5.5 source was
# branchless on x86_64 under one LLVM and branched under another. So the
# verdicts are only as current as the toolchain they were made for, and
# this gate makes that checkable: docs/formal/checkct/results/measured.toml
# names the shipped channel the latest measurement covers, and this script
# fails when rust/rust-toolchain.toml names a different one.
#
# The fix for a red is never to edit measured.toml alone: re-run the
# harness (docs/formal/checkct/README.md), commit the new results/<date>/
# tables, and update measured.toml in the same PR as the bump.
#
# The harness's own workspaces (ctprobe/, dynamic/) pin the shipped channel
# too, so a row is built with what ships; scripts/ci/check_toolchain_pins.py
# holds every workspace pin in the tree to it. Rule 47: both files must
# exist, parse as TOML and name a channel; a missing subject is red, not green.
# `--selftest` exercises every arm.
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLCHAIN = ROOT / "rust/rust-toolchain.toml"
MEASURED = ROOT / "docs/formal/checkct/results/measured.toml"

# Where each file names its channel, read as TOML: rustup's `[toolchain] channel`, and
# measured.toml's top-level key.
TOOLCHAIN_CHANNEL = ("toolchain", "channel")
MEASURED_CHANNEL = ("rust_toolchain_channel",)


def read_channel(path: Path, keys: tuple[str, ...], what: str) -> str:
    """The non-empty string at `keys` in the TOML file `path`; anything else fails."""
    if not path.is_file():
        raise SystemExit(f"FAIL: {what} missing: {path}")
    try:
        value = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as err:
        raise SystemExit(f"FAIL: {what} is not TOML ({err}): {path}") from None
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    if not isinstance(value, str) or not value:
        raise SystemExit(f"FAIL: {what} names no channel at {'.'.join(keys)}: {path}")
    return value


def check(toolchain: Path, measured: Path) -> str:
    shipped = read_channel(toolchain, TOOLCHAIN_CHANNEL, "rust-toolchain.toml")
    covered = read_channel(measured, MEASURED_CHANNEL, "checkct measured.toml")
    if shipped != covered:
        raise SystemExit(
            f"FAIL: rust-toolchain.toml is {shipped} but the constant-time harness was last "
            f"measured for {covered}. Re-run docs/formal/checkct (README), commit the new "
            f"results/<date>/ tables, and set rust_toolchain_channel in {measured} "
            f"in the same PR."
        )
    return f"OK: constant-time harness measured for the shipped toolchain {shipped}"


def selftest() -> None:
    cases = [
        ("match", '[toolchain]\nchannel = "1.94.0"\n', 'rust_toolchain_channel = "1.94.0"\n', True),
        ("match, another TOML spelling", "toolchain = { channel = '1.94.0' }  # pin\n",
         "rust_toolchain_channel = '1.94.0' # covered\n", True),
        ("bump", '[toolchain]\nchannel = "1.95.0"\n', 'rust_toolchain_channel = "1.94.0"\n', False),
        ("no measured channel", '[toolchain]\nchannel = "1.94.0"\n', "measured_on = \"2026-10-24\"\n", False),
        ("channel outside [toolchain]", 'channel = "1.94.0"\n', 'rust_toolchain_channel = "1.94.0"\n', False),
        ("not TOML (a channel given twice)", '[toolchain]\nchannel = "1.94.0"\nchannel = "1.95.0"\n',
         'rust_toolchain_channel = "1.94.0"\n', False),
        ("missing measured", '[toolchain]\nchannel = "1.94.0"\n', None, False),
    ]
    for name, tc, me, want_ok in cases:
        with tempfile.TemporaryDirectory() as d:
            t = Path(d) / "rust-toolchain.toml"
            t.write_text(tc, encoding="utf-8")
            m = Path(d) / "measured.toml"
            if me is not None:
                m.write_text(me, encoding="utf-8")
            try:
                check(t, m)
                ok = True
            except SystemExit:
                ok = False
        if ok != want_ok:
            raise SystemExit(f"selftest FAIL: case '{name}' expected {'pass' if want_ok else 'fail'}")
    # The live files are the subject: both must parse, whatever they say.
    read_channel(TOOLCHAIN, TOOLCHAIN_CHANNEL, "rust-toolchain.toml")
    read_channel(MEASURED, MEASURED_CHANNEL, "checkct measured.toml")
    print(f"selftest OK: {len(cases)} cases")


def main() -> None:
    if "--selftest" in sys.argv[1:]:
        selftest()
        return
    print(check(TOOLCHAIN, MEASURED))


if __name__ == "__main__":
    main()
