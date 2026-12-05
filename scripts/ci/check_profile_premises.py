#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""The build-profile premises the toolchain's miscompile audit rests on.

The audit of a rustc pin (#1628, Rick's ruling of 2026-12-05) reads the
code each shipped profile generates. Two premises keep its reading true
for every build of this workspace:

- **Overflow checks are on in every profile.** Each `[profile.*]` in
  `rust/Cargo.toml` says `overflow-checks = true` itself (release and
  bench default to off, and a custom profile inherits whatever its parent
  says), and no package override or build override turns them off.
- **No profile or override builds at opt-level 1, "s" or "z".** Known
  miscompilations at those levels (rust#162398 at opt-level 1) are
  outside what the audit read, which is opt-level 3 and the debug level.

Exit 0 when both hold; 1 naming each finding; 2 when the manifest cannot
be read or has none of the profiles the premises are about (rule 47).
`--selftest` plants each finding and requires it to fail.
"""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "rust/Cargo.toml"
# The built-in profiles a build of this workspace uses. Each must be
# present and say overflow-checks itself.
REQUIRED_PROFILES = ("dev", "release", "test", "bench")
# opt-level values the audit did not read. Cargo spells the size levels
# as strings and the numeric ones as integers; a quoted number is the
# same level.
REFUSED_OPT_LEVELS = frozenset({"1", "s", "z"})
# The tables inside a profile that override settings for some units.
OVERRIDE_TABLES = ("package", "build-override")


class Unreadable(Exception):
    """The premises could not be asked (exit 2)."""


def _opt_level_refused(value: object) -> bool:
    return str(value) in REFUSED_OPT_LEVELS


def _check_override(where: str, table: object) -> list[str]:
    if not isinstance(table, dict):
        return [f"{where} is not a table"]
    found: list[str] = []
    if "overflow-checks" in table and table["overflow-checks"] is not True:
        found.append(f"{where} sets overflow-checks = {table['overflow-checks']!r}")
    if "opt-level" in table and _opt_level_refused(table["opt-level"]):
        found.append(f"{where} sets opt-level = {table['opt-level']!r}")
    return found


def check(text: str) -> list[str]:
    """Findings for one manifest's text. Raises `Unreadable` for exit 2."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise Unreadable(f"{MANIFEST} does not parse: {exc}") from exc
    profiles = data.get("profile")
    if not isinstance(profiles, dict) or not profiles:
        raise Unreadable(f"{MANIFEST} has no [profile] tables — missing subject (rule 47)")
    found: list[str] = []
    for name in REQUIRED_PROFILES:
        if name not in profiles:
            found.append(f"[profile.{name}] is missing; it must say overflow-checks = true")
    for name, profile in sorted(profiles.items()):
        where = f"[profile.{name}]"
        if not isinstance(profile, dict):
            found.append(f"{where} is not a table")
            continue
        if profile.get("overflow-checks") is not True:
            found.append(
                f"{where} does not say overflow-checks = true "
                f"(it says {profile.get('overflow-checks', 'nothing')!r})"
            )
        if "opt-level" in profile and _opt_level_refused(profile["opt-level"]):
            found.append(f"{where} sets opt-level = {profile['opt-level']!r}")
        packages = profile.get("package", {})
        if not isinstance(packages, dict):
            found.append(f"{where}.package is not a table")
            packages = {}
        for package, table in sorted(packages.items()):
            found.extend(_check_override(f"[profile.{name}.package.{package}]", table))
        if "build-override" in profile:
            found.extend(
                _check_override(f"[profile.{name}.build-override]", profile["build-override"])
            )
    return found


def run(root: Path) -> int:
    path = root / MANIFEST
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"FAIL: {MANIFEST} cannot be read: {exc}")
        return 2
    try:
        found = check(text)
    except Unreadable as exc:
        print(f"FAIL: {exc}")
        return 2
    if found:
        print("FAIL: the build profiles break the miscompile audit's premises:")
        for item in found:
            print("  " + item)
        return 1
    data = tomllib.loads(text)
    profiles = data["profile"]
    overrides = sum(
        len(p.get("package", {})) + ("build-override" in p)
        for p in profiles.values()
        if isinstance(p, dict)
    )
    print(
        f"profile premises: {len(profiles)} profiles and {overrides} overrides keep "
        "overflow checks on and build at no opt-level 1, s or z"
    )
    return 0


CLEAN = """
[profile.dev.package]
subtle = { opt-level = 3 }
[profile.dev]
overflow-checks = true
[profile.release]
overflow-checks = true
[profile.test]
overflow-checks = true
[profile.bench]
overflow-checks = true
"""


def selftest() -> int:
    cases: list[tuple[str, str, str]] = [
        ("release silent on overflow-checks",
         CLEAN.replace("[profile.release]\noverflow-checks = true", "[profile.release]\npanic = \"abort\""),
         "[profile.release] does not say overflow-checks = true"),
        ("a profile turns overflow-checks off",
         CLEAN.replace("[profile.bench]\noverflow-checks = true", "[profile.bench]\noverflow-checks = false"),
         "[profile.bench] does not say overflow-checks = true"),
        ("a required profile is missing",
         CLEAN.replace("[profile.test]\noverflow-checks = true\n", ""),
         "[profile.test] is missing"),
        ("a custom profile that inherits silently",
         CLEAN + '[profile.dist]\ninherits = "release"\n',
         "[profile.dist] does not say overflow-checks = true"),
        ("a package override turns overflow-checks off",
         CLEAN.replace("subtle = { opt-level = 3 }", "subtle = { overflow-checks = false }"),
         "[profile.dev.package.subtle] sets overflow-checks"),
        ("a profile at opt-level 1",
         CLEAN.replace("[profile.dev]\n", "[profile.dev]\nopt-level = 1\n"),
         "[profile.dev] sets opt-level = 1"),
        ("a package override at opt-level s",
         CLEAN.replace("subtle = { opt-level = 3 }", 'subtle = { opt-level = "s" }'),
         "[profile.dev.package.subtle] sets opt-level = 's'"),
        ("a wildcard override at opt-level z",
         CLEAN + '[profile.release.package."*"]\nopt-level = "z"\n',
         "[profile.release.package.*] sets opt-level = 'z'"),
        ("a build override at opt-level 1",
         CLEAN + "[profile.release.build-override]\nopt-level = 1\n",
         "[profile.release.build-override] sets opt-level = 1"),
        ("a quoted opt-level 1",
         CLEAN.replace("subtle = { opt-level = 3 }", 'subtle = { opt-level = "1" }'),
         "sets opt-level = '1'"),
    ]
    failures: list[str] = []
    passed = 0
    if check(CLEAN):
        failures.append(f"the clean manifest fails: {check(CLEAN)}")
    else:
        passed += 1
    for why, text, says in cases:
        found = check(text)
        if not any(says in item for item in found):
            failures.append(f"{why}: wanted a finding naming {says!r}, got {found}")
        else:
            passed += 1
    for why, text in (("no [profile] table", "[workspace]\n"), ("unparseable", "[profile\n")):
        try:
            check(text)
        except Unreadable:
            passed += 1
        else:
            failures.append(f"{why}: wanted exit 2 (Unreadable)")
    if failures:
        print("SELFTEST FAIL:")
        for item in failures:
            print("  " + item)
        return 1
    print(f"selftest: {passed} cases pass")
    return 0


def main() -> int:
    if "--selftest" in sys.argv[1:]:
        return selftest()
    return run(ROOT)


if __name__ == "__main__":
    sys.exit(main())
