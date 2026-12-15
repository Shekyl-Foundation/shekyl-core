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
- **No checked-in cargo config sets `[profile]`.** Cargo lets
  `.cargo/config.toml` override the manifest: a config `opt-level = 1`
  wins over a manifest `opt-level = 3`, and this gate would then read
  a premise the build does not use. Profiles live only in the manifest.

Exit 0 when all three hold; 1 naming each finding; 2 when the manifest
cannot be read, has none of the profiles the premises are about, or the
cargo-config scan cannot see its subject (rule 47). `--selftest` plants
each finding and requires it to fail.
"""

from __future__ import annotations

import subprocess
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
# The cargo config this workspace is built from. The scan must see it;
# a scan that returns nothing has not looked (rule 47).
CARGO_CONFIG = "rust/.cargo/config.toml"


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


def overrides_workspace(rel: Path) -> bool:
    """True when `rel` is a cargo config Cargo applies to `rust/Cargo.toml`.

    Cargo walks from the workspace directory through its parents. A
    `.cargo` directory anywhere else (the checkct workspaces, for one)
    is that project's own config and does not override this manifest.
    """
    if rel.name not in {"config", "config.toml"} or rel.parent.name != ".cargo":
        return False
    cargo_dir = rel.parent
    cursor = Path("rust")
    while True:
        if cargo_dir == cursor / ".cargo":
            return True
        if cursor == Path("."):
            return False
        parent = cursor.parent
        if parent == cursor:
            return False
        cursor = parent


def cargo_config_paths(root: Path) -> list[Path]:
    """Checked-in cargo configs that override `rust/Cargo.toml`."""
    done = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if done.returncode != 0:
        detail = done.stderr.decode(errors="replace").strip()
        raise Unreadable(f"git ls-files failed ({done.returncode}): {detail}")
    found: list[Path] = []
    for raw in done.stdout.split(b"\0"):
        if not raw:
            continue
        rel = Path(raw.decode("utf-8", errors="surrogateescape"))
        if overrides_workspace(rel):
            found.append(root / rel)
    return sorted(found)


def profile_override_findings(label: str, text: str) -> list[str]:
    """A `[profile]` table in a cargo config, which overrides the manifest."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return [f"{label} does not parse: {exc}"]
    if "profile" not in data:
        return []
    return [
        f"{label} sets [profile], which overrides {MANIFEST}; "
        "profiles live only in the manifest the premises read"
    ]


def run(root: Path) -> int:
    path = root / MANIFEST
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"FAIL: {MANIFEST} cannot be read: {exc}")
        return 2
    try:
        found = check(text)
        configs = cargo_config_paths(root)
    except Unreadable as exc:
        print(f"FAIL: {exc}")
        return 2
    labels = [config.relative_to(root).as_posix() for config in configs]
    if CARGO_CONFIG not in labels:
        print(f"FAIL: {CARGO_CONFIG} is not in the cargo-config scan — missing subject (rule 47)")
        return 2
    for config, label in zip(configs, labels, strict=True):
        try:
            config_text = config.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"FAIL: {label} cannot be read: {exc}")
            return 2
        found.extend(profile_override_findings(label, config_text))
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
        "overflow checks on and build at no opt-level 1, s or z; "
        f"{len(configs)} cargo config(s) set no profile"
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
    config_cases: list[tuple[str, str, bool]] = [
        ("cargo config with no profile", '[alias]\nxtask = "build"\n', False),
        ("cargo config sets a profile", "[profile.release]\nopt-level = 1\n", True),
        # An override that agrees with the manifest today can diverge
        # tomorrow. The refusal is of the table, not of a bad value.
        ("cargo config profile agrees with the manifest",
         "[profile.dev]\noverflow-checks = true\n", True),
        ("cargo config does not parse", "[profile\n", True),
    ]
    for why, text, refuses in config_cases:
        found = profile_override_findings("probe/.cargo/config.toml", text)
        refused = any("sets [profile]" in item or "does not parse" in item for item in found)
        if refused != refuses:
            failures.append(f"{why}: refused={refused}, findings={found}")
        else:
            passed += 1
    try:
        scanned = {path.relative_to(ROOT).as_posix() for path in cargo_config_paths(ROOT)}
    except Unreadable as exc:
        failures.append(f"the cargo-config scan could not run: {exc}")
        scanned = set()
    if CARGO_CONFIG not in scanned:
        failures.append(f"the scan missed {CARGO_CONFIG}: {sorted(scanned)}")
    else:
        passed += 1
    extra = sorted(path for path in scanned if not overrides_workspace(Path(path)))
    if extra:
        failures.append(f"the scan kept a config that does not override the workspace: {extra}")
    else:
        passed += 1
    for rel, applies in (
        ("rust/.cargo/config.toml", True),
        (".cargo/config.toml", True),
        ("docs/formal/checkct/dynamic/.cargo/config.toml", False),
        ("elsewhere/.cargo/config.toml", False),
    ):
        if overrides_workspace(Path(rel)) != applies:
            failures.append(f"{rel}: applies={not applies}, wanted {applies}")
        else:
            passed += 1
    live = (ROOT / CARGO_CONFIG).read_text(encoding="utf-8")
    live_found = profile_override_findings(CARGO_CONFIG, live)
    if live_found:
        failures.append(f"the checked-in cargo config sets a profile: {live_found}")
    else:
        passed += 1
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
