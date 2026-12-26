#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
# All rights reserved.
# BSD-3-Clause
"""A test scopes its subscriber through shekyl-test-log.

tracing caches a callsite's interest from whichever thread reaches it
first while one dispatcher is registered. shekyl-test-log keeps a second
dispatcher beside the capture. A test that calls set_default or
with_default itself, or rebuilds the interest cache to paper over that
race, is the workaround the crate replaced.

Allowed callers of subscriber::set_default and subscriber::with_default:
rust/shekyl-test-log/ only. tracing::callsite::rebuild_interest_cache is
allowed nowhere. Comments are not calls.

Subject (rule 47): the rust listing is non-empty, and shekyl-test-log's
own code calls subscriber::set_default, so the allow is a real call and
not an empty exemption. --selftest runs a red case for each refusal and
for a missing subject.

Usage: check_test_log_scope.py [--selftest]
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CRATE = "rust/shekyl-test-log/"
SET_DEFAULT = "subscriber::set_default"
WITH_DEFAULT = "subscriber::with_default"
REBUILD = "tracing::callsite::rebuild_interest_cache"
# A tree this small is not this repository. The floor is far under the
# real count and far over an empty checkout.
MIN_RUST_FILES = 100


def code_of(line: str) -> str:
    """The line with a // comment removed. A comment is not a call."""
    return line.split("//", 1)[0]


def judge(files: dict[str, str]) -> list[str]:
    errors = []
    rust = [path for path in files if path.startswith("rust/") and path.endswith(".rs")]
    # The live tree uses the floor. A selftest fixture is a handful of
    # files and says so with this key, which is not a path.
    if "_selftest" not in files and len(rust) < MIN_RUST_FILES:
        errors.append(f"rust listing has {len(rust)} files, under {MIN_RUST_FILES} (rule 47)")
    saw_set_default = False
    for path in rust:
        allowed = path.startswith(CRATE)
        for number, line in enumerate(files[path].splitlines(), 1):
            code = code_of(line)
            if SET_DEFAULT in code or WITH_DEFAULT in code:
                if allowed and SET_DEFAULT in code:
                    saw_set_default = True
                if not allowed:
                    errors.append(
                        f"{path}:{number}: scope the subscriber through shekyl-test-log"
                    )
            if REBUILD in code:
                errors.append(
                    f"{path}:{number}: the interest rebuild is shekyl-test-log's registration"
                )
    if not saw_set_default:
        errors.append(
            "shekyl-test-log does not call subscriber::set_default: "
            "the allow has no subject (rule 47)"
        )
    return errors


def live_files() -> dict[str, str]:
    listed = subprocess.run(
        ["git", "ls-files", "*.rs"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    files = {}
    for path in listed.stdout.splitlines():
        if not path.startswith("rust/"):
            continue
        full = ROOT / path
        # A deletion that is not committed yet is still listed. The worktree
        # is what this run judges; a committed tree has every listed file.
        if full.is_file():
            files[path] = full.read_text(encoding="utf-8")
    return files


def selftest() -> list[str]:
    failures = []

    def check(name: str, files: dict[str, str], expect_error: bool) -> None:
        files = {**files, "_selftest": ""}
        errors = judge(files)
        if expect_error and not errors:
            failures.append(f"{name}: expected a refusal and got none")
        if not expect_error and errors:
            failures.append(f"{name}: expected a pass and got {errors}")

    crate = "rust/shekyl-test-log/src/lib.rs"
    call = "tracing::subscriber::set_default(subscriber);\n"
    check("the crate's own call", {crate: call, "rust/other.rs": "fn ok() {}\n"}, False)
    check(
        "a test calls set_default",
        {crate: call, "rust/other.rs": "tracing::subscriber::set_default(s);\n"},
        True,
    )
    check(
        "a test calls with_default",
        {crate: call, "rust/other.rs": "tracing::subscriber::with_default(s, f);\n"},
        True,
    )
    check(
        "a comment names the call",
        {crate: call, "rust/other.rs": "// tracing::subscriber::set_default is the crate's\n"},
        False,
    )
    check(
        "a rebuild outside the crate",
        {crate: call, "rust/other.rs": "tracing::callsite::rebuild_interest_cache();\n"},
        True,
    )
    check(
        "a rebuild inside the crate",
        {crate: call + "tracing::callsite::rebuild_interest_cache();\n"},
        True,
    )
    check("no subject", {"rust/shekyl-test-log/src/lib.rs": "fn untouched() {}\n"}, True)
    check("empty", {}, True)
    floor = judge({"rust/a.rs": "fn x() {}\n"})
    if not any("under" in error for error in floor):
        failures.append(f"small listing: expected the floor, got {floor}")
    return failures


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--selftest":
        failures = selftest()
        if failures:
            print("selftest failed:", *failures, sep="\n  ")
            return 1
        print("selftest passed")
        return 0
    if len(sys.argv) != 1:
        print(f"usage: {sys.argv[0]} [--selftest]", file=sys.stderr)
        return 2
    errors = judge(live_files())
    if errors:
        print(f"{len(errors)} test-log scope refusal(s):")
        for error in errors:
            print(f"  {error}")
        return 1
    print("test subscribers are scoped through shekyl-test-log")
    return 0


if __name__ == "__main__":
    sys.exit(main())
