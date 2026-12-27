#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
#
# The benchmark gate's declared changes, read from commit trailers.
#
# A change that moves a gated row's count on purpose says so in the commit
# that causes it, and nothing stays in the tree:
#
#     Bench-Move: <full_id> <from> -> <to> (<reason>)
#     Bench-Retire: <full_id> (<reason>)
#
# `full_id` is the row as `compare.py` names it: crate, bench target, group,
# function and run id, joined by `/`. A count is a whole number of
# instructions, with or without thousands commas. The reason is one line in
# parentheses: the ruling or pull request that makes the move expected, and
# for a retirement where the row's subject is gated now.
#
# This script reads them from the commits in `base..head` and writes one
# JSON file for `compare.py --declarations`. The range is the two captures'
# commits: the earlier envelope's `captured_on.git_rev` and the later one's.
# A commit the earlier capture already holds is outside the range, so a
# declaration is consumed once the baseline holds its new value, and a later
# pull request cannot reuse it.
#
# Two declarations of one row in the range make one: the last `to`, the
# prediction the capture checks, and the first `from`, which compare.py
# checks against the baseline (intermediate `from`s need not chain). A
# later commit corrects an earlier prediction this way (commits are never
# amended), and two merges that move one row in turn read as one move from
# the first count to the last. The last declaration's kind decides between
# a move and a retirement.
#
# The trailer text is untrusted: it lands in the pull-request comment and on
# a workflow step's output. The grammar is strict, a reason is one line of
# printable ASCII without `( ) | < > @ \` and backticks, and it never holds
# `::`. A `Bench-` line the grammar refuses, or one outside the message's
# trailer block (git does not read it as a trailer), is an error that names
# the commit and the line. The gate fails on it rather than skipping it.
#
# Exit code: 0 with the file written (errors, if any, are in it and fail
# the compare); 2 when the range cannot be read (a revision missing from
# the clone, or `base` not an ancestor of `head`).

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from typing import Any

SCHEMA_VERSION = "shekyl_bench_declarations_v1"

MOVE_KEY = "Bench-Move"
RETIRE_KEY = "Bench-Retire"
KEYS = (MOVE_KEY, RETIRE_KEY)

# One field of a row id: what crate, target, group, function and run-id
# names are made of. Five of them, joined by `/`.
_FIELD = r"[A-Za-z0-9_.:\-]+"
_FULL_ID = rf"{_FIELD}(?:/{_FIELD}){{4}}"
_COUNT = r"\d{1,3}(?:,\d{3})+|\d+"
_REASON = r"\((?P<reason>[^()]*)\)"
_MOVE = re.compile(
    rf"^(?P<full_id>{_FULL_ID}) (?P<from>{_COUNT}) -> (?P<to>{_COUNT}) {_REASON}$"
)
_RETIRE = re.compile(rf"^(?P<full_id>{_FULL_ID}) {_REASON}$")
# A reason is printable ASCII, without the characters that would open a
# markdown table cell, an HTML comment or tag, a mention, a code span or an
# escape in the comment the gate posts.
_REASON_CHARS = re.compile(r"^[\x20-\x7e]+$")
_REASON_REFUSED = frozenset("|<>@`\\")
REASON_MAX_CHARS = 300

# Field separators for `git log`: a record per commit, then its fields.
_RECORD = "\x1e"
_UNIT = "\x1f"


class RangeError(Exception):
    """The commit range cannot be read."""


def _count(text: str) -> int:
    return int(text.replace(",", ""))


def _reason_problem(reason: str) -> str | None:
    if not reason.strip():
        return "the reason is empty"
    if len(reason) > REASON_MAX_CHARS:
        return f"the reason is longer than {REASON_MAX_CHARS} characters"
    if not _REASON_CHARS.match(reason):
        return "the reason holds a character outside printable ASCII"
    refused = sorted(set(reason) & _REASON_REFUSED)
    if refused:
        return f"the reason holds {' '.join(refused)}"
    if "::" in reason:
        return "the reason holds '::'"
    return None


def parse_trailer(key: str, value: str) -> tuple[dict[str, Any] | None, str | None]:
    """One trailer as a declaration, or why it is refused."""
    if key == MOVE_KEY:
        m = _MOVE.match(value)
        if m is None:
            return None, (
                f"not '{MOVE_KEY}: <crate/target/group/function/run> "
                "<from> -> <to> (<reason>)'"
            )
        start, end = _count(m["from"]), _count(m["to"])
        if start == 0 or end == 0:
            return None, "a count is at least 1"
        if start == end:
            return None, "from and to are the same count: nothing moves"
        problem = _reason_problem(m["reason"])
        if problem:
            return None, problem
        return {
            "kind": "move",
            "full_id": m["full_id"],
            "from": start,
            "to": end,
            "reason": m["reason"].strip(),
        }, None
    if key == RETIRE_KEY:
        m = _RETIRE.match(value)
        if m is None:
            return None, (
                f"not '{RETIRE_KEY}: <crate/target/group/function/run> (<reason>)'"
            )
        problem = _reason_problem(m["reason"])
        if problem:
            return None, problem
        return {"kind": "retire", "full_id": m["full_id"], "reason": m["reason"].strip()}, None
    return None, f"the key is {MOVE_KEY} or {RETIRE_KEY}"


def _bench_lines(text: str) -> list[str]:
    """Lines that name a declaration key, whatever their case."""
    out = []
    for line in text.splitlines():
        stripped = line.strip()
        for key in KEYS:
            if stripped.lower().startswith(key.lower() + ":"):
                out.append(stripped)
    return out


def declarations_in(commit: str, message: str, trailers: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """The declarations of one commit, and the errors in it.

    `trailers` is what git reads as the message's trailers with these keys,
    unfolded. Every `Bench-` line in the message must be one of them.
    """
    found: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    trailer_lines = [line.strip() for line in trailers.splitlines() if line.strip()]
    for line in trailer_lines:
        key, _, value = line.partition(":")
        if key not in KEYS:
            errors.append({"commit": commit, "line": line, "why": f"the key is spelled {MOVE_KEY} or {RETIRE_KEY}"})
            continue
        declaration, why = parse_trailer(key, value.strip())
        if why is not None:
            errors.append({"commit": commit, "line": line, "why": why})
            continue
        assert declaration is not None
        declaration["commit"] = commit
        found.append(declaration)
    unfolded = {" ".join(line.split()) for line in trailer_lines}
    for line in _bench_lines(message):
        if " ".join(line.split()) not in unfolded and not any(
            u.startswith(" ".join(line.split())) for u in unfolded
        ):
            errors.append(
                {
                    "commit": commit,
                    "line": line,
                    "why": "not in the message's trailer block, so git does not read it as a trailer",
                }
            )
    return found, errors


def combine(declarations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One declaration per row, from the range's declarations in commit order.

    The last declaration's kind decides. A move's `from` is the first move's
    since the row's last retirement, and its `to` is the last move's.
    """
    by_row: dict[str, list[dict[str, Any]]] = {}
    for declaration in declarations:
        by_row.setdefault(declaration["full_id"], []).append(declaration)
    out: list[dict[str, Any]] = []
    for full_id in sorted(by_row):
        run = by_row[full_id]
        last = run[-1]
        commits = [d["commit"] for d in run]
        if last["kind"] == "retire":
            out.append({"kind": "retire", "full_id": full_id, "reason": last["reason"], "commits": commits})
            continue
        moves: list[dict[str, Any]] = []
        for d in reversed(run):
            if d["kind"] != "move":
                break
            moves.insert(0, d)
        out.append(
            {
                "kind": "move",
                "full_id": full_id,
                "from": moves[0]["from"],
                "to": moves[-1]["to"],
                "reason": last["reason"],
                "commits": commits,
            }
        )
    return out


def _git(repo: str, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", repo, *args],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise RangeError(f"git {' '.join(args)}: {proc.stderr.strip()}")
    return proc.stdout


def read_range(repo: str, base: str, head: str) -> dict[str, Any]:
    """Every declaration in the commits `head` holds and `base` does not."""
    for rev in (base, head):
        try:
            _git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}")
        except RangeError as exc:
            raise RangeError(f"{rev} is not a commit in this clone") from exc
    probe = subprocess.run(
        ["git", "-C", repo, "merge-base", "--is-ancestor", base, head],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if probe.returncode == 1:
        raise RangeError(f"{base} is not an ancestor of {head}")
    if probe.returncode != 0:
        raise RangeError(f"git merge-base: {probe.stderr.strip()}")
    keys = ",".join(f"key={key}" for key in KEYS)
    text = _git(
        repo,
        "log",
        "--topo-order",
        "--reverse",
        f"--format=%H{_UNIT}%B{_UNIT}%(trailers:{keys},unfold=true){_RECORD}",
        f"{base}..{head}",
    )
    declarations: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    commits = 0
    for record in text.split(_RECORD):
        record = record.strip("\n")
        if not record:
            continue
        commit, message, trailers = record.split(_UNIT)
        commits += 1
        found, bad = declarations_in(commit, message, trailers)
        declarations.extend(found)
        errors.extend(bad)
    return {
        "schema_version": SCHEMA_VERSION,
        "base": base,
        "head": head,
        "commits": commits,
        "declarations": combine(declarations),
        "errors": errors,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Read Bench-Move and Bench-Retire trailers from a commit range.")
    ap.add_argument("--repo", default=".", help="The clone to read (default: the current directory).")
    ap.add_argument("--base", required=True, help="The earlier capture's commit (excluded).")
    ap.add_argument("--head", required=True, help="The later capture's commit (included).")
    ap.add_argument("--out", required=True, help="Write the declarations JSON here.")
    args = ap.parse_args()
    try:
        result = read_range(args.repo, args.base, args.head)
    except RangeError as exc:
        print(f"::error::declared changes: {exc}", file=sys.stdout)
        return 2
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(json.dumps(result, indent=2) + "\n")
    print(
        f"[declared_changes] {result['commits']} commit(s) {args.base[:12]}..{args.head[:12]}: "
        f"{len(result['declarations'])} declaration(s), {len(result['errors'])} error(s)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
