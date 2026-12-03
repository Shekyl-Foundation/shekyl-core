#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""A vacated rule number is never cited, and never reused.

`.cursor/rules/vacated-numbers.tsv` lists every rule number that has been
vacated: renumbered into a repository's own series, or retired with a record
that keeps its text. Ruled 2026-11-19 (Round 0 §7) and 2026-11-27. A citation
of a vacated number points at nothing, or, once the number is reused, at the
wrong rule; this gate fails on any.

The table is keyed on the number and the repository: one number can be
vacated in two repositories, each with its own successor (ruled 2026-11-30).
A number vacated in any repository is never cited or reused in any of them,
and a failure names the successor for the repository the gate runs in: that
repository's own row, or else the other repositories' rows, each named as
theirs.

It fails on, in every tracked text file but the data file itself:

  - a rule file in `.cursor/rules/` whose number is vacated (reuse);
  - "rule NN", "rules NN/MM", "rules NN, MM", "rules NN and MM",
    "rules NN to MM", "rule-NN", "rule #NN", including across a line
    break behind a comment or quote prefix, when any listed number is
    vacated. A separator is required: "ruleNN" is one token. Between
    numbers the separator is a slash, a comma, or the word and, or, or
    to. A parenthesis is not one: "rules 15 (NN minutes)" is a citation
    of 15 and a quantity;
  - a parenthetical gloss list, "rules (NN subject; MM subject)", when an
    item is vacated. An item sits at the opening parenthesis, a comma, or
    a semicolon, and the next word is the rule's subject. A list is two
    or more items. One number in parentheses is a quantity or a count
    ("rule (NN minutes)", "Rules (NN, plain data)"), and a slash after
    the number is a ratio ("the maturity rule (60/10)" counts blocks);
  - a vacated rule's old file stem, with or without `.mdc` or a path;
  - any `.cursor/rules/NN-…` path whose number is vacated, whatever the slug;
  - a link to a rule file, relative or under `.cursor/rules/`, whose
    bare-number text is vacated or names a different number than the file.
    A fragment or query is stripped before the file number is read. The
    file number is the final path segment, so a successor stem is not read
    as the vacated number it ends with.

The detector is this file's own, broader than the sweep's
(`scripts/rules/sweep_rule_citations.py`), so the sweep cannot vouch for
itself. The selftest builds every form from the data file and requires the
detector to find each, then runs the whole gate end to end on scratch
repositories (clean, one citation, one reused number); no vacated number is
written in this file.

Usage:
  check_vacated_rule_numbers.py --repo core              check the tracked tree
  check_vacated_rule_numbers.py --repo core --selftest   plant each form and require a failure
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile

DATA = ".cursor/rules/vacated-numbers.tsv"
REPOS = ("core", "gui", "prism")
MIN_TRACKED_TEXT_FILES = 50

# An estate rule number is two digits, matched whole so a successor such as
# 142 is not read as 42. A rule file in any series is two or three digits
# (estate 00-99, core 101-199, GUI 201-299, prism 901-999). These widths are
# duplicated in scripts/rules/sweep_rule_citations.py on purpose: this gate
# does not import the sweep, and the sweep's --selftest is the lock.
ESTATE_NUMBER = r"(?<![\d.])\d{2}(?!\d)"
SERIES_NUMBER = r"\d{2,3}"
# A gloss list is two or more "number subject" items. One number in
# parentheses is a quantity or a count. The sweep carries the same floor;
# its --selftest is what keeps the two honest.
GLOSS_LIST_FLOOR = 2
# Between the numbers of one citation. A slash, a comma, or the word
# and, or, or to. A parenthesis, a period and a colon are not in this
# set: "rules 15 (07 minutes)" is a citation and a quantity. ", and" is
# its own arm: the comma arm consumes the comma, so the word arm never
# sees it. The sweep's LIST_MARK names the same marks and does not
# import this file.
LIST_MARK = r"[/,]"
LIST_WORD = r"\s+(?:and|or|to)\s+"
LIST_COMMA_WORD = r",\s*(?:and|or)\s+"


def load(root: str) -> list[dict[str, str]]:
    path = os.path.join(root, DATA)
    if not os.path.isfile(path):
        raise SystemExit(f"FAIL: {DATA} is missing; the gate has no subject")
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line or line.startswith("#") or line.startswith("number\t"):
                continue
            n, old, status, repo, succ = line.split("\t")
            if not re.fullmatch(r"\d{2}", n) or not old.startswith(n + "-"):
                raise SystemExit(f"FAIL: {DATA}: malformed row {line!r}")
            if status not in ("renumbered", "retired"):
                raise SystemExit(f"FAIL: {DATA}: unknown status in {line!r}")
            if repo not in REPOS:
                raise SystemExit(f"FAIL: {DATA}: unknown repository in {line!r}")
            if any(r["number"] == n and r["repo"] == repo for r in rows):
                raise SystemExit(f"FAIL: {DATA}: a second row for number {n} in {repo}: {line!r}")
            rows.append(dict(number=n, old=old, status=status, repo=repo, successor=succ))
    if not rows:
        raise SystemExit(f"FAIL: {DATA} lists no number; the gate would pass having checked nothing")
    return rows


def successor_note(rows: list[dict[str, str]], number: str, repo: str | None) -> str:
    """Where a citation of `number` goes, for the repository the gate runs in.

    That repository's own row when it has one. Otherwise every other
    repository's row, each named as that repository's, since a citation of
    another repository's vacated number cites that repository's rule.
    """
    held = [r for r in rows if r["number"] == number]
    own = [r for r in held if r["repo"] == repo]
    if own:
        return own[0]["successor"]
    return " or ".join(f"{r['repo']}'s {r['successor']}" for r in held)


def rule_file_number(url: str) -> str | None:
    """The rule number a link target names, or None when it is not a rule file.

    A fragment or query is not part of the file. The number is the start of
    the final path segment, so ``142-…`` is 142 and not the vacated number
    that those digits end in.
    """
    cut = len(url)
    for mark in "#?":
        at = url.find(mark)
        if at != -1 and at < cut:
            cut = at
    base = url[:cut].rsplit("/", 1)[-1]
    if base.endswith(".mdc"):
        base = base[:-4]
    matched = re.fullmatch(rf"({SERIES_NUMBER})-[\w-]+", base)
    return matched.group(1) if matched else None


def detector(rows: list[dict[str, str]], repo: str | None = None):
    nums = {r["number"] for r in rows}
    olds = "|".join(sorted({re.escape(r["old"]) for r in rows}))

    def to(bad: list[str]) -> str:
        return "; ".join(f"{n} -> {successor_note(rows, n, repo)}" for n in bad)
    sep = r"(?:[ \t]*[#-][ \t]*|[ \t]+|[ \t]*\n[ \t]*(?:(?:///|//!|//|#|\*|>|--)[ \t]*)?)"
    num = rf"({ESTATE_NUMBER})"
    listsep = rf"(?:\s*{LIST_MARK}\s*|{LIST_WORD}|{LIST_COMMA_WORD})"
    cite = re.compile(rf"\brules?{sep}{num}((?:{listsep}{ESTATE_NUMBER})*)", re.I)
    gloss = re.compile(r"\brules?\s*\(([^)]*)\)", re.I)
    gloss_item = re.compile(rf"(?:^|[,;])\s*({ESTATE_NUMBER})(?=\s+[A-Za-z])")
    stem = re.compile(rf"\b({olds})\b")
    path = re.compile(rf"\.cursor/rules/({ESTATE_NUMBER})-[\w-]+")
    link = re.compile(rf"\[`?({SERIES_NUMBER})`?\]\(([^)\s]+)\)")

    def scan(text: str):
        for m in cite.finditer(text):
            listed = [m.group(1)] + re.findall(ESTATE_NUMBER, m.group(2) or "")
            bad = [n for n in listed if n in nums]
            if bad:
                yield m.start(), f"cites vacated rule {', '.join(bad)} ({to(bad)}): {m.group(0)!r}"
        for m in gloss.finditer(text):
            found = gloss_item.findall(m.group(1))
            bad = [n for n in found if n in nums]
            if len(found) >= GLOSS_LIST_FLOOR and bad:
                yield m.start(), f"cites vacated rule {', '.join(bad)} in a gloss list ({to(bad)}): {m.group(0)!r}"
        for m in stem.finditer(text):
            n = m.group(1).split("-", 1)[0]
            yield m.start(), f"names vacated rule file {m.group(1)!r} ({to([n])})"
        for m in path.finditer(text):
            if m.group(1) in nums:
                yield m.start(), f"path into a vacated rule number ({to([m.group(1)])}): {m.group(0)!r}"
        for m in link.finditer(text):
            file_num = rule_file_number(m.group(2))
            if file_num is None:
                continue
            label = m.group(1)
            if label in nums or label != file_num:
                yield m.start(), f"link text {label!r} for rule file {file_num!r}"

    return scan


def tracked_text_files(root: str) -> list[str]:
    out = subprocess.run(["git", "-C", root, "grep", "-I", "-l", "-e", ""],
                         capture_output=True, text=True, check=True).stdout
    return [f for f in out.split("\n") if f]


def candidates(root: str, rows: list[dict[str, str]]) -> list[str]:
    """Tracked text files that could hold a citation: they say "rule" or name
    a rule path or an old stem. git grep is the coarse, fast filter; the
    detector decides."""
    pats = ["rule", ".cursor/rules/"] + [r["old"] for r in rows]
    args = ["git", "-C", root, "grep", "-I", "-l", "-i", "-F"]
    for p in pats:
        args += ["-e", p]
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode not in (0, 1):
        raise SystemExit(f"FAIL: git grep exited {r.returncode}: {r.stderr.strip()}")
    return [f for f in r.stdout.split("\n") if f]


def reused(root: str, nums: set[str]) -> list[str]:
    out = []
    rules_dir = os.path.join(root, ".cursor/rules")
    if os.path.isdir(rules_dir):
        for f in sorted(os.listdir(rules_dir)):
            m = re.match(r"(\d+)-", f)
            if m and m.group(1) in nums:
                out.append(f".cursor/rules/{f}: reuses vacated number {m.group(1)}")
    return out


def check(root: str, repo: str) -> int:
    rows = load(root)
    nums = {r["number"] for r in rows}
    scan = detector(rows, repo)
    files = tracked_text_files(root)
    if len(files) < MIN_TRACKED_TEXT_FILES and not os.environ.get("VACATED_SELFTEST"):
        print(f"FAIL: only {len(files)} tracked text files; expected at least {MIN_TRACKED_TEXT_FILES}")
        return 1
    failures = reused(root, nums)
    for rel in candidates(root, rows):
        if rel == DATA:
            continue
        try:
            with open(os.path.join(root, rel), encoding="utf-8") as fh:
                text = fh.read()
        except UnicodeDecodeError:
            continue
        for pos, why in scan(text):
            failures.append(f"{rel}:{text.count(chr(10), 0, pos) + 1}: {why}")
    if failures:
        print("FAIL: vacated rule numbers are cited (see .cursor/rules/vacated-numbers.tsv):")
        for f in failures:
            print("  " + f)
        print(f"Fix: shekyl-core's scripts/rules/sweep_rule_citations.py --repo {repo} --write")
        print("  rewrites rule NN, rule #NN, rule-NN, rules NN/MM, rules NN, MM,")
        print("  rules NN and MM, rules NN to MM, a gloss list rules (NN …; MM …),")
        print("  a file stem, a .cursor/rules/NN-… path, and a rule link. A label")
        print("  on a path that already names the successor moves, and that path")
        print("  stays. Anything")
        print("  left is a hand edit to the successor column of")
        print("  .cursor/rules/vacated-numbers.tsv.")
        return 1
    print(f"OK: no citation of the {len(nums)} vacated rule numbers in {len(files)} tracked text files.")
    return 0


def plants(rows: list[dict[str, str]]) -> list[tuple[str, str, str]]:
    """(name, file, content) for every citation form, built from the data."""
    out = []
    for r in rows:
        n, old = r["number"], r["old"]
        out += [
            (f"rule {n}", "doc.md", f"see rule {n} for this\n"),
            (f"Rule {n}'s", "doc.md", f"Rule {n}'s scope\n"),
            (f"rules 05/{n}", "doc.md", f"rules 05/{n} both apply\n"),
            (f"rules 05, {n}", "doc.md", f"rules 05, {n} both apply\n"),
            (f"rules 05 and {n}", "doc.md", f"rules 05 and {n} both apply\n"),
            (f"rules 05 to {n}", "doc.md", f"rules 05 to {n} both apply\n"),
            (f"rule-{n}", "doc.md", f"the rule-{n} floor\n"),
            (f"rule #{n}", "doc.md", f"see rule #{n} for this\n"),
            (f"rules ({n} gloss; 05 other)", "doc.md", f"rules ({n} gloss; 05 other)\n"),
            (f"rule\\n/// {n}", "lib.rs", f"/// this is held by rule\n/// {n}, always\n"),
            (f"stem {old}", "doc.md", f"`{old}.mdc`\n"),
            (f"path .cursor/rules/{n}-x", "doc.md", f"(.cursor/rules/{n}-anything-else.mdc)\n"),
            (f"link [{n}]", "doc.md", f"[`{n}`](.cursor/rules/{old}.mdc)\n"),
            (f"reuse {n}", f".cursor/rules/{n}-reused.mdc", "---\ndescription: x\n---\n"),
        ]
    return out


def selftest(root: str, repo: str) -> int:
    rows = load(root)
    nums = {r["number"] for r in rows}
    scan = detector(rows, repo)
    with open(os.path.join(root, DATA), encoding="utf-8") as fh:
        data = fh.read()
    ok = True
    count = 0
    for name, rel, body in plants(rows):
        count += 1
        hit = bool(reused_name(rel, nums)) or any(True for _ in scan(body))
        if not hit:
            print(f"SELFTEST FAIL: planted {name!r} in {rel} was not detected")
            ok = False
    clean = "rule 05 and rules 15/16; RULE_20 is a record name; 2026-11-27; the maturity rule (60/10)\n"
    if any(True for _ in scan(clean)):
        print("SELFTEST FAIL: the clean text was flagged")
        ok = False
    ren = next(r for r in rows if r["status"] == "renumbered")
    ret = next(r for r in rows if r["status"] == "retired")
    successor_number = ren["successor"].split("-", 1)[0]
    must_flag = {
        "relative link": f"[`{ren['number']}`]({ren['old']}.mdc)\n",
        "relative link with a fragment": f"[`{ren['number']}`]({ren['old']}.mdc#h)\n",
        "stale label on the successor": f"[`{ren['number']}`]({ren['successor']}.mdc)\n",
        "stale label on the successor, with a fragment": f"[`{ren['number']}`]({ren['successor']}.mdc#section)\n",
        "retired relative link": f"[`{ret['number']}`]({ret['old']}.mdc)\n",
    }
    must_pass = {
        "successor link": f"[`{successor_number}`]({ren['successor']}.mdc)\n",
        "successor link with a fragment": f"[`{successor_number}`]({ren['successor']}.mdc#section)\n",
        "number glued to rule": f"rule{ren['number']} is one token\n",
        "one number and a unit": f"rule ({ren['number']} minutes)\n",
        "a count in parentheses": f"Rules ({ren['number']}, plain data)\n",
        "one bare number in a tally": f"rules (**05** live; {ren['number']} at close)\n",
        "a citation and a parenthetical quantity": f"rules 15 ({ren['number']} minutes)\n",
        "a citation and a parenthetical count": f"see rule 15 ({ren['number']} pages)\n",
    }
    for name, body in must_flag.items():
        count += 1
        if not any(True for _ in scan(body)):
            print(f"SELFTEST FAIL: {name} was not detected")
            ok = False
    for name, body in must_pass.items():
        if any(True for _ in scan(body)):
            print(f"SELFTEST FAIL: {name} was flagged")
            ok = False
    print(f"selftest: {count} planted citations detected in-process: {'all' if ok else 'NOT ALL'}")

    # One number vacated in two repositories (ruled 2026-11-30). Each
    # repository's failure names its own successor and not the other's; a
    # repository with no row of its own names every row, each as its
    # repository's. The data must hold such a number, or this case would
    # pass having checked nothing.
    shared = sorted(n for n in nums if len({r["repo"] for r in rows if r["number"] == n}) > 1)
    if not shared:
        print(f"SELFTEST FAIL: {DATA} has no number with two repositories' rows")
        ok = False
    else:
        n = shared[0]
        held = [r for r in rows if r["number"] == n]
        for r in held:
            said = [why for _, why in detector(rows, r["repo"])(f"see rule {n}\n")]
            others = [o["successor"] for o in held if o is not r]
            if not said or r["successor"] not in said[0] or any(f" {o}" in said[0] for o in others):
                print(f"SELFTEST FAIL: in {r['repo']}, rule {n} should go to {r['successor']}: {said}")
                ok = False
        rowless = [x for x in REPOS if x not in {r["repo"] for r in held}]
        if rowless:
            said = [why for _, why in detector(rows, rowless[0])(f"see rule {n}\n")]
            if not said or not all(f"{r['repo']}'s {r['successor']}" in said[0] for r in held):
                print(f"SELFTEST FAIL: in {rowless[0]}, rule {n} should name each repository's successor: {said}")
                ok = False
        print(f"selftest: number {n}, vacated in {', '.join(r['repo'] for r in held)}, names each one's successor: {'yes' if ok else 'NO'}")

    # A second row for one number in one repository is refused; the same
    # number in another repository is not.
    header = "number\told_name\tstatus\trepo\tsuccessor\n"
    for name, extra, want_refused in (
        ("a second row in one repository", "07\t07-x\trenumbered\tcore\t107-x\n07\t07-x\trenumbered\tcore\t107-y\n", True),
        ("one number in two repositories", "07\t07-x\trenumbered\tcore\t107-x\n07\t07-x\trenumbered\tgui\t207-x\n", False),
        ("an unknown repository", "07\t07-x\trenumbered\tnowhere\t107-x\n", True),
    ):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, ".cursor/rules"))
            with open(os.path.join(d, DATA), "w", encoding="utf-8") as fh:
                fh.write(header + extra)
            try:
                load(d)
                refused = False
            except SystemExit:
                refused = True
        if refused != want_refused:
            print(f"SELFTEST FAIL: {name}: {'refused' if refused else 'accepted'}")
            ok = False
    print(f"selftest: the table's key is the number and the repository: {'yes' if ok else 'NO'}")

    def run(tree: dict[str, str], as_repo: str = repo) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["git", "init", "-q", d], check=True)
            for rel, body in {DATA: data, **tree}.items():
                p = os.path.join(d, rel)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(body)
            subprocess.run(["git", "-C", d, "add", "-A"], check=True)
            env = dict(os.environ, VACATED_SELFTEST="1")
            return subprocess.run([sys.executable, __file__, "--root", d, "--repo", as_repo],
                                  capture_output=True, text=True, env=env)

    if run({"doc.md": clean}).returncode != 0:
        print("SELFTEST FAIL: a clean tree was refused end to end")
        ok = False
    first = rows[0]
    for name, tree in (("a citation", {"doc.md": f"see rule {first['number']}\n"}),
                       ("a reused number", {f".cursor/rules/{first['number']}-reused.mdc": "x\n"})):
        if run(tree).returncode == 0:
            print(f"SELFTEST FAIL: {name} passed end to end")
            ok = False
    for n in shared[:1]:
        for r in (r for r in rows if r["number"] == n):
            got = run({"doc.md": f"see rule {n}\n"}, r["repo"])
            if got.returncode == 0 or r["successor"] not in got.stdout:
                print(f"SELFTEST FAIL: end to end in {r['repo']}, rule {n} did not name {r['successor']}")
                ok = False
    print(f"selftest: end to end, clean passes and a planted citation and a reuse fail: {'yes' if ok else 'NO'}")
    return 0 if ok else 1


def reused_name(rel: str, nums: set[str]) -> bool:
    m = re.match(r"\.cursor/rules/(\d+)-", rel)
    return bool(m and m.group(1) in nums)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=".")
    ap.add_argument("--repo", required=True, choices=REPOS,
                    help="the repository this tree is: its own successor is the one a failure names")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    return selftest(a.root, a.repo) if a.selftest else check(a.root, a.repo)


if __name__ == "__main__":
    sys.exit(main())
