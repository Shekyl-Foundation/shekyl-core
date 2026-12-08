#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Every push run on `dev` reaches the dev-red reporter from every job.

`dev` has no merge queue, so the push runs of `build.yml`,
`rust-audit-test.yml`, `benchmarks.yml` and `fuzz-harness.yml` on `dev`
are the first to test what the merges made (06-branching.mdc). A pull
request whose last run predates a workflow merges untested by it: #1399
merged with no fuzz-harness run, and the push run on `dev` that went red
after it reported to no one. Each ends in a job that
calls `report-dev-red.yml`, which opens or threads an issue per red job
and closes a job's issue when it is green again (Brief C, ruled
2026-11-19). That job runs after the jobs it `needs`: a job added to the
workflow and left out of that list could go red on `dev` with no issue.
This holds the list, and the condition, to the file.

What passes, in each of these workflows:

* exactly one job calls `./.github/workflows/report-dev-red.yml`;
* its `needs` is every other job in the file, no more and no fewer;
* its `if` is exactly `CONDITION` below: a push run on `dev`, not
  cancelled as a whole, red or green. A green run is how an issue closes,
  so a condition that runs the reporter only on red leaves every issue
  open; a run superseded by a newer merge is cancelled as a whole and
  reports nothing. An exact match, because a check for the parts would
  pass the same parts joined by `||`.

`gui-drift.yml`, `chain-forge.yml` and `freebsd-nightly.yml` are the
scheduled subjects: the first's nightly holds the GUI wallet's pinned
shekyl-core edges to the wallet's manifest (CHAIN_FORGE.md CF-R26), the
second's forges the small plan at dev's HEAD and holds it to the committed
chain (CHAIN_FORGE.md §9), the third runs the workspace tests on FreeBSD at
dev's HEAD, so their reporters' `if` is exactly `SCHEDULE_CONDITION`, the
same shape on a scheduled run.

Each scheduled subject is a reusable body its caller calls once per
branch (`schedule-<workflow>.yml`, one job per branch, named for it), so
the run is the caller's: its name is the caller's, and it holds every
call's jobs, named `<caller job> / <job>`. A called subject's reporter
passes `subject`, its own workflow's `name:`, which titles the issues as
before (`dev RED: <name> / <job>`), and `caller_job: ${{ inputs.branch }}`,
which keeps its own call's jobs and names them without the prefix. Without
the first every issue would fork under the caller's name; without the
second one call would close or thread the other's issues.

Rule 47: the workflows are named here, so a renamed or deleted one,
or a reporter removed from one of them, fails by name rather than
leaving nothing to grade.
"""

from __future__ import annotations

import os
import sys

import yaml

from check_workflows_parse import StrictLoader

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")
REPORTER = "./.github/workflows/report-dev-red.yml"
CONDITION = "${{ !cancelled() && github.event_name == 'push' && github.ref == 'refs/heads/dev' }}"
# gui-drift.yml's nightly holds the GUI wallet's pin to its manifest
# (CHAIN_FORGE.md CF-R26), and chain-forge.yml's holds the small plan to the
# committed chain (§9), and freebsd-nightly.yml's runs the workspace tests on
# FreeBSD; their reds reach the reporter from the schedule.
SCHEDULE_CONDITION = "${{ !cancelled() && github.event_name == 'schedule' }}"
# Each subject workflow, and the exact condition its reporter runs under.
# What a called subject's reporter passes: its call's own jobs.
CALLER_JOB = "${{ inputs.branch }}"
SUBJECTS = {
    "build.yml": CONDITION,
    "rust-audit-test.yml": CONDITION,
    "benchmarks.yml": CONDITION,
    "fuzz-harness.yml": CONDITION,
    "gui-drift.yml": SCHEDULE_CONDITION,
    "chain-forge.yml": SCHEDULE_CONDITION,
    "freebsd-nightly.yml": SCHEDULE_CONDITION,
}


def problems_in(filename: str, doc: object, condition: str = CONDITION) -> list[str]:
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        return [f"{filename}: no jobs mapping"]
    jobs = doc["jobs"]
    callers = [n for n, j in jobs.items() if isinstance(j, dict) and j.get("uses") == REPORTER]
    if len(callers) != 1:
        return [f"{filename}: {len(callers)} jobs call {REPORTER}, not exactly one"]
    name = callers[0]
    job = jobs[name]
    problems = []
    needs = job.get("needs", [])
    needs = {needs} if isinstance(needs, str) else set(needs)
    others = set(jobs) - {name}
    if missing := sorted(others - needs):
        problems.append(
            f"{filename}: {name} does not need {', '.join(missing)}; "
            "a red there on dev would open no issue"
        )
    if extra := sorted(needs - others):
        problems.append(f"{filename}: {name} needs {', '.join(extra)}, which is not a job here")
    if job.get("if") != condition:
        problems.append(
            f"{filename}: {name}'s `if` is {job.get('if')!r}, not the "
            f"reporting condition {condition!r}"
        )
    trigger = doc.get("on") if isinstance(doc.get("on"), dict) else {}
    if isinstance(trigger.get("workflow_call"), dict):
        given = job.get("with") or {}
        if given.get("subject") != doc.get("name"):
            problems.append(
                f"{filename}: is called, and {name} passes subject {given.get('subject')!r}, not "
                f"this workflow's name {doc.get('name')!r}: its issues would be titled for the caller"
            )
        if given.get("caller_job") != CALLER_JOB:
            problems.append(
                f"{filename}: is called once per branch, and {name} passes caller_job "
                f"{given.get('caller_job')!r}, not {CALLER_JOB!r}: one call would report the other's jobs"
            )
    return problems


def selftest() -> int:
    good = {
        "jobs": {
            "a": {"runs-on": "x"},
            "b": {"needs": "a", "runs-on": "x"},
            "r": {
                "needs": ["a", "b"],
                "if": CONDITION,
                "uses": REPORTER,
            },
        }
    }
    cases = [("a reporter needing every job", good, 0)]

    def variant(edit):
        doc = yaml.safe_load(yaml.safe_dump(good))
        edit(doc["jobs"])
        return doc

    cases += [
        ("a job left out of needs", variant(lambda j: j["r"].__setitem__("needs", ["a"])), 1),
        ("a need that is not a job", variant(lambda j: j["r"].__setitem__("needs", ["a", "b", "c"])), 1),
        ("no reporter", variant(lambda j: j.pop("r")), 1),
        ("two reporters", variant(lambda j: j.__setitem__("s", dict(j["r"]))), 1),
        ("a reporter that reports PR runs too", variant(lambda j: j["r"].__setitem__(
            "if", CONDITION.replace("github.event_name == 'push' && ", ""))), 1),
        ("a reporter that runs only on red, so no issue closes", variant(lambda j: j["r"].__setitem__(
            "if", "${{ failure() && github.event_name == 'push' && github.ref == 'refs/heads/dev' }}")), 1),
        ("a reporter that runs when the run was superseded", variant(lambda j: j["r"].__setitem__(
            "if", CONDITION.replace("!cancelled()", "always()"))), 1),
        ("the same parts joined by ||", variant(lambda j: j["r"].__setitem__(
            "if", CONDITION.replace("github.event_name == 'push' &&", "github.event_name == 'push' ||"))), 1),
        ("no condition", variant(lambda j: j["r"].pop("if")), 1),
    ]
    bad = []
    scheduled = variant(lambda j: j["r"].__setitem__("if", SCHEDULE_CONDITION))

    def called(subject="w", caller_job=CALLER_JOB):
        doc = yaml.safe_load(yaml.safe_dump(scheduled))
        doc["name"] = "w"
        doc["on"] = {"workflow_call": {"inputs": {"branch": {"type": "string"}}}}
        doc["jobs"]["r"]["with"] = {k: v for k, v in (("subject", subject), ("caller_job", caller_job))
                                    if v is not None}
        return doc

    for label, doc, want in (
        ("a called subject's reporter naming its workflow and its call", called(), 0),
        ("a called subject's reporter with no subject", called(subject=None), 1),
        ("a called subject's reporter naming another workflow", called(subject="schedule-w"), 1),
        ("a called subject's reporter reading every call's jobs", called(caller_job=None), 1),
        ("a called subject's reporter on another input", called(caller_job="${{ inputs.ref }}"), 1),
    ):
        got = len(problems_in("fixture.yml", doc, SCHEDULE_CONDITION))
        if got != want:
            bad.append(f"{label}: {got} problem(s), expected {want}")
    for label, doc, condition, want in (
        ("a scheduled subject's reporter on the schedule condition", scheduled,
         SCHEDULE_CONDITION, 0),
        ("a scheduled subject's reporter on the push condition", good, SCHEDULE_CONDITION, 1),
        ("a push subject's reporter on the schedule condition", scheduled, CONDITION, 1),
    ):
        got = len(problems_in("fixture.yml", doc, condition))
        if got != want:
            bad.append(f"{label}: {got} problem(s), expected {want}")
    for label, doc, want in cases:
        got = len(problems_in("fixture.yml", doc))
        if got != want:
            bad.append(f"{label}: {got} problem(s), expected {want}")
    if bad:
        for b in bad:
            print(f"SELFTEST FAIL: {b}")
        return 1
    print(
        "SELFTEST PASS: a reporter needing every job passes; a missing or extra "
        "need, no reporter, two reporters, and any condition but the reporting "
        "one (PR runs, red only, superseded runs, joined by ||, absent) each fail; a "
        "scheduled subject takes the schedule condition and no other; a called subject's "
        "reporter names its own workflow and reads its own call's jobs"
    )
    return 0


def main(argv: list[str]) -> int:
    if argv == ["--selftest"]:
        return selftest()
    if argv:
        print("usage: check_dev_red_reporter.py [--selftest]", file=sys.stderr)
        return 2
    problems = []
    for filename, condition in SUBJECTS.items():
        path = os.path.join(WORKFLOWS, filename)
        try:
            with open(path, encoding="utf-8") as f:
                doc = yaml.load(f, Loader=StrictLoader)
        except (OSError, yaml.YAMLError) as e:
            problems.append(f"{filename}: cannot read it: {e}")
            continue
        problems += problems_in(filename, doc, condition)
    if problems:
        for p in problems:
            print(f"FAIL: {p}")
        return 1
    print(
        f"dev-red reporter: {', '.join(SUBJECTS)} each end in one reporter "
        "that needs every other job and runs on every push run on dev, red or "
        "green (gui-drift.yml, chain-forge.yml, freebsd-nightly.yml: on their "
        "scheduled runs)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
