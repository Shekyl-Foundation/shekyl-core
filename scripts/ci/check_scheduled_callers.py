#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Each scheduled workflow runs each branch under that branch's own file.

A scheduled workflow runs from the default branch only. A workflow that
schedules itself and tests `main` and `dev` runs `main`'s copy of itself
over `dev`'s tree, so a lane changed on `dev` runs under `main`'s steps
until the next release (#1523: the nightly's bench legs installed `main`'s
runner pin against `dev`'s lock), and a lane added on `dev` never runs on
a schedule. So the schedule lives in a caller of its own
(`schedule-<body>.yml`), and the workflow it runs is a reusable body. The caller declares the crons and nothing else, and calls the body
once per branch at that branch's own ref:

    jobs:
      dev:
        name: dev
        permissions: {...}
        uses: Shekyl-Foundation/shekyl-core/.github/workflows/<body>.yml@dev
        with:
          branch: dev
          cadence: daily
        secrets: inherit

so `dev`'s legs run under `dev`'s file, in the same run as `main`'s and
with the same event. This gate holds each pair to that shape:

  - the caller is triggered by `schedule` alone, and each of its jobs calls
    a body of this repository at a literal ref;
  - each calling job is named for its ref, and passes that ref as
    `branch`: the body's jobs are named `<caller job> / <job>` in the run,
    and the reporters (nightly_red.py, failed_tests.py, report-dev-red.yml)
    read one call's jobs by that prefix;
  - it passes exactly the body's inputs, `branch` and `cadence`, and
    `secrets: inherit`;
  - it grants every permission any job of the body asks for: the calling
    job's permissions are the ceiling of everything the body runs, and a
    body job asking for more fails at startup, with no job and so no
    report;
  - `cadence` is a value the caller can pass for each cron it declares
    (every cron named in the expression when there are several). Every
    value a body compares `inputs.cadence` with is one the call that runs
    that body passes. The check is per call, against the body that call's
    ref selects: a value one call passes does not cover a call that does
    not. A call may pass a value the body does not yet compare (the caller
    learns a run before a job keys on it). A job keyed on a value its call
    never passes never runs and reports nothing (the #1518 shape, one hop
    later);
  - each named body (`CALLED_AT`) is called at exactly those refs. A
    missing ref never runs; an extra ref runs a branch the schedule did
    not name; a body a caller calls that is not named is a missing
    subject (rule 47);
  - the body declares no `schedule` (a cron there runs `main`'s copy over
    both branches again), and each body has one caller;
  - every checkout of this repository in a body that can run in a call
    names its ref: inside a call `github.sha` is the caller's commit,
    `main`'s head, so a checkout without a ref tests `main` under `dev`'s
    file. A ref passes when it reads the call (`inputs.branch`,
    `job.workflow_sha`), a matrix the call sets, or an earlier job's
    output;
  - a body called more than once keys its concurrency group on the call
    (`inputs.branch`): the calls share the run's id and `github.ref`;
  - no other workflow schedules itself. A `schedule` belongs to a caller,
    unless the workflow is named in `SELF_SCHEDULED` with the reason its own
    schedule is right. The upstream watch scheduled itself three days after
    #1523 moved every other cron into a caller, and nothing refused it: on a
    default branch that did not yet carry it, it never ran. A named workflow
    that no longer schedules itself, or is gone, leaves the list (rule 47).

The pairs are held in this tree and in `origin/main`'s, which is where the
schedule runs: a caller on `main` that calls `@dev` is held to this tree's
body, and one that calls `@main` to `main`'s, cadence included. `main`
with no caller yet is said and passes; `main` that cannot be read fails
(CI fetches it first). `main` is not required to already call a ref this
tree has added: that call starts at the promotion that carries the caller.
A call `main` does make is held in full, so a dev body that keys on a
cadence `main`'s live `@dev` call does not pass fails here rather than
skipping until that promotion. Adding a cadence is the other direction
and stays green: the caller learns the new value first (a call may pass
what the body does not yet compare), the promotion carries that caller,
and a later change keys a job on the value the live caller can already
pass.

Rule 47: the bodies and the refs they are called at are named
(`CALLED_AT`), and so are the workflows that keep their own schedule
(`SELF_SCHEDULED`). A tree in which one is called at none of its refs, a tree
whose caller calls a body that is not named, or a tree with no pair at
all, fails.

    check_scheduled_callers.py              the check
    check_scheduled_callers.py --selftest
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_workflows_parse import StrictLoader, is_workflow_file  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
WORKFLOWS = ".github/workflows"
MAIN = "origin/main"
REPOSITORY = "Shekyl-Foundation/shekyl-core"
USES = re.compile(r"^" + re.escape(REPOSITORY) + r"/\.github/workflows/([A-Za-z0-9._-]+\.ya?ml)@([A-Za-z0-9._/-]+)$")
# What a body takes from its caller, and no more.
INPUTS = ("branch", "cadence")
# Each body the schedule runs, and the refs that run calls it at. The set
# is exact: a missing ref never runs, an extra ref runs a branch this
# schedule did not name. Five run on main and dev; fuzz and FreeBSD run on
# dev, which is the tree they test; the upstream watch runs on dev, where
# pins move and reviews are recorded.
CALLED_AT = {
    "nightly.yml": frozenset({"main", "dev"}),
    "nightly-live-daemon-slow.yml": frozenset({"main", "dev"}),
    "gui-drift.yml": frozenset({"main", "dev"}),
    "randomx-v2-differential.yml": frozenset({"main", "dev"}),
    "randomx-v2-adversarial-ratio.yml": frozenset({"main", "dev"}),
    "fuzz-nightly.yml": frozenset({"dev"}),
    "freebsd-nightly.yml": frozenset({"dev"}),
    "upstream-watch.yml": frozenset({"dev"}),
}
# The workflows that schedule themselves, each with the reason its own
# schedule is right. Each checks out with no ref, so its schedule runs
# main's copy of it over main's tree: the file and the tree it tests are the
# same commit, which is the crossover #1523 removed, absent. Any other
# workflow with a `schedule` is refused: its cron belongs in a caller.
SELF_SCHEDULED = {
    "codeql.yml": "the weekly run analyses the default branch's whole tree, under that branch's "
                  "own file; dev is analysed on each push (ruled 2026-11-16)",
    "depends.yml": "the daily run cross-compiles the default branch under that branch's own "
                   "file; pull requests run the legs their change selects",
    "weekly-os.yml": "the weekly Arch Linux and MSYS2 canary builds the default branch under that "
                     "branch's own file; it is no merge gate",
}
LEVELS = {"none": 0, "read": 1, "write": 2}
_CADENCE_COMPARISON = re.compile(
    r"inputs\.cadence\s*[=!]=\s*'([^']*)'|'([^']*)'\s*[=!]=\s*inputs\.cadence"
)
_CRON_IN_EXPR = re.compile(r"github\.event\.schedule\s*==\s*'([^']*)'")
_PASSED_VALUE = re.compile(r"&&\s*'([^']*)'")
# A ref that reads the call, or a commit an earlier job of the call chose.
_CALL_AWARE = ("inputs.branch", "job.workflow_sha", "needs.")


def load(text: str) -> object:
    return yaml.load(text, Loader=StrictLoader)


def local_tree(root: str = ROOT) -> dict[str, str]:
    """This tree's workflow files, by name."""
    folder = os.path.join(root, WORKFLOWS)
    out = {}
    for name in sorted(os.listdir(folder)):
        path = os.path.join(folder, name)
        if is_workflow_file(name) and os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                out[name] = f.read()
    return out


def git_tree(ref: str, root: str = ROOT) -> dict[str, str] | None:
    """`ref`'s workflow files, by name; None when `ref` cannot be read."""
    def git(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, check=False)

    listed = git("ls-tree", "--name-only", f"{ref}:{WORKFLOWS}")
    if listed.returncode != 0:
        return None
    out = {}
    for name in listed.stdout.split():
        if is_workflow_file(name):
            shown = git("show", f"{ref}:{WORKFLOWS}/{name}")
            if shown.returncode != 0:
                return None
            out[name] = shown.stdout
    return out


def triggers(doc: object) -> dict:
    on = doc.get("on") if isinstance(doc, dict) else None
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {e: None for e in on}
    return on if isinstance(on, dict) else {}


def crons(doc: object) -> list[str]:
    schedule = triggers(doc).get("schedule")
    if not isinstance(schedule, list):
        return []
    return [e["cron"] for e in schedule if isinstance(e, dict) and isinstance(e.get("cron"), str)]


def call_inputs(doc: object) -> dict | None:
    """The body's `workflow_call` inputs, or None when it is not a body."""
    call = triggers(doc).get("workflow_call")
    if not isinstance(call, dict) or not isinstance(call.get("inputs"), dict):
        return None
    inputs = call["inputs"]
    return inputs if "branch" in inputs else None


def calls(doc: object) -> list[tuple[str, dict, str, str]]:
    """Each job that calls a body of this repository at a ref:
    (job id, job, body file, ref)."""
    out = []
    jobs = doc.get("jobs") if isinstance(doc, dict) else None
    for job_id, job in (jobs or {}).items():
        m = USES.match(str(job.get("uses", ""))) if isinstance(job, dict) else None
        if m:
            out.append((job_id, job, m.group(1), m.group(2)))
    return out


def permissions_needed(doc: dict) -> dict[str, str] | str:
    """The union of every permission the body or any job of it asks for;
    a string when one is written as a shorthand this gate does not grade."""
    need: dict[str, str] = {}
    sources = [doc.get("permissions")] + [
        job.get("permissions") for job in (doc.get("jobs") or {}).values() if isinstance(job, dict)
    ]
    for granted in sources:
        if granted is None:
            continue
        if not isinstance(granted, dict):
            return f"permissions written as {granted!r}"
        for scope, level in granted.items():
            if LEVELS.get(level, -1) > LEVELS.get(need.get(scope, "none"), 0):
                need[scope] = level
    return need


def _expressions(node: object, under_if: bool = False):
    if isinstance(node, str):
        if under_if or "${{" in node:
            yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _expressions(value, under_if=(key == "if"))
    elif isinstance(node, list):
        for item in node:
            yield from _expressions(item)


def cadence_comparisons(doc: dict) -> set[str]:
    """Every value an expression of the body compares `inputs.cadence` with."""
    texts = list(_expressions(doc))
    concurrency = doc.get("concurrency")
    if isinstance(concurrency, dict) and isinstance(concurrency.get("group"), str):
        texts.append(concurrency["group"])
    return {a or b for text in texts for a, b in _CADENCE_COMPARISON.findall(text)}


def passed_cadences(value: object) -> set[str]:
    """The values a caller's `cadence` can take: a literal, or each quoted
    result of its expression."""
    if not isinstance(value, str):
        return set()
    if "${{" not in value:
        return {value}
    return {v for v in _PASSED_VALUE.findall(value) if v}


def _never_called(job: dict) -> bool:
    """A job whose condition refuses the event every call carries."""
    cond = str(job.get("if", "")).strip()
    if cond.startswith("${{") and cond.endswith("}}"):
        cond = cond[3:-2].strip()
    return any(
        cond == lead or cond.startswith(f"{lead} &&")
        for lead in ("github.event_name != 'schedule'", "github.event_name == 'pull_request'")
    )


def checkout_problems(body: str, doc: dict) -> list[str]:
    problems = []
    for job_id, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict) or "uses" in job or _never_called(job):
            continue
        matrix = str((job.get("strategy") or {}).get("matrix", ""))
        for step in job.get("steps") or []:
            if not isinstance(step, dict) or "actions/checkout" not in str(step.get("uses", "")):
                continue
            given = step.get("with") or {}
            if given.get("repository") not in (None, "${{ github.repository }}"):
                continue
            ref = str(given.get("ref", "")) if given.get("ref") is not None else ""
            aware = any(t in ref for t in _CALL_AWARE) or (
                re.search(r"matrix\.(sha|branch)", ref) and "inputs.branch" in matrix
            )
            if not aware:
                problems.append(
                    f"{body}: `{job_id}` checks out {f'`{ref}`' if ref else 'with no ref'}: inside a call "
                    "`github.sha` is the caller's (main's head), so this tests main under the called "
                    "branch's file; name the call's own commit (`job.workflow_sha`)"
                )
    return problems


def body_problems(body: str, doc: object, calls_of_it: int) -> list[str]:
    """What a body must hold whoever calls it."""
    if not isinstance(doc, dict):
        return [f"{body}: not a mapping"]
    problems = []
    inputs = call_inputs(doc) or {}
    if sorted(inputs) != sorted(INPUTS):
        problems.append(f"{body}: its workflow_call inputs are {sorted(inputs)}, not {list(INPUTS)}")
    for name in INPUTS:
        spec = inputs.get(name)
        if isinstance(spec, dict) and (spec.get("required") is not True or spec.get("type") != "string"):
            problems.append(f"{body}: input `{name}` must be a required string")
    if crons(doc):
        problems.append(f"{body}: declares the cron(s) {crons(doc)}: a schedule here runs main's copy "
                        "over every branch; the crons are its caller's")
    problems += checkout_problems(body, doc)
    group = doc.get("concurrency", {}).get("group") if isinstance(doc.get("concurrency"), dict) else None
    if calls_of_it > 1 and isinstance(group, str) and "inputs.branch" not in group:
        problems.append(f"{body}: is called {calls_of_it} times a run and its concurrency group does not "
                        "read `inputs.branch`: the calls share the run's id and `github.ref`, so one waits "
                        "on the other")
    return problems


def pair_problems(caller: str, job_id: str, job: dict, body: str, ref: str, doc: object) -> list[str]:
    """One calling job against the body it calls."""
    where = f"{caller}: `{job_id}`"
    if not isinstance(doc, dict) or call_inputs(doc) is None:
        return [f"{where} calls {body}@{ref}, which is not a body (no workflow_call input `branch`)"]
    problems = []
    given = job.get("with") or {}
    if job_id != ref or job.get("name") != ref or given.get("branch") != ref:
        problems.append(f"{where} calls {body}@{ref}: its id, its `name` and its `branch` must each be "
                        f"`{ref}` (they are `{job_id}`, {job.get('name')!r}, {given.get('branch')!r}): "
                        "the reporters read a call's jobs by the name, and the call tests the branch "
                        "whose file it runs")
    if sorted(given) != sorted(INPUTS):
        problems.append(f"{where} passes {sorted(given)}, not exactly {list(INPUTS)}")
    if job.get("secrets") != "inherit":
        problems.append(f"{where} does not pass `secrets: inherit`")
    need = permissions_needed(doc)
    granted = job.get("permissions")
    if isinstance(need, str):
        problems.append(f"{body}: {need}; write each scope out")
    elif not isinstance(granted, dict):
        problems.append(f"{where} grants no permissions mapping; {body} needs {need}")
    else:
        short = {s: lvl for s, lvl in need.items() if LEVELS.get(granted.get(s, "none"), -1) < LEVELS[lvl]}
        if short:
            problems.append(f"{where} grants less than {body} asks for ({short}): the calling job is the "
                            "ceiling, and a body job asking for more fails before it starts, reporting nothing")
    return problems


def caller_problems(caller: str, doc: object) -> list[str]:
    """A caller's own shape: the schedule alone, and a cadence for each cron."""
    problems = []
    on = triggers(doc)
    if set(on) != {"schedule"} or not crons(doc):
        problems.append(f"{caller}: calls a body at a ref, so it is a scheduled caller, and its triggers "
                        f"are {sorted(on)}, not `schedule` alone with its crons")
    declared = crons(doc)
    for job_id, job, body, ref in calls(doc):
        cadence = (job.get("with") or {}).get("cadence")
        if not passed_cadences(cadence):
            problems.append(f"{caller}: `{job_id}` passes no cadence a body can compare")
        if len(declared) > 1:
            named = set(_CRON_IN_EXPR.findall(str(cadence)))
            if named != set(declared):
                problems.append(f"{caller}: `{job_id}`'s cadence names the crons {sorted(named)}, not every "
                                f"one it declares {sorted(declared)}: a cron it does not name passes no run")
    jobs = doc.get("jobs") if isinstance(doc, dict) else {}
    if isinstance(jobs, dict) and len(calls(doc)) != len(jobs):
        problems.append(f"{caller}: has a job that calls no body; a scheduled caller only calls")
    return problems


def cadence_gaps(where: str, body: str, doc: object, passed: set[str]) -> list[str]:
    """Cadences `doc` compares that this call does not pass.

    One call, one body: the body is the one that call's ref selects, and
    `passed` is only what that call can send. A value some other call
    passes does not count.
    """
    if not isinstance(doc, dict):
        return []
    missing = cadence_comparisons(doc) - passed
    have = sorted(passed)
    return [
        f"{where}: {body} compares `inputs.cadence` with `{value}`, which this call does not pass "
        f"({have}): a job keyed on it never runs on this call's schedule"
        for value in sorted(missing)
    ]


def ref_gaps(called: dict[str, set[str]], called_at: dict[str, frozenset[str]]) -> list[str]:
    """Refs each named body was called at, against the refs the schedule names.

    `called` is this tree. `origin/main` is not held to this set: a ref this
    tree has added is not called from `main` until the promotion that
    carries the caller, and requiring it already would fail that addition.
    """
    if not called_at:
        return ["no scheduled body is named: nothing was held (rule 47)"]
    problems = []
    for body, refs in called_at.items():
        got = called.get(body, set())
        if got != set(refs):
            shown = sorted(got) if got else "no ref"
            problems.append(
                f"{body}: called at {shown}, not {sorted(refs)}: the schedule runs each of these "
                "branches under that branch's file, and no other"
            )
    for body in sorted(set(called) - set(called_at)):
        problems.append(
            f"{body}: a scheduled caller calls it at {sorted(called[body])}, and it is not a named "
            "body: name the refs the schedule calls it at (rule 47)"
        )
    return problems


def self_schedule_problems(docs: dict[str, object], named: dict[str, str]) -> list[str]:
    """A workflow that schedules itself and is not a caller, unless it is
    named; and a named one that no longer schedules itself, or is gone."""
    problems = []
    for name, doc in sorted(docs.items()):
        if not crons(doc) or calls(doc) or name in named:
            continue
        problems.append(
            f"{name}: schedules itself ({crons(doc)}) and is not a caller: a schedule runs the default "
            f"branch's copy of a workflow over the default branch's tree. Move the cron into "
            f"schedule-{name}, calling this file at each branch it reads, or name it in SELF_SCHEDULED "
            "with the reason its own schedule is right"
        )
    for name in sorted(named):
        if name not in docs:
            problems.append(f"{name}: named in SELF_SCHEDULED, and no such workflow exists: drop it (rule 47)")
        elif not crons(docs[name]) or calls(docs[name]):
            problems.append(f"{name}: named in SELF_SCHEDULED, and it does not schedule itself: drop it "
                            "(rule 47)")
    return problems


def check_trees(
    here: dict[str, str],
    main: dict[str, str] | None,
    called_at: dict[str, frozenset[str]] | None = None,
    self_scheduled: dict[str, str] | None = None,
) -> tuple[list[str], list[str]]:
    """Problems, and the lines naming what was held.

    `called_at` defaults to `CALLED_AT`, and `self_scheduled` to
    `SELF_SCHEDULED`. A selftest passes the contract of the tree it planted.
    """
    called_at = CALLED_AT if called_at is None else called_at
    self_scheduled = SELF_SCHEDULED if self_scheduled is None else self_scheduled
    problems: list[str] = []
    said: list[str] = []
    docs = {}
    for name, text in here.items():
        try:
            docs[name] = load(text)
        except yaml.YAMLError as exc:
            problems.append(f"{name}: does not parse: {exc}")
    main_docs = {}
    for name, text in (main or {}).items():
        try:
            main_docs[name] = load(text)
        except yaml.YAMLError as exc:
            problems.append(f"{MAIN}:{name}: does not parse: {exc}")

    def pairs(tree: dict[str, object]):
        for caller, doc in tree.items():
            for job_id, job, body, ref in calls(doc):
                yield caller, doc, job_id, job, body, ref

    def hold(caller: str, job_id: str, job: dict, body: str, ref: str, doc: object) -> list[str]:
        """One call against the body its ref selects: shape, then cadence."""
        where = f"{caller}: `{job_id}`"
        found = pair_problems(caller, job_id, job, body, ref, doc)
        passed = passed_cadences((job.get("with") or {}).get("cadence"))
        return found + cadence_gaps(where, body, doc, passed)

    # This tree: every pair, each body as this tree has it (at the
    # promotion that carries these callers to main, main's body is this one).
    callers_of: dict[str, set[str]] = {}
    calls_of: dict[str, int] = {}
    called: dict[str, set[str]] = {}
    held = 0
    for caller, doc, job_id, job, body, ref in pairs(docs):
        callers_of.setdefault(body, set()).add(caller)
        calls_of[body] = calls_of.get(body, 0) + 1
        called.setdefault(body, set()).add(ref)
        problems += hold(caller, job_id, job, body, ref, docs.get(body))
        held += 1
    for caller in sorted({c for c, *_ in pairs(docs)}):
        problems += caller_problems(caller, docs[caller])
    for body, callers in sorted(callers_of.items()):
        if len(callers) > 1:
            problems.append(f"{body}: called by {sorted(callers)}; one caller per body")
        if body in docs:
            problems += body_problems(body, docs[body], calls_of[body])
    problems += ref_gaps(called, called_at)
    problems += self_schedule_problems(docs, self_scheduled)
    if not held:
        problems.append("no scheduled caller calls a body in this tree: nothing was held (rule 47)")
    said.append(f"this tree: {held} calls from {len({c for c, *_ in pairs(docs)})} callers into "
                f"{len(callers_of)} bodies, and {len(self_scheduled)} named workflows schedule themselves")

    # origin/main, where the schedule runs: `@main` is main's body, `@dev`
    # this tree's. Each call is held to that body, cadence included.
    if main is None:
        problems.append(f"{MAIN} cannot be read, so the callers the schedule runs were not held "
                        "(CI fetches it before this gate; a clone has it after `git fetch`)")
    else:
        main_held = 0
        for caller, doc, job_id, job, body, ref in pairs(main_docs):
            source = main_docs if ref == "main" else docs
            problems += [f"{MAIN}:{p}" for p in hold(caller, job_id, job, body, ref, source.get(body))]
            main_held += 1
        if main_held:
            said.append(f"{MAIN}: {main_held} calls held, `@main` to main's bodies and `@dev` to this tree's")
        else:
            said.append(f"{MAIN}: read, and it has no scheduled caller yet (its workflows still schedule "
                        "themselves until the promotion that carries the callers)")
    return problems, said


# --- selftest --------------------------------------------------------------

_BODY = """\
name: body
on:
  workflow_call:
    inputs:
      branch: {type: string, required: true}
      cadence: {type: string, required: true}
  workflow_dispatch:
concurrency:
  group: body-${{ github.run_id }}-${{ inputs.branch }}
permissions:
  contents: read
jobs:
  lane:
    if: github.event_name != 'schedule' || inputs.cadence == 'daily'
    runs-on: ubuntu-latest
    strategy:
      matrix:
        branch: ${{ fromJSON(inputs.branch && format('[{0}]', toJSON(inputs.branch)) || '["main","dev"]') }}
    steps:
      - uses: actions/checkout@v5
        with:
          ref: ${{ matrix.sha || matrix.branch }}
  pr-only:
    if: github.event_name != 'schedule'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
  report:
    permissions:
      issues: write
      contents: read
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          ref: ${{ inputs.branch && job.workflow_sha || '' }}
"""

# The cadence a planted caller passes: daily for the first cron, weekly for the second.
_PLANTED_CADENCE = (
    "${{ github.event.schedule == '1 2 * * *' && 'daily' "
    "|| github.event.schedule == '3 4 * * 0' && 'weekly' || '' }}"
)


def _caller(*refs: str, cadence: str = _PLANTED_CADENCE) -> str:
    """A schedule-only caller. One job per ref, each calling `body.yml` at that ref."""
    jobs = []
    for ref in refs:
        jobs.append(
            f"  {ref}:\n"
            f"    name: {ref}\n"
            f"    permissions:\n"
            f"      contents: read\n"
            f"      issues: write\n"
            f"    uses: Shekyl-Foundation/shekyl-core/.github/workflows/body.yml@{ref}\n"
            f"    with:\n"
            f"      branch: {ref}\n"
            f"      cadence: {cadence}\n"
            f"    secrets: inherit"
        )
    return (
        "name: schedule body\n"
        "on:\n"
        "  schedule:\n"
        '    - cron: "1 2 * * *"\n'
        '    - cron: "3 4 * * 0"\n'
        "permissions: {}\n"
        "jobs:\n"
        + "\n".join(jobs)
        + "\n"
    )


_CALLER = _caller("main", "dev")

# A workflow that schedules itself and calls nothing: the upstream watch's shape before its caller.
_SELF_SCHEDULING = """\
name: watch
on:
  schedule:
    - cron: "41 4 * * 1"
  workflow_dispatch:
permissions:
  contents: read
jobs:
  watch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
"""


# The planted body's contract: called at main and dev, unless a case says otherwise.
_BOTH = {"body.yml": frozenset({"main", "dev"})}
_DEV_ONLY = {"body.yml": frozenset({"dev"})}


def selftest() -> int:
    bad = []

    def run(
        label: str,
        here: dict[str, str],
        main: dict[str, str] | None,
        want: bool,
        says: str = "",
        called_at: dict[str, frozenset[str]] | None = None,
        self_scheduled: dict[str, str] | None = None,
    ):
        got, _ = check_trees(here, main, _BOTH if called_at is None else called_at,
                             {} if self_scheduled is None else self_scheduled)
        if bool(got) != want or (says and not any(says in p for p in got)):
            bad.append(f"{label}: want problem={want}{f' naming {says!r}' if says else ''}, got {got}")
        else:
            print(f"selftest ok: {label}")

    good = {"body.yml": _BODY, "schedule-body.yml": _CALLER}
    run("a caller calling each branch's own file holds, main read with no caller", good, {}, False)
    run("the same caller on main holds", good, {"schedule-body.yml": _CALLER, "body.yml": _BODY}, False)
    run("main that cannot be read fails", good, None, True, "cannot be read")
    run("no caller at all fails (rule 47)", {"body.yml": _BODY}, {}, True, "called at no ref")

    def edit(old: str, new: str, file: str = "schedule-body.yml", count: int = 1) -> dict[str, str]:
        tree = dict(good)
        assert tree[file].count(old) >= 1, old
        tree[file] = tree[file].replace(old, new, count)
        return tree

    run("dev's legs under main's file (the crossover) fail",
        edit("body.yml@dev", "body.yml@main"), {}, True, "must each be")
    run("a job named for another branch fails", edit("    name: dev\n", "    name: nightly\n"), {}, True,
        "must each be")
    run("a call passing another branch than its ref fails", edit("      branch: dev\n", "      branch: main\n"),
        {}, True, "must each be")
    run("a call without secrets: inherit fails", edit("    secrets: inherit\n", "", count=1), {}, True,
        "secrets: inherit")
    run("a call granting less than the body asks fails",
        edit("      issues: write\n", "      issues: read\n"), {}, True, "grants less")
    run("a call passing no cadence fails", edit("      cadence: ${{", "      x: ${{"), {}, True, "not exactly")
    run("a cron the cadence does not name fails",
        edit("    - cron: \"3 4 * * 0\"\n", "    - cron: \"3 4 * * 0\"\n    - cron: \"5 6 * * *\"\n"), {}, True,
        "not every one")
    run("a caller with another trigger fails", edit("on:\n  schedule:\n", "on:\n  workflow_dispatch:\n  schedule:\n"),
        {}, True, "not `schedule` alone")
    run("a body keyed on a cadence no call passes fails",
        edit("inputs.cadence == 'daily'", "inputs.cadence == 'nightly'", "body.yml"), {}, True,
        "this call does not pass")
    run("a body that still declares a cron fails",
        edit("  workflow_dispatch:\n", "  workflow_dispatch:\n  schedule:\n    - cron: \"1 2 * * *\"\n", "body.yml"),
        {}, True, "declares the cron")
    run("a body checkout with no ref, in a job a call runs, fails",
        edit("          ref: ${{ inputs.branch && job.workflow_sha || '' }}\n", "", "body.yml"), {}, True,
        "with no ref")
    run("a body checkout on a matrix the call does not set fails",
        edit("branch: ${{ fromJSON(inputs.branch && format('[{0}]', toJSON(inputs.branch)) || '[\"main\",\"dev\"]') }}",
             "branch: [main, dev]", "body.yml"),
        {}, True, "checks out")
    run("a body called twice on a shared concurrency group fails",
        edit("-${{ inputs.branch }}", "", "body.yml"), {}, True, "concurrency group")
    run("a body with an input past branch and cadence fails",
        edit("      cadence: {type: string, required: true}\n",
             "      cadence: {type: string, required: true}\n      extra: {type: string}\n", "body.yml"),
        {}, True, "inputs are")
    two = dict(good, **{"schedule-other.yml": _CALLER})
    run("two callers of one body fail", two, {}, True, "one caller per body")
    main_bad = {"schedule-body.yml": _CALLER.replace("body.yml@dev", "body.yml@main"), "body.yml": _BODY}
    run("main's caller running dev under main's file fails", good, main_bad, True, f"{MAIN}:")
    main_dev_body = {"schedule-body.yml": _CALLER, "body.yml": _BODY}
    dev_short = edit("      contents: read\n    runs-on", "      contents: read\n      actions: write\n    runs-on",
                     "body.yml")
    run("main's @dev call is held to this tree's body (a permission dev's body added)",
        {**dev_short, "schedule-body.yml": _CALLER.replace("      issues: write\n", "      issues: write\n      actions: write\n")},
        main_dev_body, True, f"{MAIN}:schedule-body.yml")

    only_main = {"body.yml": _BODY, "schedule-body.yml": _caller("main")}
    run("a caller that omits a ref the body is called at fails", only_main, {}, True, "called at ['main']")
    run("a caller that adds a ref the body is not called at fails", good, {}, True,
        "called at ['dev', 'main']", _DEV_ONLY)
    only_dev = {"body.yml": _BODY, "schedule-body.yml": _caller("dev")}
    run("a body called only at dev holds when that is its set", only_dev, {}, False, called_at=_DEV_ONLY)
    run("a caller of a body that is not named fails", edit("body.yml@dev", "other.yml@dev"), {}, True,
        "not a named body")
    run("one call passing a cadence does not cover the call that does not",
        edit("&& 'daily'", "&& 'weekly'", count=1), {}, True,
        "schedule-body.yml: `main`: body.yml compares `inputs.cadence` with `daily`")
    renamed = edit("inputs.cadence == 'daily'", "inputs.cadence == 'nightly'", "body.yml")
    renamed["schedule-body.yml"] = renamed["schedule-body.yml"].replace("&& 'daily'", "&& 'nightly'")
    run("main's live @dev call passing a cadence the dev body does not compare fails",
        renamed, {"schedule-body.yml": _CALLER, "body.yml": _BODY}, True,
        f"{MAIN}:schedule-body.yml: `dev`: body.yml compares `inputs.cadence` with `nightly`")
    planted = dict(good, **{"watch.yml": _SELF_SCHEDULING})
    run("a workflow that schedules itself and is not a caller fails", planted, {}, True,
        "watch.yml: schedules itself")
    run("the same workflow, named with its reason, holds", planted, {}, False,
        self_scheduled={"watch.yml": "planted"})
    run("a named workflow that no longer schedules itself fails",
        dict(good, **{"watch.yml": _SELF_SCHEDULING.replace('  schedule:\n    - cron: "41 4 * * 1"\n', "")}),
        {}, True, "does not schedule itself", self_scheduled={"watch.yml": "planted"})
    run("a named workflow that is gone fails", good, {}, True, "no such workflow exists",
        self_scheduled={"watch.yml": "planted"})
    if bad:
        for b in bad:
            print(f"SELFTEST FAIL: {b}")
        return 1
    print("SELFTEST PASS: a caller calling each branch's own file holds, here and on main, and a "
          "dev-only body called only at dev holds; main unread, no caller, the crossover, a job named or "
          "passing another branch, no secrets, short permissions, no cadence, an unnamed cron, another "
          "trigger, a cadence one call does not pass, a cron left in a body, a checkout of the caller's "
          "commit, a shared concurrency group, an extra input, two callers, a missing ref, an extra ref, "
          "an unnamed body, main's live @dev call against a dev body keyed on a cadence that call "
          "does not pass, a workflow scheduling itself unnamed, and a named one that no longer schedules "
          "itself or is gone each fail; a named one holds")
    return 0


def main(argv: list[str]) -> int:
    if argv == ["--selftest"]:
        return selftest()
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    problems, said = check_trees(local_tree(), git_tree(MAIN))
    for p in problems:
        print(f"FAIL: {p}")
    if problems:
        return 1
    print("scheduled callers: each named body is called at its refs, under that ref's file; " + "; ".join(said))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
