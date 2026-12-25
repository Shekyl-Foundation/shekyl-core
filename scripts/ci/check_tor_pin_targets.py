#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Every target the release builds has exactly one Tor disposition, and the
records that restate the pin agree with it (`TOR_BUNDLE_DISTRIBUTION.md` TB-4,
TB-9).

# Why this gate exists

`config/tor_pins.json` is compiled into the binary by
`rust/shekyl-tor-control-client/build.rs`, which refuses to build a target that
has no row. That makes "no disposition" a compile error — but only on a target
somebody compiles. A host added to a gitian descriptor is first compiled by the
release build, days after the pull request that added it merged. This gate
moves that failure to the pull request.

# What it asserts

  1. **The pin file's hosts are the gitian descriptors' hosts**, as sets, both
     directions. A descriptor host with no row would fail the release build; a
     row for a host nothing builds is a pin nobody verifies. The one exception
     is declared, not inferred: a row with `"switched_off": "<record>"` is a
     target taken out of the release matrix by a ruling (riscv64 Linux,
     CA-1), kept so a source build of it still compiles (`build.rs` refuses a
     target with no row). The pin reader refuses every other shape of that
     field, so presence here means the closed one: `unavailable`, not
     `pending`, and a work-item id. Such a row must be built by no
     descriptor; a descriptor that still builds it contradicts the ruling.
     A host triple must
     also be the release name of that row's `os` and `arch`: packaging selects
     a row by the triple and `build.rs` selects one by `os`/`arch`, so a swap
     of two triples would ship one bundle and accept another. The pin reader
     refuses that row; this gate runs the reader.
  2. **Every descriptor yields at least one host.** A `HOSTS=` line this script
     cannot find is not "no hosts"; it is this script having gone blind
     (rule 47).
  3. **The pin file is well formed**, every row — the build script checks only
     the row it compiles.
  4. **`tor-pin-verify.yml` restates no bundle version.** It reads the pin
     file. A version written into the workflow is a second record that goes
     stale when the pin moves (it had, by three bundle releases, when this
     gate was written), so the gate refuses one coming back — anywhere in the
     file, a comment included, since a stale comment misleads as well.
  5. **`tor-pin-verify.yml` verifies every pinned host**, so a newly pinned
     target is not left without its launch run. Read from the parsed
     workflow: a job's `strategy.matrix` must carry the host, and that same
     job must have a step whose script has `python3
     scripts/release/tor_bundle.py stage` at the start of a line. The words
     in a comment, as an argument to another command, under the matrix's
     `exclude`, or in a job that does not stage, satisfy nothing (rule 47).
     What this cannot see is shell control flow: a stage line inside a
     branch that never runs still counts. The workflow's own run is the
     check on that.
  6. **`docs/RELEASE_CHECKLIST.md` names every pinned bundle version** in its
     "Bundled Tor pin current" block, which is a pointer to the pin file and
     has to move with it.
  7. **Pending and switched-off rows are printed on every run.** An `unavailable`
     row with `"pending": "<work item>"` names the work that will pin it, and
     that row is a gap to close (`TOR_BUNDLE_DISTRIBUTION.md` TB-4). A
     switched-off row is `unavailable` and not pending: it left the release
     matrix by a ruling, a source build still compiles, and it is not a gap.
     Both kinds compile as `Unavailable`, so only this gate shows which is
     which. A `system` row (TB-14) is printed too, with the path whose tor
     the binary checks before every launch: it ships no bundle, so this gate
     is where a reader sees that the target runs the system's tor. It is not
     a gap.

Exit status: 0 = all hold; 1 = a difference (each one printed).
"""

import argparse
import importlib.util
import re
import sys
from pathlib import Path

HOSTS_RE = re.compile(r'^\s*HOSTS="([^"]*)"\s*$', re.MULTILINE)
# The stage command where a command goes: at the start of a script line. The
# same words as an argument (`echo ... tor_bundle.py stage`) run nothing.
STAGE_RE = re.compile(r"^\s*python3\s+scripts/release/tor_bundle\.py\s+stage\b")


def load_yaml(path):
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - environment, not logic
        raise SystemExit(
            "check_tor_pin_targets: PyYAML is required to read the workflow "
            "structurally. Install python3-yaml (the grep-gates job does)."
        ) from exc
    try:
        with open(path, encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except OSError as exc:
        raise Unreadable(f"{path.name}: cannot be read: {exc}") from exc
    except yaml.YAMLError as exc:
        raise Unreadable(f"{path.name}: not valid YAML: {exc}") from exc


class Unreadable(Exception):
    """A file this gate must read could not be parsed."""


def script_lines(run):
    """The lines of a step's script that execute: no blank lines, no comments."""
    return [
        line for line in (run or "").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def matrix_hosts(job):
    """Every `host` value a job's matrix assigns, at any nesting."""
    found = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                # An `exclude` entry names a combination that does NOT run.
                if key == "exclude":
                    continue
                if key == "host" and isinstance(value, str):
                    found.add(value)
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk((job.get("strategy") or {}).get("matrix") or {})
    return found


def staged_hosts(workflow):
    """Hosts with a job that both names them in its matrix and stages."""
    hosts = set()
    for job in (workflow.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        stages = any(
            STAGE_RE.search(line)
            for step in job.get("steps") or []
            if isinstance(step, dict)
            for line in script_lines(step.get("run"))
        )
        if stages:
            hosts |= matrix_hosts(job)
    return hosts


def load_tor_bundle(root):
    path = root / "scripts" / "release" / "tor_bundle.py"
    spec = importlib.util.spec_from_file_location("tor_bundle", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def gitian_hosts(root, problems):
    hosts = {}
    descriptors = sorted((root / "contrib" / "gitian").glob("gitian-*.yml"))
    if not descriptors:
        problems.append("no gitian descriptors found under contrib/gitian")
    for descriptor in descriptors:
        found = HOSTS_RE.findall(descriptor.read_text(encoding="utf-8"))
        names = [h for line in found for h in line.split()]
        if not names:
            problems.append(f"{descriptor.name}: no HOSTS=\"...\" line found")
        for name in names:
            hosts.setdefault(name, descriptor.name)
    return hosts


def reported_rows(doc):
    """What every run prints from a loaded pin file: (host, work item) for
    each row that is unavailable only for now, (host, record) for each row
    taken out of the release matrix by a ruling, and (host, path, floor) for
    each row that runs the system's tor. `doc` is `None` when the pin file
    did not load; `check` reports that."""
    if doc is None:
        return [], [], []
    rows = doc["targets"]
    pending = [(row["gitian_host"], row["pending"]) for row in rows if "pending" in row]
    switched_off = [
        (row["gitian_host"], row["switched_off"]) for row in rows if "switched_off" in row
    ]
    system = [
        (row["gitian_host"], row["path"], row["floor"])
        for row in rows
        if row["disposition"] == "system"
    ]
    return pending, switched_off, system


def check(root):
    """(problems, doc): every difference found, and the pin file as loaded,
    or `None` when it did not load (which is then the only problem)."""
    problems = []
    tor_bundle = load_tor_bundle(root)
    try:
        doc = tor_bundle.load_pins(root / "config" / "tor_pins.json")
    except tor_bundle.Refused as exc:
        return [str(exc)], None

    built = gitian_hosts(root, problems)
    rows = {row["gitian_host"]: row for row in doc["targets"]}
    # `load_pins` refused every other shape, so the key is the closed one.
    switched_off = {host for host, row in rows.items() if "switched_off" in row}
    shipped = set(rows) - switched_off
    for host in sorted(set(built) - set(rows)):
        problems.append(
            f"{built[host]} builds {host}, which has no row in config/tor_pins.json: "
            "add a pinned row or an unavailable row with its reason"
        )
    for host in sorted(shipped - set(built)):
        problems.append(
            f"config/tor_pins.json has a row for {host}, which no gitian descriptor builds: "
            "add it to a descriptor, or mark the row \"switched_off\" with the record of the "
            "ruling that took it out of the release matrix"
        )
    for host in sorted(switched_off & set(built)):
        problems.append(
            f"{built[host]} builds {host}, whose row in config/tor_pins.json is switched off "
            f"by {rows[host]['switched_off']}: drop the host from the descriptor or the "
            "marker from the row"
        )

    pinned = [row for row in doc["targets"] if row["disposition"] == "pinned"]

    workflow = root / ".github" / "workflows" / "tor-pin-verify.yml"
    try:
        verified = staged_hosts(load_yaml(workflow) or {})
        workflow_text = workflow.read_text(encoding="utf-8")
    except (Unreadable, OSError) as exc:
        verified = set()
        workflow_text = ""
        problems.append(str(exc))
    for row in pinned:
        if row["bundle_version"] in workflow_text:
            problems.append(
                f"{workflow.name}: restates the bundle version {row['bundle_version']}; "
                "it reads config/tor_pins.json and must not carry a copy"
            )
        if row["gitian_host"] not in verified:
            problems.append(
                f"{workflow.name}: no job both names the pinned host {row['gitian_host']} "
                "in its matrix and stages it through scripts/release/tor_bundle.py"
            )

    checklist = (root / "docs" / "RELEASE_CHECKLIST.md").read_text(encoding="utf-8")
    for row in pinned:
        label = f"Expert Bundle {row['bundle_version']} (tor {row['tor_version']})"
        if label not in checklist:
            problems.append(
                f"docs/RELEASE_CHECKLIST.md does not name the {row['bundle_target']} pin "
                f"as \"{label}\""
            )
    return problems, doc


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parents[2]
    )
    args = parser.parse_args()
    problems, doc = check(args.root)
    pending, switched_off, system = reported_rows(doc)
    for host, item in pending:
        print(f"tor pin targets: {host} is unavailable pending {item}")
    for host, record in switched_off:
        print(f"tor pin targets: {host} is switched off by {record} (source builds only)")
    for host, path, floor in system:
        print(f"tor pin targets: {host} runs the system's tor at {path}, {floor} or later")
    if problems:
        for problem in problems:
            print(f"tor pin targets: {problem}", file=sys.stderr)
        return 1
    print("tor pin targets: every built host has one disposition; pin records agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
