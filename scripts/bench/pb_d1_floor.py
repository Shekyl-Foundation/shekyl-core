#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# PB-D1's floor capture (DAEMON_REDB_STORE.md §1.3a.3 PB-D1, §1.3a.7 shape 8;
# CHAIN_FORGE.md CF-7): Chain M's measured blocks, each validated, connected
# and committed on the wall clock, and each block's bundle section judged on
# its own, on the stated minimum device (rule 176).
#
# Run ON the floor device. Each pass of the bench
# (rust/shekyl-chain-ingest/benches/pb_d1.rs) runs RUNS times, each measured
# block connected onto a fresh copy of its parent's snapshot
# (max-bundle-<k>-eve), with the fsync probe beside it (fsync_probe.py,
# §1.3a rule 2):
#
#   whole    each measured block's form, then validate + connect + commit:
#            the row; and its control's, the same block without the
#            section, on another copy: the difference is the section's share
#   section  each measured block, the section's filing and judging timed on
#            their own before the connect: the section's share as its two
#            calls take it (Rick, 2026-12-06)
#
# Each pass makes an even number of rounds per block, every block on a fresh
# copy, and in `whole` the measured block and its control alternate which
# goes first. Each block is therefore timed equally often in each position,
# so a constant cost of going first sits in both medians and the section's
# share, the difference of those medians, does not carry it. The positions
# are read per block: a bucket that pooled the two blocks would report the
# section as an order effect. A pass whose blocks were not timed equally
# often in each position is refused. A control whose median is slower than
# its measured block's is flagged: what is in the timing is found before
# any figure is recorded (Rick, 2026-12-11).
#
# No chain-forge work runs on the floor device (Rick, 2026-12-11). The
# snapshots are built on a build host or the forge runner (`snapshots`,
# below), each in its own process with its time and peak memory recorded,
# and copied to the device with their seals (the key and the file's
# SHA-256): the cache directory SHEKYL_CHAIN_SNAPSHOTS names, as it is. On
# the device, `run` holds every measured snapshot to its seal (the bench's
# `seals` step) before the first pass and refuses to run without them; the
# passes copy each snapshot held to its seal, never rebuilding it and never
# recomputing its tables digest. `verify` is the one-time check that a
# snapshot built on one architecture opens on another with the trace's
# tables digest. A measured block's store is still held to the trace's
# digest after its connect, untimed.
#
# Every timed pass runs under a 4 GiB memory cap (MEMORY_CAP, a user scope,
# `systemd-run --user --scope -p MemoryMax=4G`), with its peak recorded: the
# floor's memory is part of the floor (rule 176 §5), and a board with more
# than 4 GB run without the cap is not the floor. A host that cannot apply
# the cap is refused before anything runs.
#
# The probe is the control channel, and it reads a result, never voids one:
# a stall inside a block's window is written beside that block, so a block
# over budget whose window held a stall is read with it. A block too short
# for the probe's one sample a second carries the probe's window as it is.
#
# Usage:
#   scripts/bench/pb_d1_floor.py snapshots [--bench-bin PATH --rev REV]   (a build host)
#   scripts/bench/pb_d1_floor.py verify [--bench-bin PATH --rev REV]      (the device, once)
#   scripts/bench/pb_d1_floor.py run --work DIR [--runs N] [--bench-bin PATH --rev REV]
#   scripts/bench/pb_d1_floor.py --selftest
#
# --bench-bin runs a bench binary built elsewhere (a cross build on a build
# VM) instead of building on the device; the capture records its SHA-256 and
# REV, the commit it was built at. The binary reads the source tree at the
# path it was built in (the cache key's consensus trees, the pin and the
# fetched chain), so this tree must sit at that same path on the device.
#
# --work is a directory on the device's storage. The bench's store is written
# under it (TMPDIR), and so is the probe's file. A memory file system is
# refused: the commit's flush would cost nothing there.
#
# The snapshots come from the cache SHEKYL_CHAIN_SNAPSHOTS names and Chain M
# from its pin (rust/shekyl-chain-forge/chains/hosted.toml); the capture
# records both, and each snapshot's seal row.
#
# `run` writes docs/benchmarks/pb_d1_floor_<stamp>.json, `snapshots`
# pb_d1_snapshots_<stamp>.json and `verify` pb_d1_verify_<stamp>.json there,
# and each prints a summary.
# EXIT CODES: 0 the capture was written (a block over the budget is a finding,
# reported, not a failure of the capture); 1 no capture (the bench failed, or
# a pass measured no block); 2 a usage error, a refused work directory, or a
# host that is not Linux (the cap and the kB peak are Linux's).
#
# Two peaks, in kB, kept apart (Rick, 2026-12-11). A pass's
# `process_peak_rss_kB` is the kernel's maximum resident set over the whole
# process and its children (wait4's ru_maxrss): the cap's figure, and it
# includes the untimed trace check, whose tables digest holds the whole
# store's rows. Each row's `rss_peak_kB` is the process's high-water mark
# over that block's timed region alone, reset as the region begins (the
# bench's `Resident`), beside `rss_start_kB`, what it held then. PB-D1's
# memory is read from the timed regions: `timed_peak_rss_kB`.
#
# Python under scripts/bench/, beside fsync_probe.py, which it reads.

from __future__ import annotations

import argparse
import json
import os
import platform
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fsync_probe  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
RUST = os.path.join(ROOT, "rust")
OUT_DIR = os.path.join(ROOT, "docs", "benchmarks")
PIN_FILE = os.path.join(RUST, "shekyl-chain-forge", "chains", "hosted.toml")

# The chain the bench measures, as it is hosted (forged_snapshot::CHAIN_M).
CHAIN = "chain-m"
# PB-D1's floor budget, in seconds (DAEMON_REDB_STORE.md §1.3a.3).
FLOOR_BUDGET_S = 10.0
# The 40-second budget S was derived from (CEN_I4_INPUT_CAP_DERIVATION.md
# ICD-F22: surge x transactions per block x floor verification time). Each
# event is read against both; which one stands is Rick's ruling in the
# S-replacement round, not this script's (2026-12-11).
VERIFY_BUDGET_S = 40.0
# The phases a whole-pass row carries: `form` and, inside it, its proofs
# judged again apart (`proofs_s`); the connect's write opening, the
# view-bound stage, `WriteBatch::connect` and the commit (ConnectPhases).
PHASES = ("form_s", "proofs_s", "begin_s", "validate_s", "batch_connect_s", "commit_s")
# Two runs of each pass, and an even number of rounds (the bench's `ROUNDS`):
# a reading is a median and a spread.
RUNS = 2
PASSES = ("whole", "section")
FEATURES = "bench-internals,harness,forged-snapshot"
# File systems a store's flush costs nothing on.
MEMORY_FS = ("tmpfs", "ramfs")
# The floor's memory (rule 176): every timed pass runs under it.
MEMORY_CAP = "4G"
MEMORY_CAP_BYTES = 4 * 1024 ** 3
# The exit code of a process the cap's OOM kill ended (SIGKILL).
KILLED = -9
# What a floor device's model reads as (/proc/device-tree/model): no
# snapshot is built there.
FLOOR_MODEL = "Raspberry Pi"


def _cargo_bench():
    return ["cargo", "bench", "-p", "shekyl-chain-ingest", "--features", FEATURES,
            "--bench", "pb_d1"]


def build_command():
    """The bench's build, run here when no --bench-bin names one."""
    return [*_cargo_bench(), "--no-run"]


def bench_command(step, bench_bin=None):
    """One bench step, `step` its arguments (a list): run by the binary
    --bench-bin names, or through cargo."""
    if bench_bin:
        return [bench_bin, *step]
    return [*_cargo_bench(), "--", *step]


def capped(cmd):
    """`cmd` in a user scope held to the floor's memory."""
    return ["systemd-run", "--user", "--scope", "--quiet", "-p",
            f"MemoryMax={MEMORY_CAP}", "--", *cmd]


# Run inside the scope: the memory limit of the cgroup the process sits in.
_READ_CAP = ("import sys\n"
             "path = open('/proc/self/cgroup').read().strip().split('::', 1)[1]\n"
             "sys.stdout.write(open('/sys/fs/cgroup' + path + '/memory.max').read())")


def cap_refusal(read=None):
    """Why the cap does not hold on this host, or None when a capped
    process reads MEMORY_CAP_BYTES as its cgroup's memory.max."""
    got = (read or _sh)(capped([sys.executable, "-c", _READ_CAP]))
    if got is None:
        return f"a capped process did not run (`{' '.join(capped(['...']))}`)"
    if got.strip() != str(MEMORY_CAP_BYTES):
        return f"a capped process reads memory.max {got.strip()!r}, not {MEMORY_CAP_BYTES}"
    return None


def measured(cmd, cwd, env, err):
    """Run `cmd`, stdout captured, stderr to `err`: its exit code, its
    stdout and its peak resident set in kB (wait4's ru_maxrss, which counts
    its children)."""
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=err,
                            text=True)
    out = proc.stdout.read()
    proc.stdout.close()
    _, status, usage = os.wait4(proc.pid, 0)
    proc.returncode = os.waitstatus_to_exitcode(status)
    return proc.returncode, out, usage.ru_maxrss


def file_sha256(path):
    import hashlib
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def rows_of(stdout):
    """The bench's rows: every stdout line that is a JSON object."""
    rows = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            rows.append(json.loads(line))
    return rows


def probed(row, samples):
    """`row` with the probe's samples over its window, and the note a stall
    or a thin window leaves beside it."""
    row = dict(row)
    w = fsync_probe.window(samples, row["from"], row["to"])
    row["probe"] = fsync_probe.summary(w)
    row["probe_note"] = fsync_probe.row_refusal(samples, row["from"], row["to"])
    return row


def stats(values):
    """The median and the spread (lowest, highest) of `values`."""
    ordered = sorted(values)
    n = len(ordered)
    mid = n // 2
    median = ordered[mid] if n % 2 else (ordered[mid - 1] + ordered[mid]) / 2
    return {"median": median, "min": ordered[0], "max": ordered[-1], "n": n}


def readings(runs):
    """Per event: the measured block's, its control's and the section's
    median and spread over every run and round, the section as the
    difference of the two medians and as its share of the measured median,
    the medians by block and position, and whether the control's median is
    the slower.

    `runs` is a list of {"whole": [rows], "section": [rows]}. Positions are
    kept per block. Pooling them mixes the measured block and its control,
    and with an odd round count that mix is unequal."""
    events = {}
    for run in runs:
        for row in run["whole"]:
            event = events.setdefault(row["event"], {"height": row["height"], "measured": [],
                                                     "control": [], "section": [],
                                                     "by_position": {}, "resident": [],
                                                     "phases": {"measured": {},
                                                                "control": {}}})
            event[row["block"]].append(row["block_s"])
            for phase in PHASES:
                if phase in row:
                    event["phases"][row["block"]].setdefault(phase, []).append(row[phase])
            event["by_position"].setdefault(row["block"], {}).setdefault(
                str(row["position"]), []).append(row["block_s"])
            event["resident"].append(row)
        for row in run["section"]:
            events[row["event"]]["section"].append(row["section_s"])
            events[row["event"]]["resident"].append(row)
    out = {}
    for name, event in events.items():
        measured = stats(event["measured"])
        control = stats(event["control"])
        difference = measured["median"] - control["median"]
        reading = {"height": event["height"], "measured": measured, "control": control,
                   "by_position": {block: {p: stats(values) for p, values in sorted(positions.items())}
                                   for block, positions in sorted(event["by_position"].items())},
                   "difference_s": difference,
                   "share_by_difference": difference / measured["median"],
                   "control_slower": control["median"] > measured["median"],
                   "timed_peak_rss_kB": max(r["rss_peak_kB"] for r in event["resident"]),
                   "timed_start_rss_kB": max(r["rss_start_kB"] for r in event["resident"]),
                   "phases": {block: {phase: stats(values) for phase, values in by.items()}
                              for block, by in event["phases"].items()},
                   "over_floor_budget": measured["median"] > FLOOR_BUDGET_S,
                   "over_verify_budget": measured["median"] > VERIFY_BUDGET_S}
        if event["section"]:
            section = stats(event["section"])
            reading["section"] = section
            reading["section_share"] = section["median"] / measured["median"]
        out[name] = reading
    return out


def position_balance_refusal(rows):
    """Why a whole pass's rows cannot support a section share, or None
    when every block was timed equally often in each position.

    An unequal count puts a constant cost of going first into one block's
    median. The edit that makes a balanced pass red is dropping one row of
    one position.
    """
    counts = {}
    for row in rows:
        if row.get("pass") != "whole":
            continue
        per_block = counts.setdefault(row["event"], {}).setdefault(row["block"], {})
        position = str(row["position"])
        per_block[position] = per_block.get(position, 0) + 1
    for event, blocks in counts.items():
        for block, positions in blocks.items():
            seen = set(positions.values())
            if set(positions) != {"1", "2"} or len(seen) != 1:
                return (f"{event} {block} was timed {positions}, not equally often "
                        "in each position")
    if not counts:
        return "the whole pass timed no block"
    return None


def _spread(st):
    return (f"median {st['median']:.3f} s ({st['min']:.3f} to {st['max']:.3f}, "
            f"n {st['n']})")


def text(events):
    lines = [f"PB-D1 floor budget {FLOOR_BUDGET_S:g} s; ICD-F22's verification budget "
             f"{VERIFY_BUDGET_S:g} s (each read on the measured block's median)"]
    for name, event in events.items():
        lines.append(f"{name} at {event['height']}: block {_spread(event['measured'])}; "
                     f"control {_spread(event['control'])}; section by difference "
                     f"{event['difference_s']:.3f} s ({event['share_by_difference']:.1%})")
        if "section" in event:
            lines.append(f"  section {_spread(event['section'])}, "
                         f"{event['section_share']:.1%} of the block")
        for block, positions in event["by_position"].items():
            lines.append(f"  {block} by position: " + "; ".join(
                f"{p} {_spread(st)}" for p, st in positions.items()))
        for block, by in event.get("phases", {}).items():
            if by:
                lines.append(f"  {block} by phase (medians): " + "; ".join(
                    f"{phase[:-2]} {by[phase]['median']:.3f} s" for phase in PHASES
                    if phase in by))
        lines.append(f"  timed regions' peak resident set {event['timed_peak_rss_kB']} kB "
                     f"(at most {event['timed_start_rss_kB']} kB held as a region began)")
        if event["control_slower"]:
            lines.append(f"  {name}: the control's median is slower than the measured "
                         "block's: find what is in the timing (warm-up, order) before "
                         "any figure is recorded")
        lines.append(f"{name}: {'OVER' if event['over_floor_budget'] else 'within'} "
                     f"the floor budget ({FLOOR_BUDGET_S:g} s); "
                     f"{'OVER' if event['over_verify_budget'] else 'within'} "
                     f"ICD-F22's budget ({VERIFY_BUDGET_S:g} s)")
    return "\n".join(lines)


def _sh(cmd, cwd=None):
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                              check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def rustc_of(data):
    """The compiler a Rust binary names in its `.comment`, as `rustc -V` writes it."""
    import re
    found = re.search(rb"rustc version ([0-9][0-9A-Za-z.+-]* \([0-9a-f]+ [0-9-]+\))", data)
    return f"rustc {found.group(1).decode()}" if found else None


def binary_rustc(path):
    """A bench built elsewhere is named by the compiler that built it, not this host's."""
    with open(path, "rb") as fh:
        return rustc_of(fh.read())


def _read(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip().rstrip("\x00")
    except OSError:
        return None


def thermal():
    return {"temp_mC": _read("/sys/class/thermal/thermal_zone0/temp"),
            "clock_kHz": _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")}


def pin():
    import tomllib
    with open(PIN_FILE, "rb") as fh:
        pins = tomllib.load(fh)
    for chain in pins.get("chain", []):
        if chain["name"] == CHAIN:
            return {k: chain[k] for k in ("commit", "digest", "created")}
    return None


def run_pass(pass_name, work, run, log, bench_bin):
    probe_dir = os.path.join(work, f"probe-{run}-{pass_name}")
    probe_out = probe_dir + ".jsonl"
    os.makedirs(probe_dir, exist_ok=True)
    open(probe_out, "w", encoding="utf-8").close()
    env = dict(os.environ, TMPDIR=os.path.join(work, "tmp"))
    os.makedirs(env["TMPDIR"], exist_ok=True)
    # The probe's own diagnostics go to the run log beside the bench's.
    with open(log, "a", encoding="utf-8") as probe_log:
        probe = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "fsync_probe.py"), "run",
             "--dir", probe_dir, "--out", probe_out],
            stdout=probe_log, stderr=subprocess.STDOUT)
    started = time.time()
    early = None
    try:
        with open(log, "a", encoding="utf-8") as err:
            code, stdout, peak = measured(capped(bench_command([pass_name], bench_bin)),
                                          RUST, env, err)
    finally:
        # The probe samples until it is stopped: one that has already
        # exited stopped watching early, whatever it wrote before.
        early = probe.poll()
        probe.terminate()
        try:
            probe.wait(timeout=10)
        except subprocess.TimeoutExpired:
            probe.kill()
            probe.wait()
    ended = time.time()
    if refusal := probe_exit_refusal(early, probe.returncode):
        print(f"pb_d1_floor: the {pass_name} pass, run {run}: {refusal}; see {log}",
              file=sys.stderr)
        return None
    if code == KILLED:
        print(f"pb_d1_floor: FINDING: the {pass_name} pass, run {run}, was killed under the "
              f"{MEMORY_CAP} cap (peak {peak} kB); see {log}", file=sys.stderr)
        return None
    if code != 0:
        print(f"pb_d1_floor: the {pass_name} pass, run {run}, exited {code} (peak "
              f"{peak} kB under the {MEMORY_CAP} cap); see {log}", file=sys.stderr)
        return None
    rows, bench_peak = pass_rows(rows_of(stdout))
    if not rows or bench_peak is None:
        print(f"pb_d1_floor: the {pass_name} pass, run {run}, measured no block, or "
              "ended without its process peak",
              file=sys.stderr)
        return None
    if pass_name == "whole":
        if refusal := position_balance_refusal(rows):
            print(f"pb_d1_floor: the {pass_name} pass, run {run}: {refusal}",
                  file=sys.stderr)
            return None
    samples = fsync_probe.read(probe_out)
    if refusal := probe_refusal(samples):
        print(f"pb_d1_floor: the {pass_name} pass, run {run}: {refusal}", file=sys.stderr)
        return None
    return {"rows": [probed(row, samples) for row in rows],
            "probe": fsync_probe.summary(fsync_probe.window(samples, started, ended)),
            "seconds": round(ended - started, 3),
            "process_peak_rss_kB": max(peak, bench_peak),
            "timed_peak_rss_kB": max(row["rss_peak_kB"] for row in rows)}


def eves(bench_bin, log):
    """The measured blocks' snapshot events, as the bench lists them, or None."""
    with open(log, "a", encoding="utf-8") as err:
        code, stdout, _ = measured(bench_command(["eves"], bench_bin), RUST, None, err)
    named = [line.strip() for line in stdout.splitlines() if line.strip()]
    if code != 0 or not named:
        print(f"pb_d1_floor: the bench listed no snapshot (exit {code}); see {log}",
              file=sys.stderr)
        return None
    return named


def build_snapshots(bench_bin, log):
    """On a build host: each measured block's snapshot made ready in its own
    process, one record each with its time and peak memory, or None when a
    step failed. One process building several holds each build's freed
    pages."""
    named = eves(bench_bin, log)
    if named is None:
        return None
    builds = []
    for eve in named:
        started = time.time()
        with open(log, "a", encoding="utf-8") as err:
            code, stdout, peak = measured(bench_command(["snapshot", eve], bench_bin),
                                          RUST, None, err)
        rows = rows_of(stdout)
        if code != 0 or len(rows) != 1 or rows[0].get("snapshot") != eve:
            print(f"pb_d1_floor: the snapshot `{eve}` did not build (exit {code}, peak "
                  f"{peak} kB); see {log}", file=sys.stderr)
            return None
        builds.append(dict(rows[0], wall_s=round(time.time() - started, 3),
                           peak_rss_kB=peak))
    return builds


def seal_rows(bench_bin, log, eves_named):
    """Every measured snapshot held to its seal (the bench's `seals` step),
    one row each, or None when one is missing or refused."""
    with open(log, "a", encoding="utf-8") as err:
        code, stdout, peak = measured(capped(bench_command(["seals"], bench_bin)),
                                      RUST, None, err)
    rows = rows_of(stdout)
    if refusal := seals_refusal(code, rows, eves_named):
        print(f"pb_d1_floor: {refusal}; see {log}", file=sys.stderr)
        return None
    return [dict(row, peak_rss_kB=peak) for row in rows]


def seals_refusal(code, rows, eves_named):
    """Why the seals step refuses the run, or None when every measured
    snapshot is held to its seal."""
    if code != 0:
        return (f"the seals step exited {code}: a measured snapshot is missing or "
                "does not match its seal. Build it on a build host (`snapshots`) and "
                "copy the cache here with its seals")
    held = [row.get("snapshot") for row in rows if row.get("sealed") is True]
    if held != list(eves_named):
        return f"the seals step held {held}, not the measured set {list(eves_named)}"
    return None


def platform_refusal(system):
    """Why this script cannot run on `system` (platform.system()), or None.
    It reads Linux alone: the cap is a systemd user scope read back from
    cgroup v2, and wait4's ru_maxrss is in kB on Linux (bytes on macOS)."""
    if system != "Linux":
        return (f"this host runs {system}: the cap (systemd-run, cgroup v2) and the peak "
                "in kB (Linux's ru_maxrss) are Linux's; run it on a Linux build host or "
                "the floor device")
    return None


def floor_device_refusal(model):
    """Why this host must not build a snapshot, or None. No chain-forge work
    runs on a floor device (Rick, 2026-12-11)."""
    if model and model.startswith(FLOOR_MODEL):
        return (f"this is a floor device ({model}): snapshots are built on a build host "
                "or the forge runner and copied here with their seals")
    return None


def pass_rows(rows):
    """A pass's timed rows, and the whole process's peak its last row
    reports (None when it reported none). The bench resets its high-water
    mark at each timed region, which lowers what wait4 reads, so it reports
    the whole run's peak itself."""
    timed = [row for row in rows if "pass" in row]
    peaks = [row["process_peak_rss_kB"] for row in rows if "process_peak_rss_kB" in row]
    return timed, (peaks[-1] if peaks else None)


def probe_exit_refusal(early, final):
    """Why the probe's exit refuses the pass, or None when it sampled
    until the runner stopped it.

    `early` is its exit status before the stop (None while it ran), and
    `final` the status after. A probe that exited on its own did not watch
    the whole pass, whatever it wrote. The stop ended it when it died of
    the SIGTERM or exited cleanly on it; any other status, a SIGKILL after
    the wait included, is a probe the stop did not end as asked.
    """
    if early is not None:
        return f"the fsync probe exited on its own (status {early}) before the pass ended"
    if final not in (0, -signal.SIGTERM):
        return f"the fsync probe did not end cleanly on SIGTERM (status {final})"
    return None


def probe_refusal(samples):
    """Why a pass's probe cannot support a capture, or None when it recorded.

    A block window may hold no sample. A pass that recorded none has no
    control channel, and a sparse-window note would report that as success.
    """
    if not samples:
        return "the probe recorded no sample"
    return None


def disk_of(source):
    """The whole disk a partition `source` (/dev/mmcblk0p2) sits on, by name."""
    parent = _sh(["lsblk", "-ndo", "PKNAME", source]) if source else None
    return parent or (os.path.basename(source) if source else None)


def storage_facts(work):
    """What the commit's flush lands on: the mount (source, type, options)
    and the disk under it (its kind, model, whether it rotates, its write
    cache), as the kernel names them. Commit time depends on all of it."""
    source = _sh(["findmnt", "-no", "SOURCE", "-T", work])
    facts = {"source": source,
             "fstype": _sh(["findmnt", "-no", "FSTYPE", "-T", work]),
             "options": _sh(["findmnt", "-no", "OPTIONS", "-T", work])}
    disk = disk_of(source)
    if disk:
        base = os.path.join("/sys/block", disk)
        facts["disk"] = disk
        for key, rel in (("type", "device/type"), ("name", "device/name"),
                         ("vendor", "device/vendor"), ("model", "device/model"),
                         ("date", "device/date"), ("rotational", "queue/rotational"),
                         ("write_cache", "queue/write_cache"), ("size_sectors", "size")):
            value = _read(os.path.join(base, rel))
            if value is not None:
                facts[key] = value
    return facts


def storage_refusal(fstype):
    """Why `fstype` cannot hold the capture, or None when it is the device's disk.

    An unknown type is a refusal: a missing `findmnt` answer would otherwise
    measure a commit whose flush cost nothing.
    """
    if not fstype:
        return "its file system cannot be determined"
    if fstype in MEMORY_FS:
        return f"{fstype}, a memory file system"
    return None


def header(args, stamp):
    """What every record names: the host, the build, the chain and the cache.
    The record is committed to a public tree, so it names no local path: the
    bench binary by its file name and SHA-256, and the snapshot cache by where
    its root came from (the snapshots themselves by their seals' keys)."""
    return {
        "row": "PB-D1",
        "captured_utc": stamp,
        "device": _read("/proc/device-tree/model"),
        "machine": platform.machine(),
        "git_rev": args.rev or _sh(["git", "-C", ROOT, "rev-parse", "HEAD"]),
        "bench_bin": ({"name": os.path.basename(args.bench_bin),
                       "sha256": file_sha256(args.bench_bin)}
                      if args.bench_bin else None),
        "rustc": (binary_rustc(args.bench_bin) if args.bench_bin
                  else _sh(["rustc", "-V"], cwd=RUST)),
        "rustflags": os.environ.get("RUSTFLAGS"),
        "chain": CHAIN,
        "pin": pin(),
        "snapshots_root": ("SHEKYL_CHAIN_SNAPSHOTS" if os.environ.get("SHEKYL_CHAIN_SNAPSHOTS")
                           else "the forge's cache"),
    }


def built(args, log):
    """The bench built here, unless --bench-bin names one built elsewhere."""
    if args.bench_bin:
        return True
    with open(log, "a", encoding="utf-8") as err:
        done = subprocess.run(build_command(), cwd=RUST, stdout=err, stderr=err, check=False)
    if done.returncode != 0:
        print(f"pb_d1_floor: the bench did not build; see {log}", file=sys.stderr)
        return False
    return True


def write_record(name, stamp, record):
    os.makedirs(OUT_DIR, exist_ok=True)
    out = os.path.join(OUT_DIR, f"{name}_{stamp}.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return out


def snapshots(args):
    """On a build host or the forge runner: the measured snapshots built,
    each in its own process, with its time and peak memory."""
    if refusal := floor_device_refusal(_read("/proc/device-tree/model")):
        print(f"pb_d1_floor: {refusal}", file=sys.stderr)
        return 2
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    log = os.path.join(tempfile.gettempdir(), f"pb_d1_snapshots_{stamp}.log")
    if not built(args, log):
        return 1
    builds = build_snapshots(args.bench_bin, log)
    if builds is None:
        return 1
    out = write_record("pb_d1_snapshots", stamp, dict(header(args, stamp), builds=builds))
    for build in builds:
        print(f"snapshot {build['snapshot']}: {'built' if build['built'] else 'cached'}, "
              f"{build['seconds']:.1f} s, peak {build['peak_rss_kB']} kB")
    print(f"pb_d1_floor: snapshots {out}")
    return 0


def verify(args):
    """The one-time check on another architecture: each measured snapshot
    copied, held to its seal and opened with the trace's tables digest,
    under the floor's memory cap."""
    if refusal := cap_refusal():
        print(f"pb_d1_floor: the {MEMORY_CAP} memory cap does not hold here ({refusal})",
              file=sys.stderr)
        return 2
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    log = os.path.join(tempfile.gettempdir(), f"pb_d1_verify_{stamp}.log")
    if not built(args, log):
        return 1
    named = eves(args.bench_bin, log)
    if named is None:
        return 1
    with open(log, "a", encoding="utf-8") as err:
        code, stdout, peak = measured(capped(bench_command(["verify", *named], args.bench_bin)),
                                      RUST, None, err)
    rows = rows_of(stdout)
    matched = [row.get("snapshot") for row in rows if row.get("matches") is True]
    if code != 0 or matched != named:
        print(f"pb_d1_floor: verify exited {code}, matched {matched} of {named}; see {log}",
              file=sys.stderr)
        return 1
    out = write_record("pb_d1_verify", stamp,
                       dict(header(args, stamp), verified=rows, peak_rss_kB=peak))
    for row in rows:
        print(f"snapshot {row['snapshot']}: opens with the trace's digest {row['digest']}")
    print(f"pb_d1_floor: verify {out}")
    return 0


def run(args):
    work = os.path.abspath(args.work)
    os.makedirs(work, exist_ok=True)
    # Put the store and probe under a fresh run directory. An old tmp mount
    # or symlink from another run cannot redirect either of them.
    work = tempfile.mkdtemp(prefix="pb-d1-", dir=work)
    fstype = _sh(["findmnt", "-no", "FSTYPE", "-T", work])
    refusal = storage_refusal(fstype)
    if refusal:
        print(f"pb_d1_floor: {work} is refused ({refusal}): the commit's flush has to "
              "cost what the device's storage costs", file=sys.stderr)
        return 2
    refusal = cap_refusal()
    if refusal:
        print(f"pb_d1_floor: the {MEMORY_CAP} memory cap does not hold here ({refusal}): "
              "the floor's memory is part of the floor", file=sys.stderr)
        return 2
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    log = os.path.join(work, f"pb_d1_{stamp}.log")
    capture = dict(header(args, stamp),
                   storage=storage_facts(work),
                   floor_budget_s=FLOOR_BUDGET_S,
                   verify_budget_s=VERIFY_BUDGET_S,
                   memory_cap=MEMORY_CAP,
                   thermal_start=thermal(),
                   runs=[])
    if not built(args, log):
        return 1
    named = eves(args.bench_bin, log)
    if named is None:
        return 1
    seals = seal_rows(args.bench_bin, log, named)
    if seals is None:
        return 1
    capture["seals"] = seals
    for i in range(1, args.runs + 1):
        one = {}
        for pass_name in PASSES:
            done = run_pass(pass_name, work, i, log, args.bench_bin)
            if done is None:
                return 1
            one[pass_name] = done
        capture["runs"].append(one)
    capture["thermal_end"] = thermal()
    events = readings([{p: run_[p]["rows"] for p in PASSES} for run_ in capture["runs"]])
    capture["events"] = events
    out = write_record("pb_d1_floor", stamp, capture)
    print(text(events))
    for seal in seals:
        print(f"snapshot {seal['snapshot']}: held to its seal ({seal['seconds']:.1f} s)")
    for i, run_ in enumerate(capture["runs"], 1):
        for pass_name in PASSES:
            print(f"{pass_name} pass, run {i}: timed regions' peak "
                  f"{run_[pass_name]['timed_peak_rss_kB']} kB; the whole process's "
                  f"{run_[pass_name]['process_peak_rss_kB']} kB, the untimed trace check "
                  f"included, under the {MEMORY_CAP} cap")
    for run_ in capture["runs"]:
        for pass_name in PASSES:
            for row in run_[pass_name]["rows"]:
                if row["probe_note"]:
                    print(f"probe, {pass_name} {row['event']}: {row['probe_note']}")
    print(f"pb_d1_floor: capture {out}")
    return 0


def _selftest():
    fails = []

    def check(name, got, want):
        if got != want:
            fails.append(f"{name}: got {got!r}, want {want!r}")

    out = 'snapshot ready\n{"event":"max-bundle-1","x":1}\nnot json\n'
    check("rows_of keeps the JSON lines", rows_of(out), [{"event": "max-bundle-1", "x": 1}])
    def row(block, position, block_s, **phases):
        one = {"pass": "whole", "event": "max-bundle-1", "height": 900, "block": block,
               "position": position, "block_s": block_s, "form_s": block_s - 1.0,
               "connect_s": 1.0, "rss_start_kB": 900_000, "rss_peak_kB": 1_200_000}
        one.update(phases)
        return one

    def section(section_s):
        return {"pass": "section", "event": "max-bundle-1", "section_s": section_s,
                "filing_s": 0.0, "judging_s": section_s, "bundles": 2, "draws": 584,
                "rss_start_kB": 950_000, "rss_peak_kB": 1_100_000}

    # Two rounds of each order: each block twice in each position. One
    # measured sample is 30 s, so the spread keeps an outlier while the
    # median stays 6 s. The counts match.
    run = {"whole": [row("measured", 1, 6.0), row("control", 2, 4.0),
                     row("control", 1, 4.0), row("measured", 2, 6.0),
                     row("measured", 1, 30.0), row("control", 2, 4.0),
                     row("control", 1, 4.0), row("measured", 2, 6.0)],
           "section": [section(3.0), section(2.0), section(4.0)]}
    one = readings([run])["max-bundle-1"]
    check("the measured median", one["measured"]["median"], 6.0)
    check("the measured spread", (one["measured"]["min"], one["measured"]["max"]),
          (6.0, 30.0))
    check("the control median", one["control"]["median"], 4.0)
    check("the difference of the medians", one["difference_s"], 2.0)
    check("the share by difference reads the medians", one["share_by_difference"], 2.0 / 6.0)
    check("the section median", one["section"]["median"], 3.0)
    check("the section share reads the medians", one["section_share"], 3.0 / 6.0)
    check("the measured block's positions are its own",
          (one["by_position"]["measured"]["1"]["median"],
           one["by_position"]["measured"]["2"]["median"]), (18.0, 6.0))
    check("the control's positions are its own",
          one["by_position"]["control"]["1"]["median"], 4.0)
    check("a faster control is not flagged", one["control_slower"], False)
    check("one slow round is not over", one["over_floor_budget"], False)
    check("the timed regions' peak", one["timed_peak_rss_kB"], 1_200_000)
    check("the most held as a region began", one["timed_start_rss_kB"], 950_000)
    check("the timed peak is in the summary", "peak resident set 1200000 kB" in text(
        {"max-bundle-1": one}), True)
    check("the difference is in the summary", "section by difference 2.000 s" in text(
        {"max-bundle-1": one}), True)
    # Going first costs 2 s. Both medians rise by 1 s, and the difference
    # stays 2 s. A pooled position bucket would move the difference.
    ordered = {"whole": [row("measured", 1, 8.0), row("control", 2, 4.0),
                         row("control", 1, 6.0), row("measured", 2, 6.0)],
               "section": [section(3.0)]}
    order = readings([ordered])["max-bundle-1"]
    check("an order effect stays out of the difference", order["difference_s"], 2.0)
    check("the measured block shows the order effect",
          order["by_position"]["measured"]["1"]["median"]
          - order["by_position"]["measured"]["2"]["median"], 2.0)
    check("the control shows the same order effect",
          order["by_position"]["control"]["1"]["median"]
          - order["by_position"]["control"]["2"]["median"], 2.0)
    check("equal counts in each position pass",
          position_balance_refusal(ordered["whole"]), None)
    check("an unequal position count is refused",
          position_balance_refusal(ordered["whole"][:-1]) is not None, True)
    check("a pass that timed nothing is refused", position_balance_refusal([]),
          "the whole pass timed no block")
    check("a pass's rows and its process peak",
          pass_rows([{"pass": "whole", "a": 1}, {"process_peak_rss_kB": 7}]),
          ([{"pass": "whole", "a": 1}], 7))
    check("a pass without its process peak", pass_rows([{"pass": "whole"}])[1], None)
    check("an even count's median", stats([1.0, 2.0, 4.0, 5.0])["median"], 3.0)
    slow = dict(run, whole=[dict(r, block_s=r["block_s"] + 20.0) if r["block"] == "control"
                            else r for r in run["whole"]])
    one = readings([slow])["max-bundle-1"]
    check("a slower control is flagged", one["control_slower"], True)
    check("the flag is in the summary", "find what is in the timing" in text(
        {"max-bundle-1": one}), True)
    over = dict(run, whole=[dict(r, block_s=r["block_s"] + 10.0) for r in run["whole"]])
    check("a median over the budget is over",
          readings([over])["max-bundle-1"]["over_floor_budget"], True)
    check("over the floor budget is not over ICD-F22's",
          readings([over])["max-bundle-1"]["over_verify_budget"], False)
    far = dict(run, whole=[dict(r, block_s=r["block_s"] + 40.0) for r in run["whole"]])
    check("a median over 40 s is over ICD-F22's",
          readings([far])["max-bundle-1"]["over_verify_budget"], True)
    check("both budgets are in the summary",
          "the floor budget (10 s); within ICD-F22's budget (40 s)" in text(
              {"max-bundle-1": readings([over])["max-bundle-1"]}), True)
    phased = dict(run, whole=[dict(r, proofs_s=r["block_s"] / 2, commit_s=0.5)
                              for r in run["whole"]])
    split = readings([phased])["max-bundle-1"]["phases"]
    check("a phase's median, measured", split["measured"]["proofs_s"]["median"], 3.0)
    check("a phase's median, control", split["control"]["commit_s"]["median"], 0.5)
    check("a row without a phase reads none", "validate_s" in split["measured"], False)
    check("the phases are in the summary", "measured by phase (medians): form 5.000 s; "
          "proofs 3.000 s; commit 0.500 s" in text(
              {"max-bundle-1": readings([phased])["max-bundle-1"]}), True)
    two = readings([run, run])["max-bundle-1"]
    check("runs pool their rounds", two["measured"]["n"], 8)
    check("the spread fixture is balanced", position_balance_refusal(run["whole"]), None)
    samples = [(100.0, 2.0), (101.0, 1600.0), (102.0, 2.0), (103.0, 2.0)]
    row = probed({"event": "e", "from": 100.0, "to": 103.5}, samples)
    check("a stall in the window is noted", row["probe_note"] is not None and "stall" in
          row["probe_note"], True)
    check("the window's samples", row["probe"]["samples"], 4)
    row = probed({"event": "e", "from": 102.0, "to": 103.5}, samples)
    check("a clean window carries no note", row["probe_note"], None)
    check("the build command", build_command()[-1], "--no-run")
    check("a pass command", bench_command(["whole"])[-2:], ["--", "whole"])
    check("a prebuilt binary's command", bench_command(["section"], "/b/pb_d1"),
          ["/b/pb_d1", "section"])
    check("a snapshot step's command", bench_command(["snapshot", "e"], "/b/pb_d1"),
          ["/b/pb_d1", "snapshot", "e"])
    check("a capped command ends in the command", capped(["/b/pb_d1", "whole"])[-3:],
          ["--", "/b/pb_d1", "whole"])
    check("the cap is the floor's memory", f"MemoryMax={MEMORY_CAP}" in capped(["x"]), True)
    check("the cap's bytes", MEMORY_CAP_BYTES, 4294967296)
    check("a capped process that reads the cap holds",
          cap_refusal(lambda cmd: f"{MEMORY_CAP_BYTES}\n"), None)
    check("an uncapped scope is refused", cap_refusal(lambda cmd: "max\n") is not None, True)
    check("a scope that did not run is refused", cap_refusal(lambda cmd: None) is not None,
          True)
    named = header(argparse.Namespace(rev="0" * 40, bench_bin=os.path.abspath(__file__)), "t")
    check("a record names no local path",
          [v for v in json.dumps(named).split('"') if v.startswith("/")
           and not v.startswith(("/dev/", "/proc/"))], [])
    check("the bench binary by name and hash", sorted(named["bench_bin"]), ["name", "sha256"])
    code, out, peak = measured([sys.executable, "-c", "print('{\"a\":1}')"], None, None,
                               subprocess.DEVNULL)
    check("measured keeps the exit code and stdout", (code, rows_of(out)), (0, [{"a": 1}]))
    check("measured reads a peak", peak > 0, True)
    code, _, _ = measured([sys.executable, "-c", "raise SystemExit(3)"], None, None,
                          subprocess.DEVNULL)
    check("measured keeps a failing exit code", code, 3)
    check("output from a failed probe is refused",
          _sh([sys.executable, "-c", "print('ext4'); raise SystemExit(1)"]), None)
    check("an unknown file system is refused", storage_refusal(None),
          "its file system cannot be determined")
    check("an empty file system is refused", storage_refusal(""),
          "its file system cannot be determined")
    check("tmpfs is refused", storage_refusal("tmpfs"), "tmpfs, a memory file system")
    check("ext4 is the device's storage", storage_refusal("ext4"), None)
    held = [{"snapshot": "a", "sealed": True}, {"snapshot": "b", "sealed": True}]
    check("every measured snapshot held to its seal", seals_refusal(0, held, ["a", "b"]),
          None)
    check("a seals step that failed is refused",
          "copy the cache here with its seals" in (seals_refusal(101, [], ["a"]) or ""), True)
    check("a missing snapshot's row is refused",
          seals_refusal(0, held[:1], ["a", "b"]) is not None, True)
    check("a row not held is refused",
          seals_refusal(0, [held[0], {"snapshot": "b", "sealed": False}], ["a", "b"])
          is not None, True)
    check("Linux runs it", platform_refusal("Linux"), None)
    check("macOS is refused", platform_refusal("Darwin") is not None, True)
    check("a Pi builds no snapshot",
          floor_device_refusal("Raspberry Pi 4 Model B Rev 1.5") is not None, True)
    check("a build VM builds", floor_device_refusal(None), None)
    check("a seals step's command", bench_command(["seals"], "/b/pb_d1"), ["/b/pb_d1", "seals"])
    check("a probe stopped by the runner passes", probe_exit_refusal(None, -signal.SIGTERM),
          None)
    check("a probe that exits cleanly on the stop passes", probe_exit_refusal(None, 0), None)
    check("a probe that exited early is refused",
          probe_exit_refusal(1, 1) is not None and "on its own" in probe_exit_refusal(1, 1),
          True)
    check("a probe that exited cleanly early is refused", probe_exit_refusal(0, 0) is not None,
          True)
    check("a probe the stop did not end is refused",
          probe_exit_refusal(None, -signal.SIGKILL) is not None, True)
    check("a probe that exited on the stop with an error is refused",
          probe_exit_refusal(None, 1) is not None, True)
    check("a probe that recorded nothing is refused", probe_refusal([]),
          "the probe recorded no sample")
    check("one probe sample is a control channel", probe_refusal([(1.0, 2.0)]), None)
    check("a binary names its compiler",
          rustc_of(b"\x00GCC: (Debian 14.2.0)\x00rustc version 1.97.1 (8bab26f4f 2026-07-14)\x00"),
          "rustc 1.97.1 (8bab26f4f 2026-07-14)")
    check("a binary without the note names none", rustc_of(b"\x00GCC: 14\x00"), None)
    if fails:
        print("pb_d1_floor selftest FAILED:\n  " + "\n  ".join(fails), file=sys.stderr)
        return 1
    print("pb_d1_floor selftest: ok")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="PB-D1's floor capture on Chain M")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    r = sub.add_parser("run", help="the timed passes, on the floor device")
    r.add_argument("--work", required=True,
                   help="a directory on the device's storage: the store and the probe's file")
    r.add_argument("--runs", type=int, default=RUNS)
    b = sub.add_parser("snapshots", help="the snapshots built, on a build host")
    v = sub.add_parser("verify", help="the snapshots opened with the trace's digest, once")
    for p in (r, b, v):
        p.add_argument("--bench-bin", default=None,
                       help="a pb_d1 bench binary built elsewhere, run instead of building here")
        p.add_argument("--rev", default=None, help="the commit --bench-bin was built at")
    args = ap.parse_args(argv)
    if args.selftest:
        return _selftest()
    if args.cmd in ("run", "snapshots", "verify"):
        if refusal := platform_refusal(platform.system()):
            print(f"pb_d1_floor: {refusal}", file=sys.stderr)
            return 2
        if args.cmd == "run" and args.runs < 1:
            ap.error("--runs must be at least 1")
        if args.bench_bin:
            if not args.rev:
                ap.error("--bench-bin needs --rev, the commit it was built at")
            args.bench_bin = os.path.abspath(args.bench_bin)
        return {"run": run, "snapshots": snapshots, "verify": verify}[args.cmd](args)
    ap.print_usage(sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
