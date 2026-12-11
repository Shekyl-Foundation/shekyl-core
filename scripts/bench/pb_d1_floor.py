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
#            the row; then its control's, the same block without the
#            section, on another copy: the difference is the section's share
#   section  each measured block, the section's filing and judging timed on
#            their own before the connect: the section's share as its two
#            calls take it (Rick, 2026-12-06)
#
# Before the first pass, each measured block's snapshot is made ready in its
# own process (the bench's `snapshot <eve>` step), untimed, and the capture
# records each build's time and peak memory. A pass that built its own four
# snapshots held every build's residue in one process and ran out of memory
# on a 4 GB Pi 4 building the second.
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
# The snapshots come from the cache SHEKYL_CHAIN_SNAPSHOTS names (the bench
# replays each from genesis when the cache has none) and Chain M from its pin
# (rust/shekyl-chain-forge/chains/hosted.toml); the capture records both.
#
# Writes docs/benchmarks/pb_d1_floor_<stamp>.json and prints a summary.
# EXIT CODES: 0 the capture was written (a block over the budget is a finding,
# reported, not a failure of the capture); 1 no capture (the bench failed, or
# a pass measured no block); 2 a usage error or a refused work directory.
#
# A peak is the kernel's maximum resident set over the process and its
# children (wait4's ru_maxrss), in kB.
#
# Python under scripts/bench/, beside fsync_probe.py, which it reads.

from __future__ import annotations

import argparse
import json
import os
import platform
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
# Two runs of each pass: a reading is never one run.
RUNS = 2
PASSES = ("whole", "section")
FEATURES = "bench-internals,harness,forged-snapshot"
# File systems a store's flush costs nothing on.
MEMORY_FS = ("tmpfs", "ramfs")
# The floor's memory (rule 176): every timed pass runs under it.
MEMORY_CAP = "4G"
MEMORY_CAP_BYTES = 4 * 1024 ** 3


def bench_command(step=None, bench_bin=None):
    """The bench run for `step`, its arguments (a list), or the build when
    `step` is None."""
    if bench_bin:
        return [bench_bin, *step]
    cmd = ["cargo", "bench", "-p", "shekyl-chain-ingest", "--features", FEATURES,
           "--bench", "pb_d1"]
    return cmd + (["--", *step] if step else ["--no-run"])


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


def readings(runs):
    """Per event: each run's block time, its control's, the section time
    and the shares, and whether every run of the block is over the floor
    budget.

    `runs` is a list of {"whole": [rows], "section": [rows]}; the shares
    pair run i's section and control with run i's block."""
    events = {}
    for i, run in enumerate(runs):
        whole = [r for r in run["whole"] if r.get("block", "measured") == "measured"]
        for row in whole:
            events.setdefault(row["event"], {"height": row["height"], "runs": []})
            events[row["event"]]["runs"].append({"run": i + 1, "block_s": row["block_s"],
                                                 "form_s": row["form_s"],
                                                 "connect_s": row["connect_s"]})
        for row in run["whole"]:
            if row.get("block") != "control":
                continue
            one = next(r for r in events[row["event"]]["runs"] if r["run"] == i + 1)
            one.update({"control_s": row["block_s"], "control_form_s": row["form_s"],
                        "control_connect_s": row["connect_s"],
                        "control_share": (one["block_s"] - row["block_s"]) / one["block_s"]})
        for row in run["section"]:
            one = next(r for r in events[row["event"]]["runs"] if r["run"] == i + 1)
            one.update({"section_s": row["section_s"], "filing_s": row["filing_s"],
                        "judging_s": row["judging_s"], "bundles": row["bundles"],
                        "draws": row["draws"],
                        "share": row["section_s"] / one["block_s"]})
    for event in events.values():
        event["over_floor_budget"] = all(r["block_s"] > FLOOR_BUDGET_S for r in event["runs"])
    return events


def text(events):
    lines = [f"PB-D1 floor budget {FLOOR_BUDGET_S:g} s"]
    for name, event in events.items():
        for r in event["runs"]:
            share = (f", section {r['section_s']:.3f} s ({r['share']:.1%}: filing "
                     f"{r['filing_s']:.3f} s, judging {r['judging_s']:.3f} s; "
                     f"{r['bundles']} bundles, {r['draws']} draws)"
                     if "section_s" in r else "")
            control = (f", control {r['control_s']:.3f} s (section by difference "
                       f"{r['control_share']:.1%})" if "control_s" in r else "")
            lines.append(f"{name} at {event['height']}, run {r['run']}: block "
                         f"{r['block_s']:.3f} s (form {r['form_s']:.3f} s, connect "
                         f"{r['connect_s']:.3f} s){control}{share}")
        lines.append(f"{name}: {'OVER' if event['over_floor_budget'] else 'within'} "
                     f"the floor budget")
    return "\n".join(lines)


def _sh(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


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
    probe = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "fsync_probe.py"), "run",
         "--dir", probe_dir, "--out", probe_out],
        stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    started = time.time()
    try:
        with open(log, "a", encoding="utf-8") as err:
            code, stdout, peak = measured(capped(bench_command([pass_name], bench_bin)),
                                          RUST, env, err)
    finally:
        probe.terminate()
        try:
            probe.wait(timeout=10)
        except subprocess.TimeoutExpired:
            probe.kill()
            probe.wait()
    ended = time.time()
    if code != 0:
        print(f"pb_d1_floor: the {pass_name} pass, run {run}, exited {code} (peak "
              f"{peak} kB under the {MEMORY_CAP} cap); see {log}", file=sys.stderr)
        return None
    rows = rows_of(stdout)
    if not rows:
        print(f"pb_d1_floor: the {pass_name} pass, run {run}, measured no block",
              file=sys.stderr)
        return None
    samples = fsync_probe.read(probe_out)
    if refusal := probe_refusal(samples):
        print(f"pb_d1_floor: the {pass_name} pass, run {run}: {refusal}", file=sys.stderr)
        return None
    return {"rows": [probed(row, samples) for row in rows],
            "probe": fsync_probe.summary(fsync_probe.window(samples, started, ended)),
            "seconds": round(ended - started, 3),
            "peak_rss_kB": peak}


def build_snapshots(bench_bin, log):
    """Each measured block's snapshot made ready in its own process,
    untimed by the passes: one record each, or None when a step failed."""
    with open(log, "a", encoding="utf-8") as err:
        code, stdout, _ = measured(bench_command(["eves"], bench_bin), RUST, None, err)
    eves = [line.strip() for line in stdout.splitlines() if line.strip()]
    if code != 0 or not eves:
        print(f"pb_d1_floor: the bench listed no snapshot (exit {code}); see {log}",
              file=sys.stderr)
        return None
    builds = []
    for eve in eves:
        started = time.time()
        with open(log, "a", encoding="utf-8") as err:
            code, stdout, peak = measured(bench_command(["snapshot", eve], bench_bin), RUST,
                                          None, err)
        rows = rows_of(stdout)
        if code != 0 or len(rows) != 1 or rows[0].get("snapshot") != eve:
            print(f"pb_d1_floor: the snapshot `{eve}` did not build (exit {code}); "
                  f"see {log}", file=sys.stderr)
            return None
        builds.append(dict(rows[0], wall_s=round(time.time() - started, 3),
                           peak_rss_kB=peak))
    return builds


def probe_refusal(samples):
    """Why a pass's probe cannot support a capture, or None when it recorded.

    A block window may hold no sample. A pass that recorded none has no
    control channel, and a sparse-window note would report that as success.
    """
    if not samples:
        return "the probe recorded no sample"
    return None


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
    capture = {
        "row": "PB-D1",
        "captured_utc": stamp,
        "device": _read("/proc/device-tree/model"),
        "machine": platform.machine(),
        "git_rev": args.rev or _sh(["git", "-C", ROOT, "rev-parse", "HEAD"]),
        "bench_bin": ({"path": args.bench_bin, "sha256": file_sha256(args.bench_bin)}
                      if args.bench_bin else None),
        "rustc": _sh(["rustc", "-V"]),
        "rustflags": os.environ.get("RUSTFLAGS"),
        "storage": {"source": _sh(["findmnt", "-no", "SOURCE", "-T", work]),
                    "fstype": fstype},
        "chain": CHAIN,
        "pin": pin(),
        "snapshots": os.environ.get("SHEKYL_CHAIN_SNAPSHOTS"),
        "floor_budget_s": FLOOR_BUDGET_S,
        "memory_cap": MEMORY_CAP,
        "thermal_start": thermal(),
        "runs": [],
    }
    if not args.bench_bin:
        with open(log, "a", encoding="utf-8") as err:
            built = subprocess.run(bench_command(), cwd=RUST, stdout=err, stderr=err,
                                   check=False)
        if built.returncode != 0:
            print(f"pb_d1_floor: the bench did not build; see {log}", file=sys.stderr)
            return 1
    builds = build_snapshots(args.bench_bin, log)
    if builds is None:
        return 1
    capture["snapshot_builds"] = builds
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
    os.makedirs(OUT_DIR, exist_ok=True)
    out = os.path.join(OUT_DIR, f"pb_d1_floor_{stamp}.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(capture, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(text(events))
    for build in builds:
        print(f"snapshot {build['snapshot']}: {'built' if build['built'] else 'cached'}, "
              f"{build['seconds']:.1f} s, peak {build['peak_rss_kB']} kB")
    for i, run_ in enumerate(capture["runs"], 1):
        for pass_name in PASSES:
            print(f"{pass_name} pass, run {i}: peak {run_[pass_name]['peak_rss_kB']} kB "
                  f"under the {MEMORY_CAP} cap")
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
    whole = {"event": "max-bundle-1", "height": 900, "block_s": 12.0, "form_s": 7.0,
             "connect_s": 5.0}
    section = {"event": "max-bundle-1", "section_s": 3.0, "filing_s": 1.0, "judging_s": 2.0,
               "bundles": 2, "draws": 584}
    events = readings([{"whole": [whole], "section": [section]},
                       {"whole": [dict(whole, block_s=9.0)], "section": [section]}])
    one = events["max-bundle-1"]
    check("share pairs a run's section with its block", one["runs"][0]["share"], 0.25)
    check("share of run 2", one["runs"][1]["share"], 3.0 / 9.0)
    check("over only when every run is over", one["over_floor_budget"], False)
    control = dict(whole, block="control", block_s=8.0, form_s=5.0, connect_s=3.0)
    events = readings([{"whole": [dict(whole, block="measured"), control],
                        "section": [section]}])
    one = events["max-bundle-1"]["runs"][0]
    check("the control is not a measured run", len(events["max-bundle-1"]["runs"]), 1)
    check("the control's share is the difference", one["control_share"], 4.0 / 12.0)
    check("the control's time", one["control_s"], 8.0)
    events = readings([{"whole": [whole], "section": [section]}])
    check("one run over is over", events["max-bundle-1"]["over_floor_budget"], True)
    samples = [(100.0, 2.0), (101.0, 1600.0), (102.0, 2.0), (103.0, 2.0)]
    row = probed({"event": "e", "from": 100.0, "to": 103.5}, samples)
    check("a stall in the window is noted", row["probe_note"] is not None and "stall" in
          row["probe_note"], True)
    check("the window's samples", row["probe"]["samples"], 4)
    row = probed({"event": "e", "from": 102.0, "to": 103.5}, samples)
    check("a clean window carries no note", row["probe_note"], None)
    check("the build command", bench_command()[-1], "--no-run")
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
    check("a probe that recorded nothing is refused", probe_refusal([]),
          "the probe recorded no sample")
    check("one probe sample is a control channel", probe_refusal([(1.0, 2.0)]), None)
    if fails:
        print("pb_d1_floor selftest FAILED:\n  " + "\n  ".join(fails), file=sys.stderr)
        return 1
    print("pb_d1_floor selftest: ok")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="PB-D1's floor capture on Chain M")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    r = sub.add_parser("run")
    r.add_argument("--work", required=True,
                   help="a directory on the device's storage: the store and the probe's file")
    r.add_argument("--runs", type=int, default=RUNS)
    r.add_argument("--bench-bin", default=None,
                   help="a pb_d1 bench binary built elsewhere, run instead of building here")
    r.add_argument("--rev", default=None, help="the commit --bench-bin was built at")
    args = ap.parse_args(argv)
    if args.selftest:
        return _selftest()
    if args.cmd == "run":
        if args.runs < 1:
            ap.error("--runs must be at least 1")
        if args.bench_bin:
            if not args.rev:
                ap.error("--bench-bin needs --rev, the commit it was built at")
            args.bench_bin = os.path.abspath(args.bench_bin)
        return run(args)
    ap.print_usage(sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
