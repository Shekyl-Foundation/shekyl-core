#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

"""Capture the Z-1/Z-4 fills with the GAP-7 instrument on the claimed floor."""

import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import threading

import pb_d1_floor as floor

# The two controls, year-one honest mean (chain.tsv), zones, limits and cap.
# The last budget is the conditional N=150 limit in ZONE_DECISION_TABLE §6.
BUDGETS = (300000, 600000, 721242, 1323500, 1911096, 2647000, 3184236,
           3822192, 4000000, 6368472)
# November 28 capture's batched bracket, indexed by spend layers.
WORST = {2: 19, 3: 13, 4: 13, 5: 20, 6: 11, 7: 16, 8: 17,
         9: 17, 10: 13, 11: 13, 12: 12, 13: 11, 14: 10}
# November 29 diagnostic. Seconds of listed verification per 600,000 weight B.
SLOPES = {2: 6.022, 7: 11.694, 14: 19.185}
POW = "block_connect_pow/randomx_once_per_block"


def readings(directory, pairs):
    """Require every requested shape and size and a fresh RandomX measurement."""
    missing = {(d, n, b) for d, n in pairs for b in BUDGETS}
    rows = []
    pow_reading = None
    rss = {}
    for line in (directory / "rss.tsv").read_text().splitlines():
        d, n, b, start, peak = map(int, line.split())
        key = (d, n, b)
        if key not in missing or key in rss or not 0 < start <= peak:
            raise ValueError(f"invalid or duplicate RSS row {line}")
        rss[key] = start, peak
    for path in sorted(directory.glob("**/new/benchmark.json")):
        identity = json.loads(path.read_text())["full_id"]
        stats = json.loads(path.with_name("estimates.json").read_text())
        median = stats["median"]["point_estimate"] / 1e9
        samples = json.loads(path.with_name("sample.json").read_text())
        times = [t / i / 1e9 for t, i in zip(samples["times"], samples["iters"], strict=True)]
        if len(times) != 10 or not all(math.isfinite(t) and t > 0 for t in [median, *times]):
            raise ValueError(f"invalid duration for {identity}")
        if identity == POW and pow_reading is None:
            pow_reading = dict(median_s=median, samples_s=times)
            continue
        match = re.fullmatch(r"block_connect_sweep_fill/zone_d(\d+)_in(\d+)/"
                             r"b(\d+)_w(\d+)_n(\d+)_tail(\d+)", identity)
        if not match:
            raise ValueError(f"unexpected result {identity}")
        depth, inputs, budget, weight, count, tail = map(int, match.groups())
        missing.remove((depth, inputs, budget))
        if not (0 < weight <= budget and count > 0):
            raise ValueError(f"invalid fill {identity}")
        start, peak = rss.pop((depth, inputs, budget))
        rows.append(dict(depth=depth, primary_inputs=inputs, budget_B=budget,
                         listed_weight_B=weight, primary_count=count, one_input_tail=tail,
                         verifier_start_KiB=start, verifier_peak_KiB=peak,
                         verify_s=median, samples_s=times, verify_us_per_listed_B=1e6 * median / weight))
    if missing or pow_reading is None:
        raise ValueError(f"missing fills {sorted(missing)}, RandomX present: {pow_reading is not None}")
    for row in rows:
        row["pow_plus_verify_s"] = pow_reading["median_s"] + row["verify_s"]
        depth = row["depth"]
        if depth in SLOPES:
            projected = 1.3519 + SLOPES[depth] * row["budget_B"] / 600000
            row["nov29_worst_projection_s"] = projected
            row["difference_s"] = row["pow_plus_verify_s"] - projected
    return pow_reading, sorted(rows, key=lambda r: (r["depth"], r["primary_inputs"], r["budget_B"]))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("spend_layers", type=int, choices=WORST)
    ap.add_argument("reference_height", type=int)
    ap.add_argument("reference_hash", help="alpha.13 spend-reference block hash")
    args = ap.parse_args()
    if args.reference_height < 0 or not re.fullmatch("[0-9a-f]{64}", args.reference_hash):
        ap.error("supply the height and hash used to read alpha.13's spend depth")
    model_path = Path("/proc/device-tree/model")
    model = model_path.read_bytes().rstrip(b"\0").decode() if model_path.is_file() else ""
    if not model.startswith("Raspberry Pi 4 Model B") or platform.machine() != "aarch64":
        ap.error("run this capture on the claimed provisioning floor")
    if any(os.environ.get(k) for k in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET",
                                       "CARGO_BUILD_RUSTFLAGS", "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS")):
        ap.error("the capture uses the generic shipping aarch64 build")
    node = subprocess.run(["pgrep", "-x", "shekyld"], stdout=subprocess.DEVNULL)
    if node.returncode != 1:
        ap.error("could not establish that the node is stopped")
    if reason := floor.cap_refusal():
        ap.error(reason)
    def git(*cmd):
        return subprocess.check_output(["git", *cmd], cwd=floor.ROOT, text=True).strip()
    sha = git("rev-parse", "HEAD")
    if sha != git("rev-parse", "origin/dev") or git("status", "--porcelain", "--untracked-files=normal"):
        ap.error("capture from a fresh checkout of the fetched dev tip")

    pairs = [(d, n) for d in sorted({2, 7, 14, args.spend_layers}) for n in (1, WORST[d])]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    record = dict(git_rev=sha, role="floor device", model=model, kernel=platform.release(),
                  rustc=subprocess.check_output(["rustc", "-V"], cwd=floor.RUST, text=True).strip(),
                  memory_max_B=floor.MEMORY_CAP_BYTES, captured_utc=stamp,
                  reference_height=args.reference_height, reference_hash=args.reference_hash,
                  reference_spend_layers=args.spend_layers, thermal_start=floor.thermal())
    cpufreq = Path("/sys/devices/system/cpu/cpu0/cpufreq")
    record["max_clock_kHz"] = int((cpufreq / "scaling_max_freq").read_text())
    record["governor"] = (cpufreq / "scaling_governor").read_text().strip()
    cargo = ["cargo", "test", "--locked", "--release", "-p", "shekyl-verify-cost",
             "-j2", "--test", "block_connect_pins"]
    pins = subprocess.run(floor.capped(cargo), cwd=floor.RUST, text=True,
                          stdout=subprocess.PIPE, check=True)
    if not re.search(r"test result: ok\. [1-9]\d* passed; 0 failed; 0 ignored; 0 measured; 0 filtered out", pins.stdout):
        raise ValueError("the unfiltered fixture pins did not run")
    with tempfile.TemporaryDirectory() as directory:
        criteria = Path(directory)
        env = {**os.environ, "CRITERION_HOME": directory,
               "SHEKYL_ZONE_RSS_LOG": str(criteria / "rss.tsv"),
               "SHEKYL_SWEEP_FILL": ",".join(f"{d}:{n}" for d, n in pairs),
               "SHEKYL_ZONE_BUDGETS": ",".join(map(str, BUDGETS))}
        env.pop("SHEKYL_DEPTH_SWEEP", None)
        cmd = ["cargo", "bench", "--locked", "-j2", "-p", "shekyl-verify-cost", "--bench",
               "block_connect_verify", "--", "^(block_connect_pow/|block_connect_sweep_fill/zone_)",
               "--noplot"]
        record["thermal"] = []
        finished = threading.Event()

        def sample():
            while not finished.wait(60):
                record["thermal"].append(dict(utc=datetime.now(timezone.utc).isoformat(),
                                              **floor.thermal()))

        sampler = threading.Thread(target=sample)
        sampler.start()
        try:
            subprocess.run(floor.capped(cmd), cwd=floor.RUST, env=env, check=True)
        finally:
            finished.set()
            sampler.join()
        record["randomx"], record["fills"] = readings(criteria, pairs)
    record["thermal_end"] = floor.thermal()
    target = Path(floor.OUT_DIR, f"gap7_zone_fill_{stamp}.json")
    with target.open("x") as output:
        json.dump(record, output, indent=2)
        output.write("\n")
    print(target.name)


if __name__ == "__main__":
    main()
