#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

"""Summarize BA-T49 residential transport attempts, retaining failures and coverage."""

import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
from statistics import median

from gap7_zone_capture import BUDGETS


def quantile(ordered, probability):
    """Empirical inverse CDF, so the lower one percent is the minimum for n < 100."""
    return ordered[math.ceil(probability * len(ordered)) - 1]


def summarize(attempts):
    groups = defaultdict(list)
    seen = set()
    for row in attempts:
        phase = row["phase"]
        if phase not in ("unshaped", "control"):
            continue
        pct = row["target_missing_pct"]
        group = (phase, row["budget_B"], row["direction"], pct)
        if (group[1] not in BUDGETS or group[2] not in ("down", "up") or pct not in (0, 1, 10)
                or row["mode"] != ("compact" if pct else "cold")):
            raise ValueError(f"unknown profile {group}")
        identity = (*group, row["peer"], row["window"])
        if identity in seen:
            raise ValueError(f"duplicate attempt {identity}")
        seen.add(identity)
        if row["status"] not in ("failed", "ok"):
            raise ValueError(f"unknown attempt outcome {identity}")
        if row["status"] == "ok":
            elapsed = row["elapsed_to_ack_s"]
            if not math.isfinite(elapsed) or elapsed <= 0:
                raise ValueError(f"invalid completion time {identity}")
            if pct == 0 and (row["sender_frames_B"] != row["budget_B"] or row["reverse_frame_B"]):
                raise ValueError(f"cold payload does not match its budget {identity}")
        groups[group].append(row)
    output = []
    for (phase, size, direction, pct), rows in sorted(groups.items()):
        completed = [r for r in rows if r["status"] == "ok"]
        item = dict(phase=phase, budget_B=size, direction=direction, target_missing_pct=pct,
                    attempts=len(rows), completed=len(completed), failed=len(rows)-len(completed),
                    successful_peers=sorted({r["peer"] for r in completed}),
                    dates_utc=sorted({r["utc"][:10] for r in completed}),
                    windows=len({r["window"] for r in rows}))
        if completed:
            elapsed = sorted(r["elapsed_to_ack_s"] for r in completed)
            item["transport_completion_s"] = dict(median=median(elapsed), p90=quantile(elapsed, .9),
                                                   worst=elapsed[-1])
            if pct:
                item["observed_missing_pct_of_listed_tx_bytes"] = (
                    100 * sum(r["missing_tx_B"] for r in completed) / sum(r["listed_tx_B"] for r in completed))
            else:
                rates = sorted(size / t for t in elapsed)
                slow = quantile(rates, .01)
                item["effective_Bps"] = dict(median=median(rates), p10=quantile(rates, .1), p01=slow,
                                              worst=rates[0])
                item["cold_seconds_at_p10_rate"] = size / quantile(rates, .1)
                item["keep_up"] = []
                # Section-body sizes are the zone table's year-10 and year-30 scenarios.
                for section_bytes in (0, 800000, 2500000):
                    needed = (size + section_bytes) / 120
                    item["keep_up"].append(dict(additional_section_B=section_bytes,
                                                required_Bps=needed, catch_up_Bps=1.5 * needed,
                                                p01_minus_required_Bps=slow-needed,
                                                p01_minus_catch_up_Bps=slow-1.5*needed))
        output.append(item)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("attempts", type=Path, help="role-only attempt JSONL from one residential line")
    args = parser.parse_args()
    with args.attempts.open() as stream:
        rows = summarize(json.loads(line) for line in stream if line.strip())
    if not rows:
        parser.error("no unshaped or control-day attempts")
    print(json.dumps(dict(scope="Transport calibration; percentiles over completed attempts",
                          units="decimal bytes and seconds, Pi start through acknowledgment",
                          rows=rows), indent=2))


if __name__ == "__main__":
    main()
