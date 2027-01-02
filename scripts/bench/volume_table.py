# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

"""Reconcile and tabulate the matched paths in VOLUME_SIGNAL_DECISION_TABLE.md."""

import argparse
import csv
import hashlib
import json
from collections import defaultdict
from itertools import product
from math import isfinite
from pathlib import Path
from statistics import median

from zone_table import COIN, DAY, GB, validate_books

PLACES = {300000: 3000, 637956: 370, 956241: 735, 1323500: 1500, 1911096: 3000}
LONG = {300000, 1323500, 1911096}
ARMS = ("A", "B", "C1 all", "C1 graduated up", "C1 graduated down", "C1 flat 50 %")
PATHS = ("Honest", "Stuffed", "Public", "Step", "Cycle")
SHARES = (1, 10, 30)
OWNERS = {f"Owner({p}, {fee})": p for p, fee in product(SHARES, ("RelayFloor", "None"))}
SNAPSHOTS = (1, 10, 30)
SEEDS = (1, 2, 3)
BPY = 365 * DAY
SCALE = 10**6


def grid():
    pairs = list(product(ARMS, PATHS)) + [("A", name) for name in OWNERS]
    for (arm, path), seed, zone in product(pairs, SEEDS, PLACES):
        years = 135 if zone in LONG and path in ("Honest", "Stuffed") else 30
        yield arm, path, seed, zone, years


def validate(rows, index, case):
    arm, path, seed, zone, years = case
    label = ("A-stuffed" if path == "Stuffed" else "A-honest") if arm == "A" else arm
    assert len(rows) == years, (index, len(rows), years)
    generated = 0
    for year, r in enumerate(rows, 1):
        assert (r["index"], r["zone"], r["ref"], r["seed"], r["year"], r["arm"], r["path"]) == (
            index,
            zone,
            PLACES[zone],
            seed,
            year,
            label,
            path,
        ), (index, year)
        s = r["sum"]
        generated += r["emission"] + s["penalty"]
        assert generated == s["generated"] and r["bpy"] == BPY
        assert 0 <= r["staker"] <= r["emission"] and len(s["owners"]) == len(SHARES)
        assert 0 <= s["own_fees"] + r["public_paid"] <= r["fees"]
        assert 0 <= s["pool"] <= r["withheld"] <= r["fees"]
        assert 0 <= s["penalty"] <= s["forfeited"]
        if arm == "C1 all":
            assert s["penalty"] == s["forfeited"]
        if arm in ("A", "B"):
            assert s["penalty"] == 0
        if arm != "A":
            assert s["low"] == s["high"] == 0 and s["multiplier"] == BPY * SCALE
        assert min(s["low"], s["high"]) >= 0 and s["low"] + s["high"] <= BPY
        assert isfinite(s["cold_loss"]) and s["cold_loss"] >= 0
        if path not in OWNERS or not s["own"]:
            assert s["cold_loss"] == 0
        if path == "Public":
            assert (r["public"] > 0) == (r["public_paid"] > 0)
        if path != "Public":
            assert r["public"] == r["public_paid"] == 0
        if path not in OWNERS and path != "Stuffed":
            assert s["own"] == s["own_fees"] == 0
        if path.endswith("None)"):
            assert s["own_fees"] == 0


def read(source):
    digest = hashlib.sha256()

    def records(file, tag):
        for line in (source / file).read_text().splitlines():
            if line.startswith(tag + " "):
                digest.update((line + "\n").encode())
                yield json.loads(line[len(tag) + 1 :])

    paths = {}
    for i, case in enumerate(grid()):
        rows = list(records(f"j-{i}.log", "J"))
        validate(rows, i, case)
        for r in rows:
            paths[(*case[:4], r["year"])] = r
    shards = {}
    for i, (zone, ref) in enumerate(PLACES.items()):
        purses = list(records(f"j-{i}.log", "PURSE"))
        assert [p["purse"]["year"] for p in purses] == list(SNAPSHOTS)
        for p in purses:
            assert (p["zone"], p["w_ref"], p["arm"]) == (zone, ref, "honest")
            y = p["purse"]
            source_row = paths["A", "Honest", SEEDS[0], zone, y["year"]]
            assert y["archival_bytes"] == source_row["bytes"]
            shards[zone, ref, y["year"]] = y["closed_at_least_epochs_ago"][2]
    rails = list(records("rails.log", "RAIL"))
    assert [r["year"] for r in rails] == list(range(1, 136))
    books = list(records("books.log", "BOOK"))
    validate_books(books, shards)
    for b in books:
        target = b["target"]
        key = b["zone"], b["w_ref"], b["year"]
        assert target["book"]["pairs"] == 3 * shards[key] + target["book"]["extra"]
        assert target["issued_service"]["pairs"] == target["book"]["pairs"]
        assert b["life"] == 26
    edges = [r["generated"] for r in rails]
    assert all(0 < lo < hi for lo, hi in edges)
    assert all(a < b and c < d for (a, c), (b, d) in zip(edges, edges[1:]))
    return paths, edges, books, digest.hexdigest()


def annual(r, edges):
    s = r["sum"]
    minted = r["emission"] + s["penalty"]
    leg = dict(
        miner_emission=r["emission"] - r["staker"],
        fees_to_miner=r["fees"] - r["withheld"],
        staker_emission=r["staker"],
        pool=s["pool"],
        penalty=s["penalty"],
        destroyed=r["withheld"] - s["pool"],
    )
    assert sum(leg.values()) == minted + r["fees"]
    return dict(
        emitted_pct=100 * s["generated"] / r["asymptote"],
        low_path_pct=100 * edges[0] / r["asymptote"],
        high_path_pct=100 * edges[1] / r["asymptote"],
        minted=minted / COIN,
        **{k: v / COIN for k, v in leg.items()},
        **{k + "_pct": 100 * v / minted for k, v in leg.items()},
        burn_rate_pct=100 * s["burn_rate"] / BPY / SCALE,
        staker_pct=100 * (leg["staker_emission"] + leg["pool"] + leg["penalty"]) / minted,
        miner_pct=100 * (leg["miner_emission"] + leg["fees_to_miner"]) / minted,
    )


def miner_income(r):
    return r["emission"] - r["staker"] + r["fees"] - r["withheld"]


def indicators(r, base, edges):
    s = r["sum"]
    stakers = r["staker"] + s["pool"] + s["penalty"]
    before = base["sum"]
    uplift = miner_income(r) - miner_income(base)
    base_mint = base["emission"] + before["penalty"]
    base_pay = base["staker"] + before["pool"] + before["penalty"]
    assert r["asymptote"] == base["asymptote"]
    return dict(
        low_pct=100 * s["low"] / BPY,
        high_pct=100 * s["high"] / BPY,
        multiplier=s["multiplier"] / BPY / SCALE,
        standard=s["standard"] / COIN / BPY,
        standard_delta_pct=100 * (s["standard"] - before["standard"]) / before["standard"],
        users=r["users"] / BPY,
        user_delta=(r["users"] - base["users"]) / BPY,
        extra=(s["own"] + r["public"]) / BPY,
        effective_B=s["median"] / BPY,
        long_B=r["long"],
        block_B=s["weight"] / BPY,
        archive_GB=r["bytes"] / GB,
        pay_GB=stakers / COIN / (r["bytes"] / GB),
        **annual(r, edges),
        stakers=stakers / COIN,
        mint_delta_pct=100 * (r["emission"] + s["penalty"] - base_mint) / base_mint,
        staker_delta_pct=100 * (stakers - base_pay) / base_pay,
        penalty_withheld=s["forfeited"] / COIN,
        penalty_routed=s["penalty"] / COIN,
        all_miner_gain_pct=100 * (uplift - s["own_fees"]) / miner_income(base),
        sponsor_pct=100 * r["public_paid"] / uplift if r["public_paid"] and uplift > 0 else None,
        offered=r["demand"] / BPY,
        queue=r["queue"],
        daily_public=r["public"] / 365,
        daily_cost=r["public_paid"] / COIN / 365,
    )


def actor(r, base, share):
    slot = SHARES.index(share)
    s = r["sum"]
    initial = base["sum"]["owners"][slot]
    gross = s["owners"][slot] - initial
    net = gross - s["own_fees"]
    cost = r["public_paid"]
    return dict(
        honest=initial / COIN,
        own_fees=s["own_fees"] / COIN,
        public_cost=cost / COIN,
        gain=net / COIN,
        gain_pct=100 * net / initial,
        cold_loss=s["cold_loss"],
        after_cold_pct=100 * (net - s["cold_loss"] * COIN) / initial,
        if_funded_pct=100 * (net - cost) / initial,
    )


def ceilings(books):
    for b in books:
        large = b["sizes"][0]
        if b["size"] != large:
            continue
        t = b["target"]
        assert t["holder_floor"] == 3 and t["book"]["min"] == 3
        cost = t["cost_ceiling_skl_per_seat_epoch"]
        ten = t["ten_floor_net_skl_at_ceiling"]
        # Trace::margin is affine in cost for the same settled portfolio.
        cap = None if ten is None else cost + ten / (10 * b["life"])
        yield (
            (b["zone"], b["w_ref"], b["year"], b["limit"]),
            dict(
                ten=cap,
                large=cost,
                size=large,
                ten_net=ten,
                pairs=t["book"]["pairs"],
                section_B=t["issued_service"]["bytes_per_block"],
            ),
        )


def tables(paths, rails, books):
    sheets = defaultdict(lambda: defaultdict(list))
    for (arm, path, seed, zone, year), r in paths.items():
        base = paths[arm, "Honest", seed, zone, year]
        if path not in ("Step", "Cycle"):
            assert r["demand"] == base["demand"]
        key = (zone, PLACES[zone], arm, path, year)
        if path in ("Honest", "Stuffed"):
            sheets["life"][key].append(annual(r, rails[year - 1]))
        if year in SNAPSHOTS or (path in ("Honest", "Step", "Cycle") and year in (2, 3, 4)):
            sheets["signals"][key].append(indicators(r, base, rails[year - 1]))
        if year in SNAPSHOTS and (path == "Public" or path in OWNERS):
            shares = SHARES if path == "Public" else (OWNERS[path],)
            for share in shares:
                sheets["miners"][(*key, share)].append(actor(r, base, share))
    for key, values in ceilings(books):
        sheets["ceilings"][key].append(values)
    return sheets


def render(values, spread):
    assert len(values) == 3
    if None in values:
        return "NA"
    assert all(map(isfinite, values))
    mid = median(values)
    if spread:
        return f"{mid:.10g} [{min(values):.10g},{max(values):.10g}]"
    return f"{mid:.10g}"


def write(source, out, spread):
    if not __debug__:
        raise RuntimeError("Run with Python checks enabled")
    paths, rails, books, digest = read(source)
    sheets = tables(paths, rails, books)
    out.mkdir(exist_ok=True, parents=True)
    for name, groups in sheets.items():
        keys = ["zone_B", "w_ref", "arm", "path", "year"]
        if name == "ceilings":
            keys = ["zone_B", "w_ref", "year", "limit_B"]
        if name == "miners":
            keys.append("share_pct")
        columns = next(iter(groups.values()))[0].keys()
        with (out / f"{name}.tsv").open("w", newline="") as f:
            writer = csv.writer(f, delimiter="\t", lineterminator="\n")
            writer.writerow([*keys, *columns])
            for key, values in sorted(groups.items()):
                writer.writerow([*key, *(render([v[c] for v in values], spread) for c in columns)])
    print("SHA-256 of tagged readings", digest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--spread", action="store_true")
    args = parser.parse_args()
    write(args.source, args.out, args.spread)
