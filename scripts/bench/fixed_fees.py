# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

"""Read the matched histories in FIXED_RELEASE_FEES.md. Never score a cell."""

import argparse
import csv
import hashlib
import json
from collections import defaultdict
from itertools import product
from math import expm1, isfinite
from pathlib import Path

from volume_table import BPY, COIN, GB, SEEDS, SHARES, render

DIRECT = (0, 25, 50, 75, 90, 100)
PLACES = {300000: 3000, 956241: 735, 1323500: 1500, 1911096: 3000}
YEARS = (1, 5, 10, 20, 30, 60, 135)
SHOCKS = (2, 10, 30)
BASIS = ("Current", "Unity", "Flat")
KEYS = ("zone_B", "w_ref", "floor", "destroy", "staker_pct")
SHEETS = {
    "income": ("year",),
    "listing": ("year",),
    "demand": ("year", "event"),
    "padding": ("year", "path", "hash_pct", "credit_pct"),
    "timing": (),
}


def grid():
    for z in PLACES:
        options = [("Current", True)] if z == 300000 else product(BASIS, (True, False))
        for basis, destroy in options:
            for seed in SEEDS:
                yield z, basis, destroy, seed


def allocations(zone, destroy):
    if destroy:
        yield 0, "shipped"
    if zone != 300000:
        yield from enumerate(DIRECT, 1)


def private(h, mode):
    return f"Private({h}, {mode})"


def expected():
    for y in range(1, 136):
        yield "Honest", y
        if y in YEARS:
            yield "Public", y
            for h, fee in product(SHARES, ("None", "RelayFloor")):
                yield private(h, fee), y
        if y in SHOCKS:
            yield "Step", y
            yield "Boom", y
            yield "Bust", y + 1


def check_receipts(r, blocks):
    left = r["fees"] - r["destroyed"]
    assert left >= 0 and r["destroyed"] >= 0
    assert len(r["pool"]) == len(DIRECT) + 1 and 0 <= r["pool"][0] <= left
    for share, paid in zip(DIRECT, r["pool"][1:], strict=True):
        # At most one atomic unit lost per block to the allocation floor.
        gap = left * share - paid * 100
        assert 0 <= gap < 100 * blocks and (share not in (0, 100) or gap == 0)


def validate(rows, index, destroy):
    paths = {(r["case"], r["year"]): r for r in rows}
    assert len(paths) == len(rows) and set(paths) == set(expected()), index
    for (case, y), row in paths.items():
        assert row["index"] == index
        s = row["sums"]
        assert len(s["owners"]) == len(SHARES)
        check_receipts(s["all"], BPY)
        for h, r in zip(SHARES, s["owners"], strict=True):
            check_receipts(r, BPY * h // 100)
        assert 0 <= s["cost"] <= s["all"]["fees"]
        if case.endswith("None)"):
            assert s["cost"] == 0
        if not case.startswith(("Public", "Private")):
            assert s["cost"] == s["extra"] == 0
        if not destroy:
            assert row["burned"] == s["all"]["destroyed"] == 0
        assert (row["edge"] is not None) == (case == "Honest" and y in YEARS)
        assert (s["closes"] > 0) == (y in (10, 30))
        assert len(s["old"]) == len(DIRECT) + 1
        previous = paths["Boom" if case == "Bust" else "Honest", y - 1] if y > 1 else {}
        assert (
            row["generated"] == previous.get("generated", 0) + s["emission"] + s["all"]["miner_emission"]
        )
        assert row["burned"] == previous.get("burned", 0) + s["all"]["destroyed"]
        assert row["bytes"] == previous.get("bytes", 0) + row["added"]
        assert 0 <= row["burned"] < row["generated"]
    return paths


def read(source):
    digest = hashlib.sha256()
    cells = {}
    flat = set()
    for i, key in enumerate(grid()):
        z, basis, destroy, seed = key
        records = defaultdict(list)
        for line in (source / f"cell-{i}.log").read_bytes().splitlines():
            tag, _, raw = line.partition(b" ")
            if tag in (b"FEE", b"FLOW"):
                digest.update(line + b"\n")
                records[tag].append(json.loads(raw))
        [head] = records[b"FEE"]
        if basis == "Flat":
            assert head["floor"].startswith("Flat(") and head["floor"].endswith(")")
            flat.add(int(head["floor"][5:-1]))
        else:
            assert head["floor"] == basis
        assert head == dict(
            index=i,
            zone=z,
            ref=PLACES[z],
            seed=seed,
            floor=head["floor"],
            destroy=destroy,
            bpy=BPY,
            shares=list(DIRECT),
            owners=list(SHARES),
            spacing=120,
            epoch=10000,
            window=26,
        )
        cells[key] = validate(records[b"FLOW"], i, destroy)
    [rate] = flat
    assert rate > 0
    return cells, rate, digest.hexdigest()


def miner(r, slot):
    return r["miner_emission"] + r["fees"] - r["destroyed"] - r["pool"][slot]


def stake(row, slot):
    s = row["sums"]
    return s["emission"] + s["all"]["pool"][slot]


def ratio(n, d):
    return 100 * n / d if d else None


def delta(n, d):
    return ratio(n - d, d)


def income(r, slot, control):
    s, c = r["sums"], control["sums"]
    a = s["all"]
    total = stake(r, slot)
    paid = miner(a, slot)
    received = paid - a["miner_emission"]
    assert total + paid + a["destroyed"] == s["emission"] + a["miner_emission"] + a["fees"]
    return dict(
        emission=s["emission"] / COIN,
        pool=a["pool"][slot] / COIN,
        staker=total / COIN,
        emission_pct=ratio(s["emission"], total),
        pool_pct=ratio(a["pool"][slot], total),
        archive_GB=r["bytes"] / GB,
        added_GB=r["added"] / GB,
        pay_GB=total * GB / COIN / r["bytes"],
        pay_added_GB=total * GB / COIN / r["added"],
        old_shard=s["old"][slot] / COIN if s["closes"] else None,
        closes=s["closes"],
        miner=paid / COIN,
        miner_fees=received / COIN,
        miner_delta_pct=delta(paid, miner(c["all"], 0)),
        gross_fee_pct=ratio(a["fees"], paid),
        miner_fee_pct=ratio(received, paid),
        standard=s["quotes"] / BPY / COIN,
        users=s["users"] / BPY,
        beyond=s["beyond"],
        destroyed=a["destroyed"] / COIN,
        cumulative_destroyed=r["burned"] / COIN,
        supply=(r["generated"] - r["burned"]) / COIN,
    )


def demand(row, base, slot):
    pay = stake(row, slot)
    old = stake(base, slot)
    return dict(
        users=row["sums"]["users"] / BPY,
        staker=pay / COIN,
        delta_pct=delta(pay, old),
        pay_GB=pay * GB / COIN / row["bytes"],
        pay_GB_delta_pct=delta(pay * base["bytes"], old * row["bytes"]),
        standard_delta_pct=delta(row["sums"]["quotes"], base["sums"]["quotes"]),
    )


def edge_income(edge, split, destroy, plus):
    cost, shipped = edge["plus" if plus else "full"]
    left = edge["tx"] * (edge["count"] + int(plus)) - (cost if destroy else 0)
    return left - (shipped if split == "shipped" else left * split // 100)


def listing(edge, split, destroy):
    before = edge_income(edge, split, destroy, False)
    extra = edge_income(edge, split, destroy, True) - before
    penalty = edge["past"]
    net = None if penalty is None else extra - penalty
    assert not edge["listed"] or penalty is not None
    out = dict(
        bodies_B=edge["bodies"],
        sends=edge["count"],
        full_fees=before / COIN,
        next_fee=extra / COIN,
        penalty=None if penalty is None else penalty / COIN,
        next_net=None if net is None else net / COIN,
        template_lists=int(edge["listed"]),
        miner_whole=None if net is None else int(net >= 0),
    )
    # Same 1 Mbit/s illustration as J. Hold 10% of blocks and vary
    # missing bytes. A lost full block loses its fees as well as mint.
    for tag, fraction in (("compact", 0.01), ("cold", 1)):
        prob = -expm1(-0.9 * fraction * edge["bodies"] / 125000 / 120)
        loss = prob * (edge["reward"] + before)
        out[tag + "_loss"] = loss / COIN
        out[tag + "_net"] = (before - loss) / COIN
        # Solve (1 - prob) * (reward + retained fees) = reward.
        # The continuous share is informative even between grid points.
        pot = edge_income(edge, 0, destroy, False)
        out[tag + "_equal_pct"] = 100 * (1 - prob * edge["reward"] / ((1 - prob) * pot))
    return out


def actor(row, base, slot, h, credit):
    # Work in hundredths of atomic units for the proportional work share.
    def earnings(r):
        owners = r["sums"]["owners"]
        m = miner(owners[SHARES.index(h)], slot) if h else 0
        return 100 * m + credit * stake(r, slot)

    honest = earnings(base)
    change = earnings(row) - honest
    bill = 100 * row["sums"]["cost"]
    net = change - bill
    pool_change = stake(row, slot) - stake(base, slot)
    miner_change = change - credit * pool_change
    return dict(
        extra=row["sums"]["extra"] / BPY,
        honest=honest / (100 * COIN),
        cost=bill / (100 * COIN),
        back=change / (100 * COIN),
        net=net / (100 * COIN),
        cost_pct=ratio(bill, honest),
        back_pct=ratio(change, honest),
        net_pct=ratio(net, honest),
        credit_at_zero_pct=(bill - miner_change) / pool_change if pool_change > 0 else None,
    )


def timing(series, slot):
    # A fee-only reserve starts empty and earns nothing. Each prefix
    # limits the constant payment sustainable on every GB already held.
    available = exposure = emissions = 0
    rates = []
    total_rates = []
    minimum = 0
    first = None
    for y, r in enumerate(series, 1):
        fee = r["sums"]["all"]["pool"][slot]
        if fee > r["sums"]["emission"] and first is None:
            first = y
        emission = r["sums"]["emission"]
        emissions += emission
        # If emission must be paid now, no constant total rate below
        # this year's emission per GB can be obtained by saving fees.
        minimum = max(minimum, emission * GB / (COIN * r["bytes"]))
        available += fee
        exposure += r["bytes"]
        rates.append(available * GB / COIN / exposure)
        total_rates.append((available + emissions) * GB / COIN / exposure)
    level = min(rates)
    return dict(
        first=first,
        fee_level=level,
        binding_year=rates.index(level) + 1,
        emission_minimum=minimum,
        total_ceiling=min(total_rates),
    )


def measure(cells):
    out = {sheet: defaultdict(list) for sheet in SHEETS}
    for (z, basis, destroy, seed), rows in cells.items():
        control = cells[z, "Current", True, seed]
        history = [rows["Honest", y] for y in range(1, 136)]
        for slot, share in allocations(z, destroy):
            key = (z, PLACES[z], basis, int(destroy), share)
            clock = timing(history, slot)
            out["timing"][key].append(clock)
            for y in YEARS:
                base = history[y - 1]
                result = income(base, slot, control["Honest", y])
                saved = result["pool"] - clock["fee_level"] * result["archive_GB"]
                result.update(save=saved, save_pct=ratio(saved, result["pool"]))
                out["income"][(*key, y)].append(result)
                out["listing"][(*key, y)].append(listing(base["edge"], share, destroy))

                def record(path, h, c):
                    out["padding"][(*key, y, path, h, c)].append(actor(rows[path, y], base, slot, h, c))

                record("Public", 0, 0)
                for h in SHARES:
                    record("Public", 0, h)
                    record("Public", h, h)
                    for fee in ("None", "RelayFloor"):
                        record(private(h, fee), h, 0)
                        record(private(h, fee), h, h)
            for start in SHOCKS:
                for event in ("Step", "Boom", "Bust"):
                    y = start + int(event == "Bust")
                    out["demand"][(*key, y, event)].append(demand(rows[event, y], history[y - 1], slot))
    return out


def write(source, out, spread):
    if not __debug__:
        raise RuntimeError("Run with Python checks enabled")
    cells, rate, digest = read(source)
    out.mkdir(exist_ok=True, parents=True)
    for sheet, groups in measure(cells).items():
        columns = next(iter(groups.values()))[0].keys()
        with (out / (sheet + ".tsv")).open("w", newline="") as f:
            writer = csv.writer(f, delimiter="\t", lineterminator="\n")
            writer.writerow([*KEYS, *SHEETS[sheet], *columns])
            for key, rows in groups.items():
                assert len(rows) == 3
                assert all(isfinite(n) for row in rows for n in row.values() if n is not None)
                writer.writerow([*key, *(render([r[col] for r in rows], spread) for col in columns)])
    print("Tagged SHA-256", digest, "flat rate", rate)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--spread", action="store_true")
    args = parser.parse_args()
    write(args.source, args.out, args.spread)
