# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

"""Tabulate the two test probes. See docs/design/ZONE_DECISION_TABLE.md."""

import csv
import json
import sys
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path

COIN = 10**9
GB = 10**9
DAY = 720
RESERVE = 1386
# coupled::SEEDS, pinned independently of the probe output.
SEEDS = (0x5EED_1234, 0x1111_1111, 0x2222_2222)
tables = defaultdict(list)


def records(path, tag):
    prefix = tag + " "
    return [
        json.loads(line[len(prefix) :])
        for line in path.read_text().splitlines()
        if line.startswith(prefix)
    ]


def add(sheet, key, **values):
    tables[sheet].append(dict(zip(("zone_B", "w_ref", "year"), key, strict=True), **values))


def payments(key, h, extra):
    zone, ref, _ = key
    for label, q in zip(("quiet", "baseline"), extra["quotes"], strict=True):
        floor, standard = q["floor"], q["standard"]
        share = 100 * standard["one"][1] / q["reward"]
        for shape in ("one", "two"):
            weight, fee = standard[shape]
            add(
                "payments",
                key,
                rail=label,
                inputs=shape,
                layers=h["purse"]["spend_layers"],
                reward=q["reward"] / COIN,
                floor_B=floor[shape][0],
                standard_B=weight,
                floor=floor[shape][1] / COIN,
                floor_pct=100 * floor[shape][1] / q["reward"],
                standard=fee / COIN,
                standard_pct=100 * fee / q["reward"],
                amount_1pct=fee / 10**7,
                amount_01pct=fee / 10**6,
                amount_001pct=fee / 10**5,
                one_mark_pct="0.001" if share <= 0.001 else "0.01" if share <= 0.01 else "above",
            )
        n = (zone - RESERVE) // floor["one"][0]
        day = n * DAY * floor["one"][1] / COIN
        burn = q["burn"] / 10**6
        rho = (1 - h["sigma"] / 10**6) / (1 - burn)
        theta = standard["one"][0] / (4 * ref)
        add(
            "fill",
            key,
            rail=label,
            bodies=n,
            day=day,
            week=7 * day,
            miner_floor_day=day * burn,
            miner_floor_week=7 * day * burn,
            miner_bypass_day=0,
            miner_bypass_week=0,
            theta=theta,
            rho=rho,
            median_ratio_needed=(theta / rho) ** 0.5,
        )


def campaigns(key, extra):
    assert [a["share"] for a in extra["attacks"]] == [10, 30, 50]
    for attack in extra["attacks"]:
        base = attack["plain"]
        for mode in ("free", "floor"):
            a = attack[mode]
            gain = a["owed"] - base["owed"]
            fees = a["income"] - base["income"]
            add(
                "campaign",
                key,
                share_pct=attack["share"],
                mode=mode,
                base_mean=base["count"] / DAY,
                final_mean=a["count"] / DAY,
                own=a["own"],
                honest_delta=a["count"] - a["own"] - base["count"],
                gross_self=a["fees"],
                withheld=a["withheld"],
                emission_delta=gain - fees,
                miner_fee_delta=fees,
                net=gain - a["fees"],
            )


def economy(key, h, stuffed, bidder, extra):
    q = extra["quotes"][1]
    demand, served, fees = bidder["standard"]
    design = RESERVE + 30 * q["standard"]["two"][0]
    window = h["window"]
    add(
        "demand",
        key,
        median=h["median"],
        ltem=h["year"]["ltem"],
        zone_slots=(key[0] - RESERVE) // q["standard"]["one"][0],
        median_slots=(h["median"] - RESERVE) // q["standard"]["one"][0],
        design_B=design,
        design_GB_day=design * DAY / GB,
        design_archive_GB_day=30 * q["archive"] * DAY / GB,
        first_49_year=h["first"][0],
        first_50_year=h["first"][1],
        first_50_window_block=round(window[1] * h["bpy"]) if window else None,
        bidder_standard_pct=100 * served / demand,
        bidder_mean_fee=fees / served / COIN,
    )
    for cell in (h, stuffed):
        y = cell["year"]
        weight = cell["weight"] / cell["bpy"]
        reward = cell["emission"] / cell["bpy"]
        burn = cell["burn"] / cell["bpy"]
        add(
            "chain",
            key,
            arm=cell["arm"],
            block_B=weight,
            GB_day=weight * DAY / GB,
            bodies=y["carried"],
            own=y["own"],
            release=y["release_mean"],
            reward=reward,
            standard=y["standard_fee"],
            miner_fees=y["miner_fee"],
            miner_fee_pct=100 * y["miner_fee"] / reward,
            withheld_pct=100 * burn / reward,
            destroyed_pct=100 * (burn - y["staker_pool"]) / reward,
            archive_GB_day=y["bytes_a_day"] / GB,
            added_GB=y["bytes_a_day"] * 365 / GB,
            total_GB=y["archival_bytes"] / GB,
            skl_GB_year=y["staker_income_per_gb_year"],
        )


def validate_books(books, cells):
    # The fixed and zone-linked limits coincide in the inherited zone.
    expected = {(*cell, limit) for cell in cells for limit in (148_614, cell[0] // 2 - RESERVE)}
    groups = defaultdict(list)
    for b in books:
        groups[b["zone"], b["w_ref"], b["year"], b["limit"]].append(b)
    if groups.keys() != expected:
        raise ValueError(f"Unexpected or missing staking groups: {groups.keys() ^ expected}")
    for key, rows in groups.items():
        # Capacity is computed once per limit, before varying size or seed.
        sizes = rows[0]["sizes"]
        if any(row["sizes"] != sizes for row in rows):
            raise ValueError(f"Inconsistent claim capacities for {key}")
        want = Counter(product((1, 10, sizes[0]), SEEDS))
        got = Counter((row["size"], row["seed"]) for row in rows)
        if got != want:
            raise ValueError(f"Size/seed mismatch for {key}: missing {want - got}, extra {got - want}")


def book(b, honest):
    key = b["zone"], b["w_ref"], b["year"]
    r, a, r15, a15 = b["sizes"]
    t = b["target"]
    f = t["trace"]
    load = t["issued_service"]
    section = load["bytes_per_block"]
    body = 3193 + load["draws_per_block"] * 1397
    assert 80 <= section - body <= 81 + load["draws_per_block"] / 8
    assert t["holder_floor"] == 3 and t["book"]["min"] == 3
    assert f["fixed_fees"] == sum(
        tx["fee"] for tx in (f["send"], f["post"], f["exit"]["release"], f["exit"]["drain"])
    )
    persona = t["offered_weight_per_block"]
    block = honest[key]
    assert f["bond"] == 750_000_000 * b["size"]
    assert load["pairs"] == t["book"]["pairs"]
    assert t["book"]["pairs"] == 3 * block["purse"]["closed_at_least_epochs_ago"][2] + t["book"]["extra"]
    assert 10 < r <= a <= 4096 and r15 <= a15 <= 4096
    combined = (block["weight"] / block["bpy"] + section + persona) if persona is not None else None
    add(
        "staking",
        key,
        limit_B=b["limit"],
        shards=b["size"],
        seed=b["seed"],
        reserved_12=r,
        actual_12=a,
        reserved_15=r15,
        actual_15=a15,
        reserved_shard_epochs=r15 * 15,
        actual_shard_epochs=a15 * 15,
        bond=f["bond"] / COIN,
        send=f["send"]["fee"] / COIN,
        post=f["post"]["fee"] / COIN,
        release=f["exit"]["release"]["fee"] / COIN,
        drain=f["exit"]["drain"]["fee"] / COIN,
        fixed_to_bond=f["fixed_fees"] / f["bond"],
        claim_B=b["quote"]["weight"],
        claim=b["quote"]["fee"] / COIN,
        claim_to_bond=b["quote"]["fee"] / f["bond"],
        gross_12=b["gross"] / COIN,
        claim_pct=100 * b["quote"]["fee"] / b["gross"],
        claims=f["claims"],
        paid_epochs=f["claimed_epochs"],
        ceiling=t["cost_ceiling_skl_per_seat_epoch"],
        ten_net=t["ten_floor_net_skl_at_ceiling"],
        extra=t["book"]["extra"],
        pairs=load["pairs"],
        draws=load["draws_per_block"],
        retained_B=section - body,
        prunable_B=body,
        section_B=section,
        peak_B=load["peak_bytes"],
        section_pct=100 * section / b["zone"],
        persona_B=persona,
        persona_pct=100 * persona / b["zone"] if persona is not None else None,
        combined_GB_day=combined * DAY / GB if combined is not None else None,
    )


def main(source, out):
    if not __debug__:
        raise RuntimeError("Run with Python checks enabled")
    honest = {}
    for i in range(16):
        paths = [source / f"econ-{i + j}.log" for j in (0, 16, 32)]
        cells = [records(p, "ZONE") for p in paths]
        for h, s, b, extra in zip(*cells, records(paths[0], "EXTRA"), strict=True):
            key = h["zone"], h["w_ref"], extra["year"]
            for row, arm in ((h, "honest"), (s, "stuffed"), (b, "bidder")):
                assert key == (row["zone"], row["w_ref"], row["year"]["year"])
                assert row["arm"] == arm and row["bpy"] == 365 * DAY
            assert key not in honest
            honest[key] = h
            payments(key, h, extra)
            campaigns(key, extra)
            economy(key, h, s, b, extra)
    books = records(source / "book.log", "BOOK")
    assert set(honest) == {
        (z, w, y)
        for z in (300_000, 1_323_500, 1_911_096, 3_184_236)
        for w in (1000, 1500, 3000, 13235)
        for y in (1, 10, 30)
    }
    validate_books(books, honest)
    for b in books:
        book(b, honest)
    out.mkdir(exist_ok=True, parents=True)
    for sheet, rows in tables.items():
        with (out / f"{sheet}.tsv").open("w", newline="") as f:
            writer = csv.writer(f, delimiter="\t", lineterminator="\n")
            writer.writerow(rows[0])
            for row in sorted(rows, key=lambda r: (r["zone_B"], r["w_ref"], r["year"])):
                writer.writerow(
                    "NA" if v is None else f"{v:.10g}" if isinstance(v, float) else v
                    for v in row.values()
                )


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
