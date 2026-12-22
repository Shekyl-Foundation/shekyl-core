# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

"""Annual requirements on the fixed-release histories. See SECURITY_STORAGE_BUDGET.md."""

import argparse
import csv
from dataclasses import asdict, dataclass, fields
from fractions import Fraction
from math import ceil, isfinite
from pathlib import Path
from statistics import median

import fixed_fees as fees
from volume_table import BPY, COIN, GB, SEEDS
from zone_table import RESERVE

DIGEST = "d8ef2dde7f23749431d7ec0bff878679686f53356b59fffa67db3b79ea2d63cd"
ZONES = (956241, 1323500, 1911096)
YEARS = range(1, 136)
TARGETS_BP = (5, 10, 25, 50, 100)
BASES = ("Share15", "FeeGB50", "FeeGB90", "Year10", "Year30")
BASE = 50 * BPY
LOW = BPY * 276 // 100
START = 683
STANDARD = 4
MASK = 1000
REFERENCE = COIN // 25
HALF = fees.DIRECT.index(50) + 1
BUSTS = tuple(y + 1 for y in fees.SHOCKS)
PRICES = ("Shipped", *fees.BASIS)


@dataclass(frozen=True)
class Annual:
    # Atomic units, end-of-year bytes and actual annual receipts.
    supply: int
    miner: int
    staker: int
    miner_fees: int
    staker_fees: int
    archive: int
    sends: int

    def ratios(self):
        per_gb = 100 * GB / (self.supply * self.archive)
        return dict(
            security_pct=100 * self.miner / self.supply,
            storage_pct=100 * self.staker / self.supply,
            storage_pct_GB=per_gb * self.staker,
            emission_GB=self.staker * GB / (COIN * self.archive),
            paid_security_pct=100 * (self.miner + self.miner_fees) / self.supply,
            paid_storage_pct=100 * (self.staker + self.staker_fees) / self.supply,
            paid_storage_pct_GB=per_gb * (self.staker + self.staker_fees),
        )


def extract(source):
    cells, flat, digest = fees.read(source)
    if digest != DIGEST or flat != START:
        raise ValueError(f"Expected the #1977 archive, got {digest}, flat rate {flat}")
    print("Tagged SHA-256", digest)
    annual = {}
    for zone in ZONES:
        for price in PRICES:
            shipped = price == "Shipped"
            histories = [
                cells[zone, "Current" if shipped else price, shipped, s] for s in SEEDS
            ]
            for path, years in (("Honest", YEARS), ("Bust", BUSTS)):
                for year in years:
                    points = []
                    for series in histories:
                        row = series[path, year]
                        sums = row["sums"]
                        receipts = sums["all"]
                        slot = 0 if shipped else HALF
                        pool = receipts["pool"][slot]
                        if price == "Flat" and path == "Honest":
                            check_weight(year, row)
                        points.append(
                            Annual(
                                row["generated"] - row["burned"],
                                receipts["miner_emission"],
                                sums["emission"],
                                receipts["fees"] - receipts["destroyed"] - pool,
                                pool,
                                row["bytes"],
                                sums["users"],
                            )
                        )
                    annual[zone, price, path, year] = Annual(
                        *(
                            median(getattr(p, field.name) for p in points)
                            for field in fields(Annual)
                        )
                    )
    return annual


def weight(year, fee):
    # End-of-year weight from the flat probe, minus its four-byte fee.
    # The measured proof step occurs within year 13. Only the fee varint varies.
    return (14642 if year < 13 else 15282) - 4 + max(1, (fee.bit_length() + 6) // 7)


def quote(year, rate):
    fee = 0
    while True:
        product = STANDARD * rate * weight(year, fee)
        new = ((product + MASK - 1) // MASK) * MASK
        if new == fee:
            return fee
        fee = new


def check_weight(year, row):
    expected = quote(year, START)
    if edge := row["edge"]:
        assert edge["tx"] == expected and edge["bodies"] == edge["count"] * weight(
            year, expected
        )
    mean = row["sums"]["quotes"] / BPY
    if year == 1:
        assert mean < expected
    elif year == 13:
        assert quote(12, START) < mean < expected
    else:
        assert mean == expected


def rate_for(year, annual):
    """Least whole Economy rate funding the requirement at Standard and 50 sends."""
    lo, hi = 0, 1
    while BASE * quote(year, hi) < annual:
        hi *= 2
    while lo < hi:
        mid = (lo + hi) // 2
        if BASE * quote(year, mid) >= annual:
            hi = mid
        else:
            lo = mid + 1
    return lo


def slots(zone, year):
    # Confirm even the widest fee varint leaves the same number of whole sends.
    count = (zone - RESERVE) // weight(year, 0)
    assert count == (zone - RESERVE) // weight(year, 2**64 - 1)
    return count


def security(a, bp):
    return max(0, ceil(Fraction(bp * a.supply, 10000)) - a.miner)


def storage_rates(zone, series):
    # Preserve the published median of the per-seed reserve calculations.
    # Summing annual medians first would change the sustainable rate.
    timing = (
        Path(__file__).resolve().parents[2] / "docs/design/data/fixed_fees/timing.tsv"
    )
    with timing.open() as stream:
        rates = {
            "FeeGB" + r["staker_pct"]: Fraction(r["fee_level"]) * COIN / GB
            for r in csv.DictReader(stream, delimiter="\t")
            if int(r["zone_B"]) == zone
            and r["floor"] == "Current"
            and r["destroy"] == "0"
            and r["staker_pct"] in ("50", "90")
        }
    for year in (10, 30):
        a = series[year]
        rates[f"Year{year}"] = Fraction(a.staker + a.staker_fees, a.supply)
    return rates


def storage(a, basis, rates, pct=50):
    if basis == "Share15":
        # Staker income S + f must cover 15% of M + S + f / share.
        return max(
            0, ceil(Fraction(15 * a.miner - 85 * a.staker, 100 - 15 * (100 // pct)))
        )
    scale = a.archive if basis.startswith("FeeGB") else a.supply
    return max(0, ceil(rates[basis] * scale) - a.staker)


def requirement(a, zone, year, gap, pct):
    gross = gap * (100 // pct)
    row = dict(
        gap=gap / COIN,
        recipient_pct=pct,
        sends_at_004=gross / (REFERENCE * BPY),
        sends_at_010=gross / ((COIN // 10) * BPY),
    )
    for name, sends in (
        ("low", LOW),
        ("base", BASE),
        ("full", BPY * slots(zone, year)),
    ):
        amount = gross / sends
        row[name] = amount / COIN
        row[name + "_reward_pct"] = 100 * amount * BPY / (a.miner + a.staker)
        row[name + "_x004"] = amount / REFERENCE
    return row


def tail(a, bp):
    # A new payment also enlarges the supply to which the target applies.
    delta = max(0, ceil(Fraction(bp * a.supply - 10000 * a.miner, 10000 - bp)))
    return dict(
        target_per_block=a.supply * bp / (10000 * COIN * BPY),
        extra_year=delta / COIN,
        miner_per_block=(a.miner + delta) / (COIN * BPY),
        extra_supply_pct=100 * delta / a.supply,
    )


def funding(a, bp, basis, rates, amount):
    # Net room in each budget at the stated gross annual fees.
    half = amount // 2
    mine = a.miner + half - ceil(Fraction(bp * a.supply, 10000))
    if basis == "Share15":
        store = (
            a.staker + half - ceil(Fraction(15 * (a.miner + a.staker + amount), 100))
        )
    else:
        scale = a.archive if basis.startswith("FeeGB") else a.supply
        store = a.staker + half - ceil(rates[basis] * scale)
    return mine / COIN, store / COIN


def price_comparison(a, bp, basis, rates):
    # Each historic price uses its own listings, supply, archive and penalties.
    required = 2 * max(security(a, bp), storage(a, basis, rates))
    return (a.miner_fees + a.staker_fees - required) / COIN


def seats(a, pool):
    # Annual resource ceiling at three market holders on the year-end stock.
    shards = a.archive // 3_000_000
    return (a.staker + pool) * 10_000 / (COIN * 3 * shards * BPY)


def write_rows(path, rows):
    with path.open("w", newline="") as out:
        writer = csv.writer(out, delimiter="\t", lineterminator="\n")
        fields = tuple(rows[0])
        writer.writerow(fields)
        for row in rows:
            assert tuple(row) == fields and all(
                isfinite(v) for v in row.values() if isinstance(v, float)
            )
            writer.writerow(
                f"{v:.12g}" if isinstance(v, float) else v for v in row.values()
            )


def history_rows(annual):
    return [
        dict(zone_B=z, price=p, path=h, year=y, **asdict(a), **a.ratios())
        for (z, p, h, y), a in annual.items()
    ]


def read_history(path):
    with path.open() as stream:
        annual = {}
        for row in csv.DictReader(stream, delimiter="\t"):
            key = (int(row["zone_B"]), row["price"], row["path"], int(row["year"]))
            if key in annual:
                raise ValueError(f"Repeated history {key}")
            annual[key] = Annual(*(int(row[field.name]) for field in fields(Annual)))
    expected = {
        (z, p, path, y)
        for z in ZONES
        for p in PRICES
        for path, years in (("Honest", YEARS), ("Bust", BUSTS))
        for y in years
    }
    if annual.keys() != expected:
        raise ValueError("Expected all honest and bust observations from #1977")
    return annual


def calculate(annual):
    tables = dict(
        history=history_rows(annual),
        security=[],
        storage=[],
        curves=[],
        summary=[],
        bust=[],
    )
    for zone in ZONES:
        series = {y: annual[zone, "Current", "Honest", y] for y in YEARS}
        rates = storage_rates(zone, series)
        for y, a in series.items():
            key = dict(zone_B=zone, year=y, full_sends=slots(zone, y))
            for bp in TARGETS_BP:
                for pct in (50, 100):
                    row = requirement(a, zone, y, security(a, bp), pct)
                    tables["security"].append(dict(**key, bp=bp, **row, **tail(a, bp)))
            for basis in BASES:
                for pct in (50, 100):
                    gap = storage(a, basis, rates, pct)
                    row = requirement(a, zone, y, gap, pct)
                    tables["storage"].append(dict(**key, basis=basis, **row))
        for bp in TARGETS_BP:
            for basis in BASES:
                compare(annual, series, rates, tables, zone, bp, basis)
    return tables


def spans(years):
    ranges = []
    for y in years:
        if ranges and y == ranges[-1][1] + 1:
            ranges[-1][1] = y
        else:
            ranges.append([y, y])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges) or "NA"


def compare(annual, series, rates, tables, zone, bp, basis):
    key = dict(zone_B=zone, bp=bp, basis=basis)
    rate = START
    rows = []
    first = {}
    for year, a in series.items():
        required = 2 * max(security(a, bp), storage(a, basis, rates))
        minimum = rate_for(year, required)
        rate = max(rate, minimum)
        send = quote(year, rate)
        row = dict(
            **key,
            year=year,
            need_send=required / (BASE * COIN),
            min_rate=minimum,
            rate=rate,
            standard=send / COIN,
            excess=(send * BASE - required) / COIN,
        )
        row["bust_seat"] = seats(a, send * 15 * BPY // 2)
        if security(a, bp):
            first.setdefault("gap", year)
        for name, count in (
            ("low", LOW),
            ("tenth", BASE // 10),
            ("base", BASE),
            ("full", BPY * slots(zone, year)),
        ):
            gross = count * send
            mine, store = funding(a, bp, basis, rates, gross)
            row[name + "_miner"] = mine
            row[name + "_staker"] = store
            if gross // 2 > a.miner:
                first.setdefault(name, year)
        for price in fees.BASIS:
            alt = annual[zone, price, "Honest", year]
            row[price] = price_comparison(alt, bp, basis, rates)
            if alt.miner_fees > alt.miner:
                first.setdefault(price, year)
        rows.append(row)
        if year in BUSTS:
            bust = annual[zone, "Current", "Bust", year]
            pool = send * bust.sends // 2
            record = dict(
                **key, year=year, sends=bust.sends / BPY, scheduled=seats(bust, pool)
            )
            for price in PRICES:
                alt = annual[zone, price, "Bust", year]
                record[price] = seats(alt, alt.staker_fees)
            tables["bust"].append(record)
    tables["curves"].extend(rows)
    summary = dict(
        **key,
        first_gap=first["gap"],
        rate_min=rows[0]["rate"],
        rate_max=rows[-1]["rate"],
    )
    for name in ("low", "tenth", "base", "full", *fees.BASIS):
        summary[name + "_fees_lead"] = first.get(name, "NA")
    for name in fees.BASIS:
        for sign, label in ((-1, "under"), (1, "over")):
            summary[name + "_" + label] = spans(
                [r["year"] for r in rows if sign * r[name] > 0]
            )
    tables["summary"].append(summary)


def write(annual, out):
    out.mkdir(parents=True, exist_ok=True)
    for name, rows in calculate(annual).items():
        write_rows(out / (name + ".tsv"), rows)
        print(name, len(rows))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with Python checks enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "source", type=Path, help="directory of #1977 logs or derived history.tsv"
    )
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    reader = read_history if args.source.is_file() else extract
    write(reader(args.source), args.out)
