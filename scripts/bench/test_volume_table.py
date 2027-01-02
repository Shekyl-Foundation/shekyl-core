# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

"""Negative controls for the J decision table and its matched accounting."""

import csv
import unittest
from itertools import product
from pathlib import Path

import volume_table as j


class PublishedGrid(unittest.TestCase):
    """The public medians must cover the experiment even without the private raw paths."""

    def rows(self, name, fields, expected):
        source = Path(__file__).resolve().parents[2] / "docs/design/data/volume" / (name + ".tsv")
        with source.open() as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        self.assertCountEqual(
            [tuple(row[key] for key in fields) for row in rows],
            [tuple(map(str, key)) for key in expected],
        )
        return rows

    def test_annual_and_snapshot_paths(self):
        fields = ("zone_B", "w_ref", "arm", "path", "year")
        baseline = set()
        signals = set()
        actors = set()
        for z, arm in product(j.PLACES, j.ARMS):
            case = (z, j.PLACES[z], arm)
            years = range(1, 136 if z in j.LONG else 31)
            baseline.update((*case, p, y) for p, y in product(("Honest", "Stuffed"), years))
            signals.update((*case, p, y) for p, y in product(j.PATHS, j.SNAPSHOTS))
            signals.update((*case, p, y) for p, y in product(("Honest", "Step", "Cycle"), (2, 3, 4)))
            actors.update((*case, "Public", y, h) for y, h in product(j.SNAPSHOTS, j.SHARES))
            if arm == "A":
                for path, year in product(j.OWNERS, j.SNAPSHOTS):
                    signals.add((*case, path, year))
                    actors.add((*case, path, year, j.OWNERS[path]))
        self.rows("life", fields, baseline)
        for row in self.rows("signals", fields, signals):
            if row["arm"] != "A":
                self.assertEqual(float(row["multiplier"]), 1)
                self.assertEqual(float(row["high_pct"]) + float(row["low_pct"]), 0)
        self.rows("miners", (*fields, "share_pct"), actors)

    def test_market_cost_limits(self):
        self.rows(
            "ceilings",
            ("zone_B", "w_ref", "year", "limit_B"),
            {
                (z, ref, y, limit)
                for z, ref in j.PLACES.items()
                for y in j.SNAPSHOTS
                for limit in (148614, z // 2 - 1386)
            },
        )


class Comparison(unittest.TestCase):
    def test_grid(self):
        cells = list(j.grid())
        self.assertEqual(len(set(cells)), 540)
        self.assertEqual(sum(c[-1] for c in cells), 27540)
        self.assertEqual(sum(c[-1] == 135 for c in cells), 108)

    def test_paired_keys_and_supply(self):
        row = dict(
            index=4,
            zone=1911096,
            ref=3000,
            seed=1,
            year=1,
            arm="A-honest",
            path="Honest",
            bpy=j.BPY,
            emission=1000,
            staker=10,
            public=0,
            public_paid=0,
            fees=11,
            withheld=4,
            sum=dict(
                owners=[1, 2, 3],
                cold_loss=0,
                generated=1000,
                penalty=0,
                forfeited=5,
                pool=1,
                low=0,
                high=6,
                own=0,
                own_fees=0,
            ),
        )
        case = ("A", "Honest", 1, 1911096, 1)
        j.validate([row], 4, case)
        for change in [
            dict(seed=2),
            dict(year=2),
            dict(ref=1500),
            dict(path="Public"),
            dict(emission=999),
            dict(withheld=12),
            dict(public_paid=3),
            dict(sum=row["sum"] | {"cold_loss": 0.1}),
        ]:
            with self.subTest(change=change), self.assertRaises(AssertionError):
                j.validate([row | change], 4, case)

    def test_a_missing_sponsor_ratio_stays_missing(self):
        self.assertEqual(j.render([None, 4, 5], False), "NA")
        self.assertEqual(j.render([1, 0, 4], True), "1 [0,4]")
        with self.assertRaises(AssertionError):
            j.render([1, 2, float("nan")], False)

    def test_penalty_is_new_mint_and_pool_is_a_fee_transfer(self):
        r = dict(
            emission=90,
            staker=10,
            fees=20,
            withheld=7,
            asymptote=1000,
            sum=dict(pool=2, penalty=10, generated=600, burn_rate=0),
        )
        result = j.annual(r, [500, 700])
        self.assertEqual(result["minted"], 100 / j.COIN)
        self.assertEqual(result["miner_pct"], 93)
        self.assertEqual(result["staker_pct"], 22)
        self.assertEqual(result["destroyed_pct"], 5)
        self.assertEqual(result["emitted_pct"], 60)

    def test_public_funder_and_own_block_costs(self):
        base = dict(sum=dict(owners=[100 * j.COIN, 0, 0]))
        sums = dict(owners=[120 * j.COIN, 0, 0], own_fees=0, cold_loss=0)
        public = j.actor(dict(sum=sums, public_paid=3 * j.COIN), base, 1)
        self.assertEqual(public["gain_pct"], 20)
        self.assertEqual(public["if_funded_pct"], 17)
        sums.update(own_fees=3 * j.COIN, cold_loss=2)
        private = j.actor(dict(sum=sums, public_paid=0), base, 1)
        self.assertEqual(private["gain_pct"], 17)
        self.assertEqual(private["after_cold_pct"], 15)

    def test_ten_seat_ceiling_in_the_same_book(self):
        b = dict(
            size=23,
            sizes=[23],
            zone=300000,
            w_ref=3000,
            year=10,
            limit=148614,
            life=26,
            target=dict(
                book=dict(min=3, pairs=69),
                holder_floor=3,
                issued_service=dict(bytes_per_block=100),
                cost_ceiling_skl_per_seat_epoch=0.5,
                ten_floor_net_skl_at_ceiling=-26,
            ),
        )
        [(_, costs)] = j.ceilings([b])
        self.assertAlmostEqual(costs["ten"], 0.4)
        b["target"]["ten_floor_net_skl_at_ceiling"] = None
        [(_, missing)] = j.ceilings([b])
        self.assertIsNone(missing["ten"])


if __name__ == "__main__":
    unittest.main()
