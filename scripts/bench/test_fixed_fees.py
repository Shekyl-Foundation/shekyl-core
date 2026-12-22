# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

"""Accounting, shock matching and coverage checks for fixed-release fees."""

import csv
from itertools import product
from pathlib import Path
import unittest

import fixed_fees as f


class Accounting(unittest.TestCase):
    def test_burn_is_deducted_once_before_splitting(self):
        row = dict(fees=105, destroyed=4, pool=[1, 0, 25, 50, 75, 90, 101], miner_emission=10)
        f.check_receipts(row, 1)
        self.assertEqual(f.miner(row, 5), 21)
        self.assertEqual(f.miner(row, 6), 10)
        for i in (2, 6):
            bad = row["pool"].copy()
            bad[i] += 1
            with self.assertRaises(AssertionError):
                f.check_receipts(row | {"pool": bad}, 1)

    def test_producer_can_lose_on_a_template_listing(self):
        edge = dict(
            tx=100,
            count=10,
            full=[100, 30],
            plus=[110, 33],
            past=40,
            reward=1000,
            listed=True,
            bodies=10000,
        )
        r = f.listing(edge, 75, True)
        self.assertEqual(r["full_fees"], 225 / f.COIN)
        self.assertEqual(r["next_fee"], 23 / f.COIN)
        self.assertEqual(r["next_net"], -17 / f.COIN)
        self.assertTrue(r["template_lists"])
        self.assertFalse(r["miner_whole"])
        self.assertGreater(r["cold_loss"], r["compact_loss"])
        capped = f.listing(edge | {"past": None, "listed": False}, 100, False)
        self.assertIsNone(capped["next_net"])
        self.assertIsNone(capped["miner_whole"])

    def test_actor_cannot_recover_a_fee_twice(self):
        def row(bill):
            owner = dict(miner_emission=50, fees=bill, destroyed=0, pool=[bill // 2])
            return dict(sums=dict(all=owner, owners=[owner], emission=1000, extra=0, cost=bill))

        producer = f.actor(row(40), row(0), 0, 1, 1)
        self.assertAlmostEqual(producer["net_pct"], -100 * 19.8 / 60)
        self.assertEqual(producer["credit_at_zero_pct"], 100)
        outsider = f.actor(row(40), row(0), 0, 0, 0)
        self.assertIsNone(outsider["net_pct"])
        self.assertEqual(outsider["net"], -40 / f.COIN)

    def test_reserve_cannot_borrow_or_treat_equality_as_overtaking(self):
        def year(fee):
            return dict(bytes=f.GB, sums=dict(emission=f.COIN, all=dict(pool=[fee * f.COIN])))

        r = f.timing([year(1), year(0), year(10)], 0)
        self.assertEqual(r["first"], 3)
        self.assertEqual(r["binding_year"], 2)
        self.assertEqual(r["fee_level"], 0.5)
        self.assertEqual(r["emission_minimum"], 1)
        self.assertEqual(r["total_ceiling"], 1.5)
        self.assertIsNone(f.timing([year(1)], 0)["first"])

    def test_all_histories_have_independent_shock_starts(self):
        self.assertEqual(len(set(f.grid())), 57)
        self.assertEqual(len(set(f.expected())), 193)
        self.assertEqual([y for case, y in f.expected() if case == "Bust"], [3, 11, 31])


ROOT = Path(__file__).resolve().parents[2] / "docs/design/data"


class Published(unittest.TestCase):
    def table(self, sheet):
        with (ROOT / "fixed_fees" / (sheet + ".tsv")).open() as stream:
            return list(csv.DictReader(stream, delimiter="\t"))

    def test_keys(self):
        allocations = [("300000", "3000", "Current", "1", "shipped")]
        for z, price in product((956241, 1323500, 1911096), f.BASIS):
            for burn in (0, 1):
                values = [0, 25, 50, 75, 90, 100]
                if burn:
                    values.append("shipped")
                allocations.extend((str(z), str(f.PLACES[z]), price, str(burn), str(v)) for v in values)
        years = [(str(y),) for y in (1, 5, 10, 20, 30, 60, 135)]
        events = [
            (str(y + int(e == "Bust")), e) for y, e in product((2, 10, 30), ("Step", "Boom", "Bust"))
        ]
        roles = [("Public", "0", "0")]
        for h in ("1", "10", "30"):
            roles.extend([("Public", "0", h), ("Public", h, h)])
            for mode, c in product(("None", "RelayFloor"), ("0", h)):
                roles.append((f"Private({h}, {mode})", h, c))
        for sheet, extra in dict(
            timing=[()],
            income=years,
            listing=years,
            demand=events,
            padding=[y + r for y, r in product(years, roles)],
        ).items():
            fields = f.KEYS + f.SHEETS[sheet]
            with self.subTest(sheet=sheet):
                self.assertCountEqual(
                    [tuple(row[k] for k in fields) for row in self.table(sheet)],
                    [a + b for a, b in product(allocations, extra)],
                )

    def test_shipped_fixed_signal_matches_j(self):
        with (ROOT / "volume/signals.tsv").open() as stream:
            prior = {
                (r["zone_B"], r["year"]): r
                for r in csv.DictReader(stream, delimiter="\t")
                if r["arm"] == "B" and r["path"] == "Honest" and r["year"] in ("1", "10", "30")
            }
        matched = set()
        for row in self.table("income"):
            if (
                row["floor"] != "Current"
                or row["staker_pct"] != "shipped"
                or row["year"] not in ("1", "10", "30")
            ):
                continue
            key = row["zone_B"], row["year"]
            matched.add(key)
            for k, j in (
                ("standard", "standard"),
                ("staker", "stakers"),
                ("archive_GB", "archive_GB"),
                ("pay_GB", "pay_GB"),
                ("destroyed", "destroyed"),
            ):
                self.assertEqual(row[k], prior[key][j], (key, k))
        self.assertEqual(len(matched), 12)


if __name__ == "__main__":
    unittest.main()
