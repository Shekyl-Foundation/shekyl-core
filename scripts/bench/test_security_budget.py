# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

"""Independent accounting checks and replay of the published budget grid."""

import csv
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import security_budget as budget

DATA = Path(__file__).resolve().parents[2] / "docs/design/data"
EXAMPLE = budget.Annual(10000, 50, 1, 5, 5, 6_000_000, 400)


class Requirements(unittest.TestCase):
    def test_strict_crossing_and_larger_denominator(self):
        self.assertEqual(budget.security(EXAMPLE, 50), 0)
        self.assertEqual(budget.security(EXAMPLE, 100), 50)
        self.assertEqual(budget.tail(EXAMPLE, 100)["extra_year"], 51 / budget.COIN)
        self.assertLess(50 + 50, (10000 + 50) / 100)
        self.assertGreaterEqual(50 + 51, (10000 + 51) / 100)

    def test_storage_is_a_share_of_both_incomes_after_fees(self):
        a = replace(EXAMPLE, miner=140, staker=0)
        self.assertEqual(budget.storage(a, "Share15", {}), 30)
        self.assertEqual(budget.storage(a, "Share15", {}, 100), 25)
        self.assertEqual(budget.funding(a, 100, "Share15", {}, 60)[1], 0)
        self.assertLess(budget.funding(a, 100, "Share15", {}, 58)[1], 0)
        self.assertEqual(budget.storage(replace(a, staker=100), "Share15", {}), 0)

    def test_weight_fee_feedback_and_zone_reserve(self):
        self.assertEqual(budget.quote(1, 683), 40_002_000)
        self.assertEqual(budget.quote(13, 683), 41_751_000)
        self.assertEqual(budget.quote(135, 1), 62_000)
        self.assertEqual(budget.weight(135, 2**28), 15_283)
        self.assertEqual([budget.slots(z, 135) for z in budget.ZONES], [62, 86, 124])
        self.assertEqual(budget.slots(1911096, 10), 130)
        self.assertEqual(budget.rate_for(135, 0), 0)
        amount = 41_751_000 * budget.BASE
        self.assertEqual(budget.rate_for(135, amount), 683)
        self.assertEqual(budget.rate_for(135, amount + 1), 684)

    def test_sends_per_block_and_recipient_share(self):
        a = budget.requirement(EXAMPLE, 1911096, 135, budget.BASE * budget.COIN, 50)
        b = budget.requirement(EXAMPLE, 1911096, 135, budget.BASE * budget.COIN, 100)
        self.assertEqual((a["base"], b["base"]), (2, 1))
        self.assertAlmostEqual(a["low"], 100 / 2.76)
        self.assertAlmostEqual(a["full"], 100 / 124)
        self.assertEqual(a["sends_at_004"], 2500)

    def test_bust_counts_three_market_seats_on_each_closed_shard(self):
        a = replace(EXAMPLE, archive=8_999_999, staker=budget.COIN * 6 * budget.BPY)
        self.assertEqual(budget.seats(a, 0), 10_000)

    def test_intervals_keep_recoveries_and_equality_visible(self):
        self.assertEqual(budget.spans([]), "NA")
        self.assertEqual(budget.spans([1, 2, 4, 6, 7, 8]), "1-2,4,6-8")


class Published(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.annual = budget.read_history(DATA / "budget/history.tsv")
        cls.tables = budget.calculate(cls.annual)

    def test_every_table_replays(self):
        with TemporaryDirectory() as temp:
            counts = dict(
                history=1656,
                security=4050,
                storage=4050,
                curves=10125,
                summary=75,
                bust=225,
            )
            self.assertEqual({k: len(v) for k, v in self.tables.items()}, counts)
            for name, rows in self.tables.items():
                path = Path(temp) / (name + ".tsv")
                budget.write_rows(path, rows)
                self.assertEqual(
                    path.read_bytes(), (DATA / "budget" / path.name).read_bytes(), name
                )

    def test_snapshot_inputs_match_fixed_release_tables(self):
        matched = 0
        with (DATA / "fixed_fees/income.tsv").open() as stream:
            for row in csv.DictReader(stream, delimiter="\t"):
                if int(row["zone_B"]) not in budget.ZONES:
                    continue
                if row["staker_pct"] == "shipped" and row["floor"] == "Current":
                    price = "Shipped"
                elif row["staker_pct"] == "50" and row["destroy"] == "0":
                    price = row["floor"]
                else:
                    continue
                a = self.annual[int(row["zone_B"]), price, "Honest", int(row["year"])]
                for col, amount in (
                    ("emission", a.staker),
                    ("miner_fees", a.miner_fees),
                    ("pool", a.staker_fees),
                    ("supply", a.supply),
                    ("archive_GB", a.archive),
                ):
                    self.assertEqual(
                        f"{amount / 10**9:.10g}", row[col], (row["zone_B"], price, col)
                    )
                matched += 1
        self.assertEqual(matched, 84)

    def test_schedule_meets_both_budgets_and_minimum_is_tight(self):
        prior = {}
        for row in self.tables["curves"]:
            key = row["zone_B"], row["bp"], row["basis"]
            year = row["year"]
            self.assertGreaterEqual(row["base_miner"], 0)
            self.assertGreaterEqual(row["base_staker"], 0)
            self.assertEqual(row["rate"], max(prior.get(key, 683), row["min_rate"]))
            prior[key] = row["rate"]
            if row["min_rate"]:
                cheaper = budget.quote(year, row["min_rate"] - 1)
                self.assertLess(cheaper / budget.COIN, row["need_send"])
        self.assertEqual(len(prior), 75)

    def test_duplicate_and_missing_inputs_fail(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "history.tsv"
            rows = self.tables["history"]
            for invalid in (rows[1:], rows + rows[:1]):
                budget.write_rows(path, invalid)
                with self.assertRaises(ValueError):
                    budget.read_history(path)


if __name__ == "__main__":
    unittest.main()
