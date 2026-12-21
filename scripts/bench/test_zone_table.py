# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

"""Check the staking grid against the published zone readings."""

import csv
import unittest
from pathlib import Path

from zone_table import validate_books

DATA = Path(__file__).resolve().parents[2] / "docs/design/data/zone"


class StakingGrid(unittest.TestCase):
    def setUp(self):
        with (DATA / "staking.tsv").open() as f:
            self.books = [
                dict(
                    zone=int(row["zone_B"]),
                    w_ref=int(row["w_ref"]),
                    year=int(row["year"]),
                    limit=int(row["limit_B"]),
                    size=int(row["shards"]),
                    seed=int(row["seed"]),
                    sizes=[
                        int(row[name])
                        for name in (
                            "reserved_12",
                            "actual_12",
                            "reserved_15",
                            "actual_15",
                        )
                    ],
                )
                for row in csv.DictReader(f, delimiter="\t")
            ]
        with (DATA / "chain.tsv").open() as f:
            self.cells = {
                (int(r["zone_B"]), int(r["w_ref"]), int(r["year"]))
                for r in csv.DictReader(f, delimiter="\t")
            }

    def test_published_grid(self):
        validate_books(self.books, self.cells)

    def test_substituted_seed(self):
        self.books[0]["seed"] += 1
        with self.assertRaisesRegex(ValueError, "Size/seed"):
            validate_books(self.books, self.cells)

    def test_substituted_size(self):
        self.books[0]["size"] = 2
        with self.assertRaisesRegex(ValueError, "Size/seed"):
            validate_books(self.books, self.cells)

    def test_duplicate_reading(self):
        self.books[0] = self.books[1]
        with self.assertRaisesRegex(ValueError, "Size/seed"):
            validate_books(self.books, self.cells)

    def test_missing_linked_limits(self):
        fixed = [b for b in self.books if b["limit"] == 148_614]
        with self.assertRaisesRegex(ValueError, "staking groups"):
            validate_books(fixed, self.cells)

    def test_capacity_disagreement(self):
        self.books[0]["sizes"][0] += 1
        with self.assertRaisesRegex(ValueError, "claim capacities"):
            validate_books(self.books, self.cells)


if __name__ == "__main__":
    unittest.main()
