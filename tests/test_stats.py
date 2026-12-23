"""History calculations (page sections 4 to 7)."""
import json
import unittest
from datetime import date
from pathlib import Path

from patchgap import stats


class Stats(unittest.TestCase):
    def test_small_example(self):
        kev = {
            "CVE-2026-1": {"added": "2026-06-10", "vendor": "A"},   # gap 0: no head start
            "CVE-2026-2": {"added": "2026-06-08", "vendor": "A"},   # listed 2 days before disclosure
            "CVE-2026-3": {"added": "2026-06-20", "vendor": "B"},   # gap 10
            "CVE-2026-4": {"added": "2026-06-30", "vendor": "B"},   # gap 400: outside the 365-day rule
            "CVE-2024-5": {"added": "2024-06-30", "vendor": "C"},   # outside the rolling 12 months
        }
        pub = {"CVE-2026-1": "2026-06-10T23:59:00", "CVE-2026-2": "2026-06-10", "CVE-2026-3": "2026-06-10",
               "CVE-2026-4": "2025-05-26", "CVE-2024-5": "2024-06-20"}
        h = stats.history(kev, pub, date(2026, 12, 22))
        self.assertEqual(h["rolling"]["n"], 3)
        self.assertEqual(h["rolling"]["noHeadStart"], 2)
        self.assertEqual(h["rolling"]["cumulative"][0], 2)
        self.assertEqual(h["rolling"]["cumulative"][10], 3)
        self.assertEqual([r["gap"] for r in h["noHeadStart"]], [0, -2])
        self.assertEqual(h["vendors"][0], {"vendor": "A", "n": 2, "noHeadStart": 2, "median": -1})

    def test_median_by_year_marks_current_year(self):
        kev = {f"CVE-2025-{i}": {"added": "2025-03-01"} for i in range(3)}
        pub = {f"CVE-2025-{i}": "2025-02-2%d" % (5 + i) for i in range(3)}
        h = stats.history(kev, pub, date(2025, 12, 1))
        self.assertEqual(h["medianByYear"], [{"year": 2025, "median": 3, "n": 3, "toDate": True}])


DRAFT = Path(__file__).parent / "fixtures" / "draft"


@unittest.skipUnless((DRAFT / "kev.json").exists() and (DRAFT / "published.json").exists(),
                     "the approved draft's embedded data (tests/fixtures/draft/) is not in the repository; see docs/METHODOLOGY.md")
class DraftCheck(unittest.TestCase):
    """The brief's calculation check, clock fixed at 2026-12-23T01:14:52Z. The expected numbers are not to be edited."""

    def test_draft_numbers(self):
        kev = json.loads((DRAFT / "kev.json").read_text())
        pub = json.loads((DRAFT / "published.json").read_text())
        h = stats.history(kev, pub, date(2026, 12, 22))  # 01:14:52Z is Dec 22 in Toronto
        r = h["rolling"]
        self.assertEqual((r["n"], r["noHeadStart"]), (310, 77))
        self.assertEqual(r["cumulative"][30], 232)
        self.assertEqual(r["cumulative"][7], 168)
        self.assertEqual({y["year"]: y["median"] for y in h["medianByYear"]}, {2023: 4, 2024: 6, 2025: 7, 2026: 5})


if __name__ == "__main__":
    unittest.main()
