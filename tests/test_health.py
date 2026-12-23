import unittest
from datetime import datetime, timezone

from patchgap.health import problems

NOW = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)


class Health(unittest.TestCase):
    def test_healthy(self):
        runs = [{"at": "2026-12-23T11:13:00Z", "published": True}, {"at": "2026-12-23T11:43:00Z", "published": True}]
        self.assertEqual(problems(runs, {"cisa": {"failingSince": None}}, NOW), [])

    def test_gap_of_more_than_three_hours(self):
        runs = [{"at": "2026-12-23T06:13:00Z", "published": True}, {"at": "2026-12-23T11:43:00Z", "published": True}]
        self.assertIn("5.5 hours", problems(runs, {}, NOW)[0])

    def test_gap_forgotten_after_a_day(self):
        runs = [{"at": "2026-12-21T06:13:00Z", "published": True}, {"at": "2026-12-21T11:43:00Z", "published": True}]
        self.assertEqual(problems(runs, {}, NOW), [])

    def test_feed_down_24_hours(self):
        p = problems([], {"enisa": {"failingSince": "2026-12-22T10:00:00Z", "lastError": "HTTP 503"}}, NOW)
        self.assertIn("`enisa`", p[0])
        self.assertEqual(problems([], {"enisa": {"failingSince": "2026-12-23T01:00:00Z"}}, NOW), [])
