import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from patchgap.window import window, ending, toronto_day

CASES = json.loads((Path(__file__).parent / "window_cases.json").read_text())["cases"]


def z(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


class WindowCases(unittest.TestCase):
    def test_shared_cases(self):
        for c in CASES:
            with self.subTest(c["name"]):
                start, end, _ = window(z(c["now"]))
                self.assertEqual(start, z(c["start"]))
                self.assertEqual(end, z(c["now"]))
                self.assertEqual(ending(z(c["now"])), c["ending"])

    def test_every_event_visible_24h_over_160_days(self):
        t0 = datetime(2026, 9, 1, tzinfo=timezone.utc)
        step = timedelta(minutes=30)
        steps = int(160 * 24 * 2)
        starts = [window(t0 + i * step)[0] for i in range(steps + 49)]
        for i in range(steps):
            seen = t0 + i * step
            # an event first seen at `seen` must be inside every window for the next 24 hours
            for k in range(0, 49):
                self.assertLessEqual(starts[i + k], seen, f"event at {seen} dropped at step +{k}")
            self.assertLessEqual(starts[i], starts[i + 1], "window start must never move backwards")

    def test_requires_aware(self):
        with self.assertRaises(ValueError):
            window(datetime(2026, 1, 1))

    def test_toronto_day(self):
        self.assertEqual(toronto_day(z("2027-01-01T03:00:00Z")), "2026-12-31")


if __name__ == "__main__":
    unittest.main()
