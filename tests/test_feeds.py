"""Parsers against trimmed real feed samples in tests/fixtures/real (saved copies, not live feeds)."""
import json
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from patchgap import feeds, net
from patchgap.engine import kev_time

REAL = Path(__file__).parent / "fixtures" / "real"
NOW = datetime(2026, 12, 23, 1, 14, 52, tzinfo=timezone.utc)


def serve(mapping):
    def fake(url, **kw):
        for key, path in mapping.items():
            if key in url:
                if path is None:
                    raise net.NotFound(url)
                return (REAL / path).read_bytes(), {"ETag": '"x"'}
        raise net.FeedError("unexpected " + url)
    return mock.patch.object(net, "fetch", side_effect=fake)


class RealSamples(unittest.TestCase):
    def test_kev(self):
        with serve({"known_exploited": "kev.json"}):
            k = feeds.cisa_kev(NOW)
        self.assertEqual(k["dateReleased"], "2026-12-22T17:44:22.387Z")
        self.assertIn("CVE-2026-145459", k["items"])
        self.assertEqual(k["items"]["CVE-2026-145459"]["added"], "2026-12-22")

    def test_kev_shrunk_by_more_than_20_percent_fails(self):
        with serve({"known_exploited": "kev.json"}), self.assertRaises(net.FeedError):
            feeds.cisa_kev(NOW, last_count=1000)

    def test_circl_origins(self):
        with serve({"circl.lu": "circl.ndjson"}):
            c = feeds.circl(NOW, {})
        self.assertGreater(c["skipped_sensor"], 0)              # honeypots and sinkholes skipped
        self.assertTrue(c["cisa_recorded"])                     # CISA copies give recorded_at only
        self.assertTrue(all(v["source"] != "CISA" for v in c["other"].values()))
        self.assertTrue(all(v["source"] == "KEVIntel" for v in c["other"].values()))

    def test_euvd_dates_and_aliases(self):
        self.assertEqual(feeds.parse_euvd_date("Dec 22, 2026, 12:00:00 AM"), datetime(2026, 12, 22, tzinfo=timezone.utc))
        self.assertEqual(feeds.parse_euvd_date("Oct 16, 2026, 3:05:09 PM"), datetime(2026, 10, 16, 15, 5, 9, tzinfo=timezone.utc))
        with serve({"euvdservices": "euvd.json"}):
            e = feeds.enisa(NOW, sleep=lambda s: None)
        self.assertIn("CVE-2026-145459", e["items"])
        self.assertEqual(e["items"]["CVE-2026-145459"]["date"], "2026-12-22")
        self.assertIsNone(e["items"]["CVE-2026-145459"]["at"])  # midnight means date only

    def test_nvd_filter_check(self):
        with serve({"nvd.nist.gov": "nvd_kev.json"}):
            n = feeds.nvd_kev(NOW, 1863)
        self.assertEqual(len(n["items"]), 1)
        bad = json.loads((REAL / "nvd_kev.json").read_text())
        bad["totalResults"] = 452797
        with mock.patch.object(net, "fetch", return_value=(json.dumps(bad).encode(), {})), self.assertRaises(net.FeedError):
            feeds.nvd_kev(NOW, 1863)

    def test_deltalog_and_record_zip(self):
        with serve({"deltaLog": "deltaLog.json"}):
            d = feeds.deltalog({})
        self.assertTrue(all(c.startswith("CVE-") for c in d["changes"]))
        with zipfile.ZipFile(REAL / "delta_0100Z.zip") as z:
            names = [n for n in z.namelist() if n.endswith(".json")]
            parsed = [feeds.parse_record(json.loads(z.read(n))) for n in names]
        self.assertTrue(parsed and all(p for p in parsed))
        for cid, rec in parsed:
            self.assertIn(rec["st"], ("PUBLISHED", "REJECTED"))
            if rec.get("cvss") is not None:
                self.assertTrue(0 < rec["cvss"] <= 10)

    def test_exploit_indexes(self):
        with serve({"nuclei": "nuclei_cves.json"}):
            n = feeds.nuclei()
        self.assertIn("CVE-2000-0114", n)
        msf = json.loads((REAL / "msf.json").read_text())
        msf.update({f"pad{i}": {"references": []} for i in range(1000)})
        with mock.patch.object(net, "fetch", return_value=(json.dumps(msf).encode(), {})):
            m = feeds.metasploit()
        self.assertTrue(all(c.startswith("CVE-") for c in m))

    def test_poc_entries_ignore_repos_before_disclosure_and_404(self):
        with serve({"CVE-2024-3400": "poc_CVE-2024-3400.json"}):
            self.assertEqual(len(feeds.poc_entries("CVE-2024-3400", "2024-04-12")), 5)
            self.assertEqual(feeds.poc_entries("CVE-2024-3400", "2024-04-15"), [])
        with serve({"CVE-2026-1": None}):
            self.assertEqual(feeds.poc_entries("CVE-2026-1", "2026-01-01"), [])

    def test_epss(self):
        with serve({"first.org": "epss.json"}):
            e = feeds.epss(["CVE-2024-3400", "CVE-2026-145459"])
        self.assertAlmostEqual(e["CVE-2024-3400"]["epss"], 0.99999)


class KevTime(unittest.TestCase):
    kev = {"dateReleased": "2026-12-22T17:44:22.387Z"}

    def test_release_time_on_same_eastern_date(self):
        self.assertEqual(kev_time("C", "2026-12-22", self.kev, {}, None, None, True)[0], "2026-12-22T17:44:22Z")

    def test_falls_back_to_circl_then_record_then_first_seen_never_invents(self):
        self.assertEqual(kev_time("C", "2026-12-21", self.kev, {"C": "2026-12-21T20:00:00Z"}, None, None, True)[1],
                         "approximate (CIRCL recorded time)")
        self.assertEqual(kev_time("C", "2026-12-21", self.kev, {}, {"cisaTs": "2026-12-21T19:00:00Z"}, None, True)[1],
                         "approximate (CISA timestamp in the CVE record)")
        self.assertEqual(kev_time("C", "2026-12-20", self.kev, {}, None, None, True), (None, None))


if __name__ == "__main__":
    unittest.main()
