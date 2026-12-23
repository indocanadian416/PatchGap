"""End-to-end collector scenarios on saved, offline data (tests/fake.py). No live feeds."""
import json
import unittest
from datetime import timedelta

from tests.fake import Sandbox, World, iso, z

T0 = z("2026-12-22T15:00:00Z")  # Tuesday 10:00 a.m. Toronto


class Base(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        self.w = World(T0)
        self.assertEqual(self.box.run(self.w), 0)  # first run: history only, nothing new

    def tearDown(self):
        self.box.close()

    def later(self, hours):
        self.w.now = self.w.now + timedelta(hours=hours)
        return self.box.run(self.w)


class FirstRun(Base):
    def test_first_run_shows_no_old_history_as_new(self):
        self.assertEqual(self.box.headline_cves(), [])
        self.assertEqual(len(self.box.today()["events"]), 0)

    def test_page_has_built_in_copy_and_no_placeholders(self):
        html = (self.box.out / "index.html").read_text()
        self.assertIn('id="snapshot"', html)
        self.assertNotIn("{{", html)
        self.assertIn("No new vulnerabilities confirmed exploited in the last 24 hours", html)


class NothingMissed(Base):
    def test_cve_appearing_between_two_runs(self):
        self.w.add_kev("CVE-2026-5001", T0.date().isoformat(), published="2026-12-20T12:00:00Z")
        self.assertEqual(self.later(0.5), 0)
        self.assertEqual(self.box.headline_cves(), ["CVE-2026-5001"])
        ev = self.box.window_events("confirmed")[0]
        self.assertEqual(ev["firstSeen"], iso(self.w.now))
        self.assertFalse(ev["late"])
        v = self.box.today()["cves"]["CVE-2026-5001"]
        self.assertEqual(v["gapDays"], 2)
        self.assertEqual(v["earliest"]["source"], "CISA KEV")

    def test_event_stays_24_hours_then_leaves_window(self):
        self.w.add_kev("CVE-2026-5002", T0.date().isoformat())
        self.later(0.5)
        self.later(23)  # Wednesday 9:30 a.m.: still inside
        self.assertIn("CVE-2026-5002", self.box.headline_cves())
        self.later(1.5)  # 25 hours after first seen
        self.assertNotIn("CVE-2026-5002", self.box.headline_cves())

    def test_feed_offline_six_hours_keeps_last_good_and_catches_up(self):
        self.w.down.add("enisa")
        for _ in range(12):
            self.assertEqual(self.later(0.5), 0)
        feeds = json.loads((self.box.data / "state" / "feeds.json").read_text())
        self.assertTrue(feeds["enisa"]["failingSince"])
        self.w.down.clear()
        self.w.add_euvd("CVE-2026-5003\n", "Dec 22, 2026, 12:00:00 AM")
        self.assertEqual(self.later(0.5), 0)
        self.assertIn("CVE-2026-5003", self.box.headline_cves())
        feeds = json.loads((self.box.data / "state" / "feeds.json").read_text())
        self.assertIsNone(feeds["enisa"]["failingSince"])

    def test_no_runs_for_five_days_looks_back_to_last_success(self):
        # A new CVE record published 4 days after the last run, with exploit code
        pub = iso(T0 + timedelta(days=4))
        self.w.add_record("CVE-2026-5004", pub, ssvc="poc")
        self.w.now = T0 + timedelta(days=5)
        self.assertEqual(self.box.run(self.w), 0)
        st = self.box.state()
        self.assertIn("CVE-2026-5004", st["records"])
        self.assertTrue(any(e["cve"] == "CVE-2026-5004" and e["kind"] == "exploit" for e in st["events"]))

    def test_late_report(self):
        two_days_ago = (T0 - timedelta(days=2)).date().isoformat()
        self.w.add_kev("CVE-2026-5005", two_days_ago)
        self.later(0.5)
        ev = [e for e in self.box.window_events() if e["cve"] == "CVE-2026-5005"][0]
        self.assertTrue(ev["late"])
        self.assertEqual(ev["date"], two_days_ago)       # real date shown
        self.assertEqual(ev["firstSeen"], iso(self.w.now))  # counted in the window from first seen

    def test_old_cve_newly_exploited(self):
        self.w.add_kev("CVE-2015-1234", T0.date().isoformat(), published="2015-06-01T00:00:00Z")
        self.later(0.5)
        self.assertEqual(self.box.headline_cves(), ["CVE-2015-1234"])

    def test_one_cve_in_three_feeds_is_one_item_with_three_sources(self):
        cid = "CVE-2026-5006"
        d = T0.date().isoformat()
        self.w.add_kev(cid, d)
        self.w.add_euvd(cid + "\n", "Dec 22, 2026, 12:00:00 AM")
        self.w.circl.append(self.w.circl_row(cid, "circl", iso(T0)))
        self.later(0.5)
        self.assertEqual(self.box.headline_cves(), [cid])
        self.assertEqual(len(self.box.window_events("confirmed")), 1)
        keys = sorted(s["key"] for s in self.box.today()["cves"][cid]["sources"])
        self.assertEqual(keys, ["circl", "cisa", "enisa"])

    def test_second_catalogue_adding_confirmed_cve_is_not_new(self):
        cid = "CVE-2026-5007"
        self.w.add_kev(cid, T0.date().isoformat())
        self.later(0.5)
        first = [e for e in self.box.state()["events"] if e["cve"] == cid]
        self.w.add_euvd(cid + "\n", "Dec 22, 2026, 12:00:00 AM")
        self.later(0.5)
        after = [e for e in self.box.state()["events"] if e["cve"] == cid]
        self.assertEqual(len(first), len(after))
        self.assertIn("enisa", [s["key"] for s in self.box.today()["cves"][cid]["sources"]])

    def test_now_confirmed_by_cisa(self):
        cid = "CVE-2026-5008"
        self.w.circl.append(self.w.circl_row(cid, "kevintel", iso(T0)))
        self.later(0.5)
        rep = self.box.window_events("reported")
        self.assertEqual([e["cve"] for e in rep], [cid])
        self.assertEqual(self.box.headline_cves(), [])
        self.w.add_kev(cid, T0.date().isoformat())
        self.later(0.5)
        ev = [e for e in self.box.window_events("confirmed") if e["cve"] == cid][0]
        self.assertEqual(ev["label"], "Now confirmed by CISA")

    def test_cisa_reports_active_exploitation(self):
        cid = "CVE-2026-5009"
        self.w.add_record(cid, iso(T0 - timedelta(days=3)), ssvc="active", ssvc_at=iso(T0 + timedelta(minutes=10)),
                          updated=iso(T0 + timedelta(minutes=10)))
        self.later(0.5)
        ev = [e for e in self.box.window_events("confirmed") if e["cve"] == cid][0]
        self.assertEqual(ev["label"], "CISA reports active exploitation")

    def test_bulk_import(self):
        for i in range(60):
            self.w.add_euvd(f"CVE-2018-{3000 + i}\n", "Dec 22, 2026, 12:00:00 AM", euvd_id=f"EUVD-2018-{i}")
        self.w.add_kev("CVE-2026-5010", T0.date().isoformat(), published="2026-12-21T00:00:00Z")
        self.later(0.5)
        bulk = [e for e in self.box.window_events("confirmed") if e["bulk"]]
        self.assertEqual(len(bulk), 60)
        self.assertEqual(self.box.headline_cves(), ["CVE-2026-5010"])  # bulk does not bury real news

    def test_cve_rejected_later(self):
        cid = "CVE-2026-5011"
        self.w.add_record(cid, iso(T0), ssvc="poc")
        self.later(0.5)
        self.assertTrue(any(e["cve"] == cid for e in self.box.today()["events"]))
        self.w.add_record(cid, iso(T0), state="REJECTED", updated=iso(self.w.now + timedelta(minutes=5)))
        self.later(0.5)
        self.assertFalse(any(e["cve"] == cid for e in self.box.today()["events"]))
        self.assertNotIn(cid, self.box.today()["cves"])


class NewExploitCode(Base):
    def test_published_with_exploit_and_scores(self):
        self.w.add_record("CVE-2026-6001", iso(T0), ssvc="poc", cvss=9.8)
        self.w.add_record("CVE-2026-6002", iso(T0), cvss=None)
        self.w.nuclei.add("CVE-2026-6002")
        self.later(0.5)
        t = self.box.today()
        ex = {e["cve"]: e for e in self.box.window_events("exploit")}
        self.assertEqual(sorted(ex), ["CVE-2026-6001", "CVE-2026-6002"])
        self.assertEqual(ex["CVE-2026-6001"]["label"], "Published with public exploit code")
        self.assertEqual(t["cves"]["CVE-2026-6001"]["cvss"], 9.8)
        self.assertEqual(t["cves"]["CVE-2026-6001"]["epss"], 0.0123)
        self.assertNotIn("cvss", t["cves"]["CVE-2026-6002"])  # "Not scored", never 0
        self.assertNotIn("epss", t["cves"]["CVE-2026-6002"])

    def test_poc_repository_before_disclosure_is_ignored(self):
        self.w.add_record("CVE-2026-6003", iso(T0))
        self.w.poc["CVE-2026-6003"] = ["2026-12-01T00:00:00Z"]
        self.later(0.5)
        self.assertFalse(any(e["cve"] == "CVE-2026-6003" for e in self.box.today()["events"]))
        self.w.poc["CVE-2026-6003"] = ["2026-12-01T00:00:00Z", iso(T0 + timedelta(minutes=20))]
        self.later(0.5)
        v = self.box.today()["cves"]["CVE-2026-6003"]
        self.assertEqual(v["exploit"]["signals"][0]["note"], "repository created (unverified)")

    def test_poc_backlog_after_first_run_is_not_news(self):
        """More repositories than one run checks: the rest of the first pass keeps its own dates, not shown as new."""
        from patchgap import build
        old = build.POC_CHECKS
        build.POC_CHECKS = 3
        try:
            boot = Sandbox()
            w = World(T0)
            for i in range(8):
                cid = f"CVE-2026-62{i:02d}"
                w.add_record(cid, iso(T0 - timedelta(days=20)))
                w.poc[cid] = [iso(T0 - timedelta(days=19))]
            boot.run(w)                                  # first run: checks 3
            for _ in range(3):                           # later runs finish the pass
                w.now += timedelta(minutes=30)
                boot.run(w)
            self.assertEqual(len(boot.today()["cves"].keys() & {f"CVE-2026-62{i:02d}" for i in range(8)}), 0)
            self.assertEqual(boot.window_events("exploit"), [])
            # After the pass, a new repository for a recent CVE is news again.
            w.poc["CVE-2026-6201"].append(iso(w.now))
            w.add_record("CVE-2026-6299", iso(w.now - timedelta(days=2)))
            w.poc["CVE-2026-6299"] = [iso(w.now)]
            w.now += timedelta(minutes=30)
            boot.run(w)
            self.assertEqual([e["cve"] for e in boot.window_events("exploit")], ["CVE-2026-6299"])
        finally:
            build.POC_CHECKS = old


class FeedMistakes(Base):
    def test_nvd_ignoring_its_filter_fails_only_nvd(self):
        self.w.nvd_ignores_filter = True
        self.w.add_kev("CVE-2026-7001", T0.date().isoformat())
        self.assertEqual(self.later(0.5), 0)
        feeds = json.loads((self.box.data / "state" / "feeds.json").read_text())
        self.assertIn("filter ignored", feeds["nvd"]["lastError"])
        self.assertEqual(self.box.headline_cves(), ["CVE-2026-7001"])

    def test_circl_honeypot_entry_is_skipped(self):
        self.w.circl.append(self.w.circl_row("CVE-2026-7002", "shadowserver", iso(T0), evidence_type="honeypot"))
        self.w.circl.append(self.w.circl_row("CVE-2026-7003", "circl", iso(T0), evidence_type="sinkhole"))
        self.later(0.5)
        self.assertEqual(self.box.today()["events"], [])

    def test_cisa_copy_inside_circl_is_not_a_source(self):
        cid = "CVE-2026-7004"
        self.w.circl.append(self.w.circl_row(cid, "cisa", iso(T0), evidence_type="vendor_report"))
        self.w.circl.append(self.w.circl_row(cid, "enisa", iso(T0), evidence_type="csirt_report"))
        self.later(0.5)
        self.assertEqual(self.box.today()["events"], [])

    def test_euvd_record_without_cve_id(self):
        self.w.add_euvd("GHSA-xxxx-yyyy-zzzz\n", "Dec 22, 2026, 12:00:00 AM")
        self.w.add_euvd("", "Dec 22, 2026, 12:00:00 AM")
        self.assertEqual(self.later(0.5), 0)
        self.assertEqual(self.box.today()["events"], [])


class Failures(Base):
    FEEDS = ["cisa", "circl", "enisa", "nvd", "cvelist", "nuclei", "metasploit", "poc", "epss", "cyberdetect"]

    def test_each_feed_down_alone(self):
        self.w.add_record("CVE-2026-7101", iso(T0), ssvc="poc")  # gives EPSS something to score
        for f in self.FEEDS:
            with self.subTest(feed=f):
                self.w.down = {f}
                self.assertEqual(self.later(0.5), 0, f)
                t = self.box.today()
                self.assertTrue(t["generatedAt"])
                feeds = json.loads((self.box.data / "state" / "feeds.json").read_text())
                self.assertTrue(feeds[f]["failingSince"], f)
        self.w.down = set()

    def test_all_feeds_down_after_a_good_run_publishes_saved_data(self):
        self.w.down = set(self.FEEDS)
        self.assertEqual(self.later(0.5), 0)
        t = self.box.today()
        self.assertEqual(t["cisaCheckedAt"], iso(T0))  # last good CISA check, not now

    def test_all_feeds_down_on_first_ever_run_publishes_nothing(self):
        box = Sandbox()
        w = World(T0)
        w.down = set(self.FEEDS)
        self.assertEqual(box.run(w), 2)
        self.assertFalse((box.out / "index.html").exists())
        box.close()

    def test_invalid_json_empty_and_half_size(self):
        for broken in (b"{not json", b"", json.dumps({"dateReleased": "x", "vulnerabilities": []}).encode()):
            with self.subTest(body=broken[:12]):
                self.w.broken = {"cisa": broken}
                self.assertEqual(self.later(0.5), 0)
                feeds = json.loads((self.box.data / "state" / "feeds.json").read_text())
                self.assertTrue(feeds["cisa"]["failingSince"])
        self.w.broken = {}
        # half-size KEV response: refused, last good copy kept
        keep = dict(list(self.w.kev.items())[:20])
        full = self.w.kev
        self.w.kev = keep
        self.later(0.5)
        feeds = json.loads((self.box.data / "state" / "feeds.json").read_text())
        self.assertIn("80%", feeds["cisa"]["lastError"])
        self.w.kev = full

    def test_missing_fields_are_skipped_not_fatal(self):
        self.w.kev["CVE-2026-7005"] = {"cveID": "CVE-2026-7005"}  # no dateAdded
        self.assertEqual(self.later(0.5), 0)
        self.assertNotIn("CVE-2026-7005", self.box.today()["cves"])

    def test_damaged_state_is_rebuilt(self):
        (self.box.data / "state" / "state.json").write_text("{damaged")
        self.assertEqual(self.later(0.5), 0)
        runs = json.loads((self.box.data / "state" / "runs.json").read_text())
        self.assertTrue(runs[-1]["rebuilt"])


class Weekend(Base):
    def test_weekend_edition_and_headline_ending(self):
        self.w.now = z("2026-12-25T21:00:00Z")  # Fri 4 p.m.
        self.w.add_kev("CVE-2026-8001", "2026-12-25")
        self.box.run(self.w)
        self.w.now = z("2026-12-28T14:00:00Z")  # Mon 9 a.m.
        self.box.run(self.w)
        t = self.box.today()
        self.assertEqual(t["window"]["ending"], "since Friday evening")
        # first seen Fri 4 p.m., before Friday 5 p.m.: outside Monday's window
        self.assertNotIn("CVE-2026-8001", self.box.headline_cves())


if __name__ == "__main__":
    unittest.main()
