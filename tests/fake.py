"""An offline world of feeds for tests. Nothing here touches the network.

World() holds small, valid payloads in the real formats. Tests change it between runs
(add a KEV entry, take a feed down, break a response) and call run_build().
"""
import io
import json
import shutil
import tempfile
import zipfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from patchgap import build, feeds, net

ROOT = Path(__file__).resolve().parent.parent


def z(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def iso(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cve_record(cid, published, updated=None, ssvc=None, ssvc_at=None, state="PUBLISHED", cvss=7.5, kev=None,
               vendor="ExampleSoft", product="Example Server", desc="Example vulnerability description."):
    adp = []
    if ssvc or kev:
        metrics = []
        if ssvc:
            metrics.append({"other": {"type": "ssvc", "content": {"timestamp": ssvc_at or updated or published, "id": cid,
                                                                  "options": [{"Exploitation": ssvc}, {"Automatable": "no"}]}}})
        if kev:
            metrics.append({"other": {"type": "kev", "content": {"dateAdded": kev}}})
        adp.append({"title": "CISA ADP Vulnrichment", "providerMetadata": {"shortName": "CISA-ADP", "dateUpdated": updated or published},
                    "metrics": metrics})
    rec = {"cveMetadata": {"cveId": cid, "state": state, "datePublished": published, "dateUpdated": updated or published},
           "containers": {"cna": {"descriptions": [{"lang": "en", "value": desc}],
                                  "affected": [{"vendor": vendor, "product": product}],
                                  "metrics": [{"cvssV3_1": {"baseScore": cvss}}] if cvss else []}}}
    if adp:
        rec["containers"]["adp"] = adp
    return rec


class World:
    def __init__(self, now):
        self.now = now
        self.down = set()           # feed ids that fail
        self.slow = set()
        self.broken = {}            # feed id -> raw bytes to return instead
        self.kev_released = iso(now - timedelta(hours=2))
        # 40 older KEV entries so the 80% size check has something to compare against
        self.kev = {}
        for i in range(40):
            cid = f"CVE-2020-{1000 + i}"
            self.kev[cid] = {"cveID": cid, "vendorProject": f"Vendor{i % 7}", "product": "Product", "vulnerabilityName": f"Old flaw {i}",
                             "dateAdded": "2024-03-%02d" % (i % 27 + 1), "shortDescription": "An old flaw.",
                             "requiredAction": "Apply updates per vendor instructions.", "dueDate": "2024-04-20",
                             "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": []}
        self.nvd_published = {cid: "2020-01-15T10:00:00.000" for cid in self.kev}
        self.nvd_ignores_filter = False
        self.circl = []             # dicts in CIRCL dump format
        for i in range(20):
            self.circl.append(self.circl_row(f"CVE-2019-{2000 + i}", "kevintel", "2023-01-01T00:00:00+00:00"))
        self.euvd = []
        self.records = {}           # cve -> (record json, dateUpdated)
        self.nuclei = {"CVE-2021-44228"}
        self.msf = {"CVE-2021-44228"}
        self.poc = {}               # cve -> list of created_at
        self.hunts = {"hunts/CD-001-example.md": "Hunts for CVE-2026-0001 and CVE-2020-1001."}

    # --------------------------------------------------------------- builders
    def add_kev(self, cid, added, vendor="Acme", product="Gateway", due=None, published=None):
        self.kev[cid] = {"cveID": cid, "vendorProject": vendor, "product": product, "vulnerabilityName": f"{vendor} {product} flaw",
                         "dateAdded": added, "shortDescription": f"{vendor} {product} contains a flaw.",
                         "requiredAction": "Apply mitigations per vendor instructions.", "dueDate": due or added,
                         "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": []}
        if published:
            self.nvd_published[cid] = published.replace("Z", "")[:19] + ".000"

    def circl_row(self, cid, origin, at, evidence_type="public_report"):
        uuids = {"circl": "1a89b78e-f703-45f3-bb86-59eb712668bd", "cisa": "405284c2-e461-4670-8979-7fd2c9755a60",
                 "enisa": "cce329bf-df49-4c6e-a027-80be2e6483bd", "kevintel": "caeb2787-0d58-4236-9039-7c86c3e566f3",
                 "shadowserver": "c8fb6bf1-f81f-4cb8-95b1-eadbb3b54ee8"}
        return {"uuid": "x", "vulnerability": {"vulnId": cid, "altId": []}, "status": {"exploited": True},
                "gcve": {"gna": 1, "origin_uuid": uuids[origin]},
                "timestamps": {"asserted_at": at, "recorded_at": at, "first_seen_at": at},
                "evidence": [{"source": origin, "type": evidence_type}]}

    def add_euvd(self, aliases, since, euvd_id="EUVD-2026-0001"):
        self.euvd.append({"id": euvd_id, "aliases": aliases, "exploitedSince": since, "description": "x"})

    def add_record(self, cid, published, **kw):
        updated = kw.pop("updated", None) or published
        self.records[cid] = (cve_record(cid, published, updated, **kw), updated)

    # --------------------------------------------------------------- serving
    def payload(self, url):
        def feed_of(u):
            if "known_exploited" in u:
                return "cisa"
            if "circl.lu" in u:
                return "circl"
            if "euvdservices" in u:
                return "enisa"
            if "services.nvd.nist.gov" in u:
                return "nvd"
            if "cvelistV5" in u or "CVEProject" in u:
                return "cvelist"
            if "nuclei" in u:
                return "nuclei"
            if "metasploit" in u:
                return "metasploit"
            if "PoC-in-GitHub" in u:
                return "poc"
            if "first.org" in u:
                return "epss"
            if "CyberDetect" in u:
                return "cyberdetect"
            return "unknown"
        fid = feed_of(url)
        if fid in self.down:
            raise net.FeedError(f"simulated outage of {fid}")
        if fid in self.slow:
            raise net.FeedError(f"timed out reading {url}")
        if fid in self.broken:
            return self.broken[fid], {}
        if fid == "cisa":
            body = {"title": "CISA KEV", "catalogVersion": "test", "dateReleased": self.kev_released,
                    "count": len(self.kev), "vulnerabilities": list(self.kev.values())}
            return json.dumps(body).encode(), {}
        if fid == "circl":
            return ("\n".join(json.dumps(r) for r in self.circl) + "\n").encode(), {"ETag": None}
        if fid == "enisa":
            return json.dumps({"items": self.euvd, "total": max(1, len(self.euvd))}).encode(), {}
        if fid == "nvd":
            if "pubStartDate" in url:
                return json.dumps({"totalResults": 0, "vulnerabilities": []}).encode(), {}
            vulns = [{"cve": {"id": c, "published": self.nvd_published.get(c, "2020-01-01T00:00:00.000"),
                              "cisaExploitAdd": k.get("dateAdded"), "cisaActionDue": k.get("dueDate"), "vulnStatus": "Analyzed",
                              "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.1}}]}}} for c, k in self.kev.items()]
            total = 452797 if self.nvd_ignores_filter else len(vulns)
            return json.dumps({"totalResults": total, "vulnerabilities": vulns}).encode(), {}
        if fid == "cvelist":
            if url.endswith("deltaLog.json"):
                entries = [{"fetchTime": iso(self.now), "numberOfChanges": len(self.records),
                            "new": [{"cveId": c, "dateUpdated": u} for c, (_, u) in self.records.items()],
                            "updated": [], "error": []},
                           {"fetchTime": iso(self.now - timedelta(days=30)), "numberOfChanges": 0, "new": [], "updated": [], "error": []}]
                return json.dumps(entries).encode(), {}
            if url.endswith(".zip"):
                raise net.NotFound(url)
            if "api.github.com" in url:
                return b"[]", {}
            cid = url.rsplit("/", 1)[-1][:-5]
            if cid in self.records:
                return json.dumps(self.records[cid][0]).encode(), {}
            raise net.NotFound(url)
        if fid == "nuclei":
            return "".join(json.dumps({"ID": c, "Info": {"Name": c}}) + "\n" for c in sorted(self.nuclei)).encode(), {}
        if fid == "metasploit":
            mods = {f"m{i}": {"name": "x", "references": ["CVE-" + c[4:]], "disclosure_date": "2001-01-01"}
                    for i, c in enumerate(sorted(self.msf))}
            mods.update({f"pad{i}": {"name": "pad", "references": []} for i in range(1000)})
            return json.dumps(mods).encode(), {}
        if fid == "poc":
            if url.endswith("/trees/master"):
                return json.dumps({"tree": [{"path": y, "type": "tree", "sha": "t" + y} for y in ("2025", "2026")]}).encode(), {}
            if "/git/trees/t" in url:
                y = url.rsplit("/t", 1)[-1]
                return json.dumps({"tree": [{"path": c + ".json", "sha": "s" + str(len(v)), "type": "blob"}
                                            for c, v in self.poc.items() if c.split("-")[1] == y]}).encode(), {}
            cid = url.rsplit("/", 1)[-1][:-5]
            if cid in self.poc:
                return json.dumps([{"created_at": c} for c in self.poc[cid]]).encode(), {}
            raise net.NotFound(url)
        if fid == "epss":
            ids = url.split("cve=", 1)[1].split(",")
            return json.dumps({"status-code": 200, "data": [{"cve": c, "epss": "0.0123", "percentile": "0.5", "date": "2026-12-22"}
                                                             for c in ids if c.endswith("1")]}).encode(), {}
        if fid == "cyberdetect":
            if "api.github.com" in url:
                return json.dumps({"tree": [{"path": p, "type": "blob", "sha": str(hash(t))} for p, t in self.hunts.items()]}).encode(), {}
            path = url.split("/main/", 1)[1]
            return self.hunts[path].encode(), {}
        raise net.FeedError(f"unexpected URL in test: {url}")


@contextmanager
def offline(world):
    def fake_fetch(url, **kw):
        return world.payload(url)
    with mock.patch.object(net, "fetch", side_effect=fake_fetch), mock.patch("time.sleep"):
        yield


class Sandbox:
    """A data directory and output directory that persist across several runs."""

    def __init__(self):
        self.dir = Path(tempfile.mkdtemp(prefix="patchgap-test-"))
        self.data, self.out = self.dir / "data", self.dir / "site"

    def run(self, world, now=None):
        world.now = now or world.now
        with offline(world):
            code = build.main(["--data", str(self.data), "--out", str(self.out), "--site", str(ROOT / "site"), "--now", iso(world.now)])
        return code

    def today(self):
        return json.loads((self.out / "data" / "today.json").read_text())

    def history(self):
        return json.loads((self.out / "data" / "history.json").read_text())

    def state(self):
        return json.loads((self.data / "state" / "state.json").read_text())

    def window_events(self, kind=None):
        t = self.today()
        return [e for e in t["events"] if e["firstSeen"] >= t["window"]["start"] and (kind is None or e["kind"] == kind)]

    def headline_cves(self):
        return sorted({e["cve"] for e in self.window_events("confirmed") if not e["bulk"]})

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)
