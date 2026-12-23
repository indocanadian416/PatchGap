"""State, events and merging. Definitions are explained in plain language in docs/METHODOLOGY.md."""
from datetime import datetime, timedelta, timezone

from .feeds import iso, parse_time
from .window import TORONTO

SCHEMA = 1
CONFIRMED = ("cisa", "cisa-ssvc", "enisa", "circl")
SOURCE_NAMES = {
    "cisa": "CISA KEV",
    "cisa-ssvc": "CISA enrichment",
    "enisa": "ENISA EUVD",
    "circl": "CIRCL",
    "kevintel": "KEVIntel (via CIRCL)",
    "other": "Another catalogue (via CIRCL)",
    "vulncheck": "VulnCheck KEV",
}
LATE = timedelta(hours=6)
KEEP = timedelta(days=30)
BULK_LIMIT = 50


def new_state(now):
    return {"schema": SCHEMA, "createdAt": iso(now), "bootstrapped": False, "lastSuccessRun": None, "feeds": {},
            "cves": {}, "events": [], "records": {}, "exploits": {}, "ssvc": {}, "eodDone": [], "pocSha": {}}


def valid_state(s):
    return (isinstance(s, dict) and s.get("schema") == SCHEMA and isinstance(s.get("cves"), dict)
            and isinstance(s.get("events"), list) and isinstance(s.get("feeds"), dict))


def et_day_bounds(date_str):
    """Start and end (UTC) of a calendar date in US Eastern / Toronto time (same zone rules)."""
    y, m, d = map(int, date_str.split("-"))
    start = datetime(y, m, d, tzinfo=TORONTO)
    return start.astimezone(timezone.utc), (start + timedelta(days=1)).astimezone(timezone.utc)


def et_date(dt):
    return dt.astimezone(TORONTO).date().isoformat()


def is_late(first_seen, at, date):
    fs = parse_time(first_seen)
    if at:
        ref = parse_time(at)
    else:
        ref = et_day_bounds(date)[1] if date else None
    return bool(fs and ref and fs - ref > LATE)


def kev_time(cve, added, kev, circl_recorded, record, first_seen_dt, new_this_run):
    """Listing time for a date-only KEV entry, in the order the brief sets. Never invented."""
    if new_this_run and kev.get("dateReleased"):
        dr = parse_time(kev["dateReleased"])
        if dr and et_date(dr) == added:
            return iso(dr), "catalogue release time"
    rec = parse_time((circl_recorded or {}).get(cve))
    if rec and et_date(rec) == added:
        return iso(rec), "approximate (CIRCL recorded time)"
    ts = parse_time((record or {}).get("cisaTs"))
    if ts and et_date(ts) == added:
        return iso(ts), "approximate (CISA timestamp in the CVE record)"
    if first_seen_dt and et_date(first_seen_dt) == added:
        return iso(first_seen_dt), "approximate (first seen by PatchGap)"
    return None, None


class Engine:
    def __init__(self, state, now, bootstrap):
        self.s, self.now, self.bootstrap = state, now, bootstrap
        self.run_id = iso(now)
        self.new_events = []
        self.pending = {}  # records fetched this run, before apply_records stores them

    # ------------------------------------------------------------------ listings
    def add_listing(self, cve, key, date, at, how=None):
        c = self.s["cves"].setdefault(cve, {"src": {}})
        if c.get("rejected"):
            return
        src = c["src"]
        if key in src:
            # keep the earliest date a source has given
            if date and date < (src[key].get("date") or "9999"):
                src[key].update({"date": date, "at": at, "how": how})
            return
        if self.bootstrap:
            fs = at or (iso(et_day_bounds(date)[0]) if date else self.run_id)
        else:
            fs = self.run_id
        prior_conf = [k for k in src if k in CONFIRMED]
        prior_other = [k for k in src if k not in CONFIRMED]
        src[key] = {"date": date, "at": at, "how": how, "firstSeen": fs}
        c.setdefault("firstSeen", fs)
        if key in CONFIRMED:
            if prior_conf:
                return  # another catalogue adding an already confirmed CVE: not new
            c["confirmedAt"] = fs
            label = None
            if key == "cisa-ssvc":
                label = "CISA reports active exploitation"
            elif prior_other:
                label = f"Now confirmed by {SOURCE_NAMES[key].split(' ')[0]}"
            self._event("confirmed", cve, key, at, date, fs, label)
        elif not prior_conf and not prior_other:
            self._event("reported", cve, key, at, date, fs, None)

    def _event(self, kind, cve, key, at, date, fs, label):
        ev = {"id": f"{kind}:{cve}:{key}", "kind": kind, "cve": cve, "source": key, "at": at, "date": date,
              "firstSeen": fs, "late": is_late(fs, at, date), "label": label, "bulk": None, "run": self.run_id}
        self.s["events"].append(ev)
        self.new_events.append(ev)

    def apply_kev(self, kev, circl_data):
        recorded = (circl_data or {}).get("cisa_recorded") or {}
        for cve, it in kev["items"].items():
            known = "cisa" in self.s["cves"].get(cve, {}).get("src", {})
            fs_dt = None if self.bootstrap else self.now
            record = self.pending.get(cve) or self.s["records"].get(cve)
            at, how = kev_time(cve, it["added"], kev, recorded, record, fs_dt, not known and not self.bootstrap)
            if self.bootstrap and not at:
                at, how = kev_time(cve, it["added"], kev, recorded, record, None, True)
            self.add_listing(cve, "cisa", it["added"], at, how)

    def apply_simple(self, key, items):
        for cve, it in items.items():
            date = it.get("date") or (it.get("at") or "")[:10] or None
            self.add_listing(cve, key, date, it.get("at"))

    def apply_circl(self, data):
        if not data:
            return
        self.apply_simple("circl", data.get("circl") or {})
        for cve, it in (data.get("other") or {}).items():
            key = "kevintel" if it.get("source") == "KEVIntel" else "other"
            self.add_listing(cve, key, (it.get("at") or "")[:10], it.get("at"))

    # ------------------------------------------------------------------ records, SSVC, rejection
    def apply_records(self, records, lookback_start):
        for cve, rec in records.items():
            old = self.s["records"].get(cve) or {}
            if rec.get("st") == "REJECTED":
                self.s["cves"].setdefault(cve, {"src": {}})["rejected"] = True
                self.s["records"][cve] = {"u": rec.get("u"), "st": "REJECTED"}
                continue
            self.s.setdefault("ssvc", {})
            keep_desc = cve in self.s["exploits"] or rec.get("ssvc") in ("poc", "active") or cve in self.s["cves"]
            slim = dict(rec) if keep_desc else {k: v for k, v in rec.items() if k not in ("desc", "title")}
            if not keep_desc:
                slim["lite"] = True
            self.s["records"][cve] = slim
            prev = self.s["ssvc"].get(cve, old.get("ssvc"))
            if rec.get("ssvc") == "active" and prev != "active":
                ts = parse_time(rec.get("ssvcAt"))
                if self.bootstrap or (ts and ts >= lookback_start):
                    self.add_listing(cve, "cisa-ssvc", et_date(ts) if ts else None, iso(ts) if ts else None)
            if rec.get("ssvc"):
                self.s["ssvc"][cve] = rec["ssvc"]

    # ------------------------------------------------------------------ public exploit code
    def note_exploit(self, cve, signal, when):
        e = self.s["exploits"].setdefault(cve, {})
        if signal not in e:
            e[signal] = when

    def apply_exploit_sets(self, nuclei_ids, msf_ids):
        boot = "2000-01-01T00:00:00Z"
        for sig, ids in (("nuclei", nuclei_ids), ("metasploit", msf_ids)):
            for cve in ids or []:
                pub = (self.s["records"].get(cve) or {}).get("pub")
                self.note_exploit(cve, sig, (pub or boot) if self.bootstrap else self.run_id)
        for cve, rec in self.s["records"].items():
            if rec.get("ssvc") in ("poc", "active"):
                self.note_exploit(cve, "cisa-" + rec["ssvc"], rec.get("ssvcAt") or (rec.get("pub") if self.bootstrap else self.run_id))

    def exploit_events(self):
        """New CVEs with public exploit code: published with it, or gained it within 30 days of publication."""
        have = {e["cve"] for e in self.s["events"] if e["kind"] == "exploit"}
        for cve, sig in self.s["exploits"].items():
            if cve in have:
                continue
            rec = self.s["records"].get(cve) or {}
            pub = parse_time(rec.get("pub"))
            if not pub or rec.get("st") == "REJECTED" or self.now - pub > KEEP:
                continue
            times = [t for k, v in sig.items() if k not in ("pocCreated", "baseline")
                     for t in [parse_time(v if isinstance(v, str) else (v or [None])[0])] if t]
            if not times:
                continue
            first = min(times)
            if first - pub > KEEP:
                continue
            at = max(pub, first)
            fs = iso(at) if self.bootstrap or sig.get("baseline") else self.run_id
            label = "Published with public exploit code" if first <= pub + timedelta(hours=24) else "Gained public exploit code"
            ev = {"id": f"exploit:{cve}", "kind": "exploit", "cve": cve, "source": "exploit", "at": iso(at), "date": iso(at)[:10],
                  "firstSeen": fs, "late": is_late(fs, iso(at), None), "label": label, "bulk": None, "run": self.run_id}
            self.s["events"].append(ev)
            self.new_events.append(ev)

    # ------------------------------------------------------------------ bulk imports, pruning
    def mark_bulk(self, published):
        """More than 50 old CVEs added by one catalogue in one run: one summary line on the page."""
        by = {}
        for ev in self.new_events:
            if ev["kind"] not in ("confirmed", "reported"):
                continue
            pub = published.get(ev["cve"])
            old = (pub and ev["date"] and (datetime.fromisoformat(ev["date"]) - datetime.fromisoformat(pub[:10])).days > 365) \
                or (not pub and ev["date"] and int(ev["cve"][4:8]) < int(ev["date"][:4]) - 1)
            if old:
                by.setdefault(ev["source"], []).append(ev)
        for src, evs in by.items():
            if len(evs) > BULK_LIMIT:
                for ev in evs:
                    ev["bulk"] = f"{src}:{self.run_id}"

    def prune(self):
        cut = self.now - KEEP
        self.s["events"] = [e for e in self.s["events"] if (parse_time(e["firstSeen"]) or self.now) >= cut]
        keep_ids = set(self.s["cves"]) | {e["cve"] for e in self.s["events"]}
        recs = {}
        for cve, r in self.s["records"].items():
            pub = parse_time(r.get("pub"))
            u = parse_time(r.get("u"))
            if cve in keep_ids or (pub and pub >= cut - timedelta(days=7)) or (u and u >= cut):
                recs[cve] = r
        self.s["records"] = recs
