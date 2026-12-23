"""One collector run: collect, merge, validate, build. Usage:

    python -m patchgap.build --data DATA_DIR --out OUT_DIR [--site site] [--now 2026-12-23T01:14:52Z]

DATA_DIR holds state/ and cache/ (the `data` branch). OUT_DIR receives the built site.
"""
import argparse
import html
import json
import os
import re
import shutil
import sys
import tempfile
import traceback
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import feeds, stats
from .engine import CONFIRMED, SOURCE_NAMES, Engine, new_state, valid_state
from .feeds import FeedError, iso, parse_time
from .window import TORONTO, ending, toronto_day, window

LOOKBACK = timedelta(hours=96)
SHOW_DAYS = 4
STALE_FEED = timedelta(hours=24)

FEEDS = [  # id, display name, link for visitors
    ("cisa", "CISA Known Exploited Vulnerabilities", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
    ("enisa", "ENISA EU Vulnerability Database (exploited)", "https://euvd.enisa.europa.eu/"),
    ("circl", "CIRCL Vulnerability-Lookup KEV", "https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/"),
    ("nvd", "NVD (CISA KEV copy, scores, fallback)", "https://nvd.nist.gov/"),
    ("cvelist", "CVE List (CVEProject/cvelistV5) with CISA enrichment", "https://github.com/CVEProject/cvelistV5"),
    ("nuclei", "ProjectDiscovery nuclei-templates (CVE index)", "https://github.com/projectdiscovery/nuclei-templates"),
    ("metasploit", "Metasploit Framework module metadata", "https://github.com/rapid7/metasploit-framework"),
    ("poc", "PoC-in-GitHub (nomi-sec)", "https://github.com/nomi-sec/PoC-in-GitHub"),
    ("epss", "FIRST EPSS", "https://www.first.org/epss/"),
    ("cyberdetect", "CyberDetect hunts (Pratik)", "https://github.com/indocanadian416/CyberDetect"),
]
OPTIONAL = {"vulncheck": ("VulnCheck KEV", "https://vulncheck.com/kev")}


def log(*a):
    print(*a, file=sys.stderr, flush=True)


class Run:
    def __init__(self, now, data_dir):
        self.now = now
        self.data = Path(data_dir)
        self.cache_dir = self.data / "cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        sp = self.data / "state" / "state.json"
        try:
            st = json.loads(sp.read_text())
        except (OSError, ValueError):
            st = None
        self.rebuilt = not valid_state(st)
        if self.rebuilt:
            log("state missing or damaged: rebuilding from the feeds")
            st = new_state(now)
        self.state = st
        self.bootstrap = not st.get("bootstrapped")
        self.failed = {}

    # cache of last good normalised data per feed
    def load_cache(self, name):
        try:
            return json.loads((self.cache_dir / f"{name}.json").read_text())
        except (OSError, ValueError):
            return None

    def save_cache(self, name, data):
        (self.cache_dir / f"{name}.json").write_text(json.dumps(data, separators=(",", ":")))

    def ok(self, name, count=None):
        f = self.state["feeds"].setdefault(name, {})
        f.update({"lastSuccess": iso(self.now), "lastAttempt": iso(self.now), "failingSince": None, "lastError": None})
        if count is not None:
            f["lastCount"] = count

    def fail(self, name, err):
        f = self.state["feeds"].setdefault(name, {})
        f["lastAttempt"] = iso(self.now)
        f["failingSince"] = f.get("failingSince") or iso(self.now)
        f["lastError"] = str(err)[:300]
        self.failed[name] = str(err)[:300]
        log(f"feed {name} failed: {err}")

    def last_count(self, name):
        return self.state["feeds"].get(name, {}).get("lastCount")

    def guarded(self, name, fn):
        """Run a collector; on failure keep the last good copy."""
        try:
            data = fn()
        except Exception as e:  # one feed must never stop the others
            if not isinstance(e, FeedError):
                log(traceback.format_exc())
            self.fail(name, e)
            return self.load_cache(name)
        if data is None:  # 304 Not Modified, or optional feed skipped
            return None
        self.save_cache(name, data)
        return data


def collect(run):
    now, st = run.now, run.state
    last_ok = parse_time(st.get("lastSuccessRun"))
    lookback_start = min(now - LOOKBACK, last_ok) if last_ok else now - LOOKBACK
    if run.bootstrap:
        lookback_start = now - timedelta(days=30)

    kev = run.guarded("cisa", lambda: feeds.cisa_kev(now, run.last_count("cisa")))
    if kev and "cisa" not in run.failed:
        run.ok("cisa", len(kev["items"]))

    cmeta = st["feeds"].get("circl", {})
    circl = run.guarded("circl", lambda: feeds.circl(now, {"etag": cmeta.get("etag"), "last_modified": cmeta.get("lastModified")}
                                                      if run.load_cache("circl") else {}, run.last_count("circl")))
    if "circl" not in run.failed:
        if circl is None:
            circl = run.load_cache("circl")
        else:
            st["feeds"].setdefault("circl", {}).update({"etag": circl.get("etag"), "lastModified": circl.get("last_modified")})
        run.ok("circl", (circl or {}).get("rows"))

    enisa = run.guarded("enisa", lambda: feeds.enisa(now, run.last_count("enisa")))
    if "enisa" not in run.failed and enisa:
        run.ok("enisa", len(enisa["items"]))

    cisa_n = len((kev or {}).get("items") or {}) or None
    nvd = run.guarded("nvd", lambda: feeds.nvd_kev(now, cisa_n, run.last_count("nvd")))
    if "nvd" not in run.failed and nvd:
        run.ok("nvd", len(nvd["items"]))

    vc = None
    if os.environ.get("VULNCHECK_API_TOKEN"):
        vc = run.guarded("vulncheck", lambda: feeds.vulncheck(now))
        if vc and "vulncheck" not in run.failed:
            run.ok("vulncheck", len(vc["items"]))

    # ---- B: new and updated CVE records
    records = {}
    dmeta = st["feeds"].get("cvelist", {})
    try:
        dl = feeds.deltalog({"etag": dmeta.get("etag")} if st["records"] else {})
        if dl is not None:
            st["feeds"].setdefault("cvelist", {})["etag"] = dl["etag"]
            need = {c: du for c, du in dl["changes"].items()
                    if (parse_time(du) or now) >= lookback_start and (st["records"].get(c, {}).get("u") or "") < du}
            got, done = feeds.cve_records(now, need, set(st.get("eodDone") or []), max_single=150 if run.bootstrap else 400)
            st["eodDone"] = (list(st.get("eodDone") or []) + done)[-60:]
            records.update(got)
            if need and len(got) < 0.5 * len(need):
                raise FeedError(f"only {len(got)} of {len(need)} changed CVE records could be fetched")
        run.ok("cvelist", len(records))
    except Exception as e:
        if not isinstance(e, FeedError):
            log(traceback.format_exc())
        run.fail("cvelist", e)
        try:  # fallback: NVD by published date
            records.update(feeds.nvd_recent(now, max(lookback_start, now - timedelta(days=7))))
        except Exception as e2:
            log(f"NVD fallback for new CVEs failed too: {e2}")

    eng = Engine(st, now, run.bootstrap)
    eng.pending = records
    # catalogue listings first, so a KEV listing (not the SSVC flag) is what confirms a CVE listed in both
    if kev:
        eng.apply_kev(kev, circl)
    if enisa:
        eng.apply_simple("enisa", enisa["items"])
    eng.apply_circl(circl)
    if vc:
        for cve, it in vc["items"].items():
            eng.add_listing(cve, "vulncheck", it["at"][:10], it["at"])
    eng.apply_records(records, lookback_start)

    # ---- C: public exploit code
    nuc = run.guarded("nuclei", lambda: feeds.nuclei(run.last_count("nuclei")))
    if nuc is not None and "nuclei" not in run.failed:
        run.ok("nuclei", len(nuc))
    msf = run.guarded("metasploit", lambda: feeds.metasploit(run.last_count("metasploit")))
    if msf is not None and "metasploit" not in run.failed:
        run.ok("metasploit", len(msf))
    eng.apply_exploit_sets(nuc, msf)

    recent = {c: r for c, r in st["records"].items()
              if r.get("st") != "REJECTED" and (p := parse_time(r.get("pub"))) and now - p <= timedelta(days=30)}
    try:
        tree = feeds.poc_tree({c.split("-")[1] for c in recent})
        # Until one full pass has finished (300 checks per run), repositories found count as starting data:
        # they keep their own date and are not shown as news, the same rule as a first run.
        baseline = run.bootstrap or not st.get("pocBaselined")
        checked, backlog = 0, False
        for cve in sorted(recent):
            sha = tree.get(cve)
            if not sha or st["pocSha"].get(cve) == sha:
                continue
            if checked >= POC_CHECKS:
                backlog = True
                continue
            created = feeds.poc_entries(cve, (recent[cve].get("pub") or "")[:10])
            checked += 1
            st["pocSha"][cve] = sha
            if created:
                eng.note_exploit(cve, "poc", created[0] if baseline else iso(now))
                st["exploits"][cve]["pocCreated"] = created[0]
                if baseline:
                    st["exploits"][cve]["baseline"] = True
        if not backlog:
            st["pocBaselined"] = True
        st["pocSha"] = {c: s for c, s in st["pocSha"].items() if c in recent}
        run.ok("poc", len(tree))
    except Exception as e:
        if not isinstance(e, FeedError):
            log(traceback.format_exc())
        run.fail("poc", e)

    eng.exploit_events()
    published = published_map(st, nvd)
    eng.mark_bulk(published)
    eng.prune()

    cd = run.guarded("cyberdetect", lambda: feeds.cyberdetect(run.load_cache("cyberdetect") or {}))
    if "cyberdetect" not in run.failed:
        run.ok("cyberdetect", len((cd or {}).get("files") or {}))
    hunts = feeds.hunt_map(cd)

    # records and scores for what the page will show
    shown = shown_events(st, now)
    need_full = {e["cve"] for e in shown}
    fetched = 0
    for cve in sorted(need_full):
        r = st["records"].get(cve)
        if (r is None or r.get("lite")) and fetched < 200:
            fetched += 1
            full = feeds.cve_record_single(cve)
            if full:
                st["records"][cve] = full
    try:
        scores = feeds.epss(need_full) if need_full else {}
        run.ok("epss", len(scores))
        st["epss"] = {**{k: v for k, v in (st.get("epss") or {}).items() if k in need_full}, **scores}
    except Exception as e:
        run.fail("epss", e)
    return {"kev": kev or run.load_cache("cisa"), "nvd": nvd or run.load_cache("nvd"), "enisa": enisa, "hunts": hunts,
            "published": published, "shown": shown}


def published_map(st, nvd):
    pub = {c: (n.get("published") or "")[:10] for c, n in ((nvd or {}).get("items") or {}).items() if n.get("published")}
    for c, r in st["records"].items():
        if r.get("pub"):
            pub[c] = r["pub"][:10]
    return pub


def shown_events(st, now):
    cut = now - timedelta(days=SHOW_DAYS)
    out = []
    for e in st["events"]:
        if st["cves"].get(e["cve"], {}).get("rejected") or (st["records"].get(e["cve"]) or {}).get("st") == "REJECTED":
            continue  # rejected later: removed everywhere
        fs = parse_time(e["firstSeen"])
        if fs and fs >= cut:
            out.append(e)
    return out


# --------------------------------------------------------------------------- public JSON
SOURCE_URL = {
    "cisa": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={cve}",
    "cisa-ssvc": "https://www.cve.org/CVERecord?id={cve}",
    "enisa": "https://euvd.enisa.europa.eu/vulnerability/{euvd}",
    "circl": "https://vulnerability.circl.lu/vuln/{cve}",
    "kevintel": "https://vulnerability.circl.lu/vuln/{cve}",
    "other": "https://vulnerability.circl.lu/vuln/{cve}",
    "vulncheck": "https://vulncheck.com/kev",
}
POC_CHECKS = 300

SIGNAL_NAMES = {"nuclei": "Nuclei template", "metasploit": "Metasploit module", "poc": "GitHub repository (unverified)",
                "cisa-poc": "CISA: proof of concept public", "cisa-active": "CISA: active exploitation"}


def cve_view(cve, st, ctx):
    kev = (ctx["kev"] or {}).get("items", {}).get(cve) or {}
    rec = st["records"].get(cve) or {}
    nvd = (ctx["nvd"] or {}).get("items", {}).get(cve) or {}
    enisa = ((ctx["enisa"] or {}).get("items") or {}).get(cve) or {}
    src = st["cves"].get(cve, {}).get("src", {})
    sources = []
    for k, v in sorted(src.items(), key=lambda kv: (kv[1].get("date") or "9999", kv[0])):
        url = SOURCE_URL.get(k, "").format(cve=cve, euvd=enisa.get("euvd") or "")
        if k == "enisa" and not enisa.get("euvd"):
            url = "https://euvd.enisa.europa.eu/"
        sources.append({"key": k, "name": SOURCE_NAMES.get(k, k), "date": v.get("date"), "at": v.get("at"),
                        "how": v.get("how"), "confirmed": k in CONFIRMED, "url": url})
    listing = [s for s in sources if s["confirmed"] and s["key"] != "cisa-ssvc" and s["date"]] or \
              [s for s in sources if s["confirmed"] and s["date"]]
    earliest = min(listing, key=lambda s: s["date"]) if listing else None
    published = ctx["published"].get(cve)
    gap = stats.gap_days(earliest["date"], published) if earliest and published else None
    score, ssrc = rec.get("cvss"), rec.get("cvssSrc")
    if score is None and nvd.get("cvss") is not None:
        score, ssrc = nvd["cvss"], "NVD"
    ep = (st.get("epss") or {}).get(cve)
    ex = st["exploits"].get(cve) or {}
    signals = []
    for k, v in ex.items():
        if k in ("pocCreated", "baseline") or k not in SIGNAL_NAMES:
            continue
        note = "seen by PatchGap"
        when = v
        if k == "poc" and ex.get("pocCreated"):
            when, note = ex["pocCreated"], "repository created (unverified)"
        elif k.startswith("cisa-"):
            note = "CISA enrichment timestamp"
        if when and when.startswith("2000-01-01"):
            when, note = None, "known before PatchGap started"
        signals.append({"name": SIGNAL_NAMES[k], "at": when[:19] + "Z" if when and len(when) > 20 else when, "note": note})
    dated = [s for s in signals if s["at"]]
    first_ex = min(dated, key=lambda s: s["at"]) if dated else None
    view = {
        "cve": cve,
        "vendor": kev.get("vendor") or rec.get("vendor") or "",
        "product": kev.get("product") or rec.get("product") or "",
        "name": kev.get("name") or rec.get("title") or "",
        "desc": (kev.get("desc") or rec.get("desc") or "")[:400 if kev else 220],
        "published": rec.get("pub") or (nvd.get("published") + "Z" if nvd.get("published") else None),
        "cvss": score, "cvssSource": ssrc if score is not None else None,
        "epss": ep["epss"] if ep else None, "epssPercentile": ep["pct"] if ep else None,
        "due": kev.get("due"), "action": kev.get("action") or None, "ransomware": kev.get("ransomware") or None,
        "sources": sources, "earliest": {"date": earliest["date"], "source": earliest["name"]} if earliest else None,
        "gapDays": gap,
        "exploit": {"signals": signals, "first": first_ex},
        "hunt": ctx["hunts"].get(cve),
    }
    return {k: v for k, v in view.items() if v not in (None, "", [], {}) and not (k == "exploit" and not v["signals"])}


def build_today(run, ctx):
    st, now = run.state, run.now
    start, end, kind = window(now)
    events = sorted(ctx["shown"], key=lambda e: e["firstSeen"], reverse=True)
    cves = {e["cve"]: cve_view(e["cve"], st, ctx) for e in events}
    feeds_out = []
    for fid, name, url in FEEDS + [(k, *v) for k, v in OPTIONAL.items() if k in st["feeds"]]:
        f = st["feeds"].get(fid, {})
        last = parse_time(f.get("lastSuccess"))
        feeds_out.append({"id": fid, "name": name, "url": url, "lastSuccess": f.get("lastSuccess"),
                          "behind": bool(f.get("failingSince")) or not last or now - last > STALE_FEED})
    return {
        "schema": 1,
        "generatedAt": iso(now),
        "dataVersion": now.strftime("%Y%m%d%H%M%S"),
        "torontoDay": toronto_day(now),
        "window": {"start": iso(start), "end": iso(end), "kind": kind, "ending": ending(now)},
        "cisaCheckedAt": st["feeds"].get("cisa", {}).get("lastSuccess"),
        "events": [{k: e[k] for k in ("id", "kind", "cve", "source", "at", "date", "firstSeen", "late", "label", "bulk")}
                   for e in events],
        "cves": cves,
        "feeds": feeds_out,
    }


def validate_today(t):
    assert t["schema"] == 1 and parse_time(t["generatedAt"])
    for e in t["events"]:
        assert re.match(r"^CVE-\d{4}-\d{4,}$", e["cve"]), e
        assert e["cve"] in t["cves"], e
        assert e["kind"] in ("confirmed", "reported", "exploit"), e
        assert parse_time(e["firstSeen"]), e
    for c in t["cves"].values():
        for s in c.get("sources", []):
            assert s["url"].startswith("https://"), s
        assert c.get("cvss") is None or 0 < c["cvss"] <= 10, c
    return True


def validate_history(h):
    assert h["rolling"]["n"] >= 0 and len(h["rolling"]["cumulative"]) == stats.SLIDER_MAX + 1
    assert h["rolling"]["cumulative"] == sorted(h["rolling"]["cumulative"])
    return True


# --------------------------------------------------------------------------- HTML
def esc(s):
    return html.escape(str(s if s is not None else ""), quote=True)


def fmt_et(iso_s, with_date=True):
    d = parse_time(iso_s).astimezone(TORONTO)
    h = d.strftime("%I").lstrip("0") or "12"
    ampm = "a.m." if d.hour < 12 else "p.m."
    t = f"{h}:{d.strftime('%M')} {ampm} ET"
    return f"{d.strftime('%b')} {d.day}, {t}" if with_date else t


def noscript_block(today):
    now = parse_time(today["generatedAt"])
    start = parse_time(today["window"]["start"])
    conf = sorted({e["cve"] for e in today["events"] if e["kind"] == "confirmed" and not e["bulk"]
                   and parse_time(e["firstSeen"]) >= start})
    n = len(conf)
    cisa_ok = today["cisaCheckedAt"] and now - parse_time(today["cisaCheckedAt"]) <= timedelta(hours=3)
    end = today["window"]["ending"]
    if n:
        head = f"{n} {'vulnerability' if n == 1 else 'vulnerabilities'} confirmed exploited {end}"
    elif cisa_ok:
        head = f"No new vulnerabilities confirmed exploited {end}"
    else:
        head = f"Latest confirmed update: {fmt_et(today['cisaCheckedAt'] or today['generatedAt'])}"
    items = "".join(
        f'<li><a href="https://www.cve.org/CVERecord?id={esc(c)}">{esc(c)}</a> {esc(today["cves"][c].get("vendor", ""))} '
        f'{esc(today["cves"][c].get("product", ""))}</li>' for c in conf)
    return head, items


def render(site_dir, out_dir, today, history):
    out = Path(out_dir)
    tmp = Path(tempfile.mkdtemp(prefix="patchgap-site-"))
    try:
        shutil.copytree(site_dir, tmp, dirs_exist_ok=True, ignore=shutil.ignore_patterns("index.template.html"))
        (tmp / "data").mkdir(exist_ok=True)
        tj = json.dumps(today, separators=(",", ":"), ensure_ascii=False)
        (tmp / "data" / "today.json").write_text(tj)
        (tmp / "data" / "history.json").write_text(json.dumps(history, separators=(",", ":")))
        head, items = noscript_block(today)
        tpl = (Path(site_dir) / "index.template.html").read_text()
        start = today["window"]["start"]
        snap = dict(today)
        snap["events"] = [e for e in today["events"] if e["firstSeen"] >= start]
        snap["cves"] = {e["cve"]: today["cves"][e["cve"]] for e in snap["events"]}
        snap["partial"] = True
        snapshot = json.dumps(snap, separators=(",", ":"), ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
        page = (tpl.replace("{{SNAPSHOT}}", snapshot)
                .replace("{{STATIC_HEADLINE}}", esc(head))
                .replace("{{STATIC_LIST}}", items or "<li>No items in this window.</li>")
                .replace("{{BUILT_AT}}", esc(fmt_et(today["generatedAt"])))
                .replace("{{BUILT_ISO}}", esc(today["generatedAt"]))
                .replace("{{WINDOW_TEXT}}", esc(f"{fmt_et(today['window']['start'])} to {fmt_et(today['window']['end'])}"))
                .replace("{{VERSION}}", esc(today["dataVersion"])))
        assert "{{" not in page, "unfilled placeholder"
        (tmp / "index.html").write_text(page)
        if out.exists():
            shutil.rmtree(out)
        shutil.move(str(tmp), str(out))
    finally:
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--site", default=str(Path(__file__).resolve().parent.parent / "site"))
    ap.add_argument("--now")
    a = ap.parse_args(argv)
    now = parse_time(a.now) if a.now else datetime.now(timezone.utc).replace(microsecond=0)
    run = Run(now, a.data)
    ctx = collect(run)
    st = run.state
    runs_path = Path(a.data) / "state" / "runs.json"
    try:
        runs = json.loads(runs_path.read_text())
    except (OSError, ValueError):
        runs = []
    published = False
    try:
        if not ctx["kev"]:
            raise RuntimeError("no CISA KEV data, current or saved")
        today = build_today(run, ctx)
        hist = stats.history(ctx["kev"]["items"], ctx["published"], now.astimezone(TORONTO).date())
        validate_today(today)
        validate_history(hist)
        render(a.site, a.out, today, hist)
        published = True
    except Exception:
        log("build failed validation; previous files are kept")
        log(traceback.format_exc())
    if published:
        st["bootstrapped"] = True
        st["lastSuccessRun"] = iso(now)
        sp = Path(a.data) / "state" / "state.json"
        sp.parent.mkdir(parents=True, exist_ok=True)
        tmpf = sp.with_suffix(".tmp")
        tmpf.write_text(json.dumps(st, separators=(",", ":")))
        tmpf.replace(sp)
        pub = Path(a.data) / "public"
        pub.mkdir(exist_ok=True)
        for f in ("today.json", "history.json"):
            shutil.copy(Path(a.out) / "data" / f, pub / f)
    runs.append({"at": iso(now), "published": published, "failed": sorted(run.failed), "rebuilt": run.rebuilt})
    runs_path.parent.mkdir(parents=True, exist_ok=True)
    runs_path.write_text(json.dumps(runs[-500:], indent=0))
    fs = {k: v for k, v in st["feeds"].items()}
    (Path(a.data) / "state" / "feeds.json").write_text(json.dumps(fs, indent=1))
    log(f"run {iso(now)}: published={published} failed={sorted(run.failed)} events={len(ctx['shown'])}")
    return 0 if published else 2


if __name__ == "__main__":
    sys.exit(main())
