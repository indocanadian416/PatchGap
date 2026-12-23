"""Feed collectors. Each returns normalised data or raises FeedError. See docs/SOURCES.md."""
import io
import json
import os
import re
import time
import zipfile
from datetime import datetime, timedelta, timezone

from . import net
from .net import FeedError, NotFound, NotModified

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CVE_ANY = re.compile(r"CVE-\d{4}-\d{4,}")

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
CIRCL_URL = "https://vulnerability.circl.lu/dumps/kev_entries.ndjson"
EUVD_URL = "https://euvdservices.enisa.europa.eu/api/search?exploited=true&page={page}&size=100"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DELTALOG_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
CVE_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{bucket}xxx/{id}.json"
RELEASES_API = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=40"
EOD_ZIP = "https://github.com/CVEProject/cvelistV5/releases/download/cve_{d}_at_end_of_day/{d}_delta_CVEs_at_end_of_day.zip"
NUCLEI_URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
MSF_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
POC_TREE = "https://api.github.com/repos/nomi-sec/PoC-in-GitHub/git/trees/master"
POC_RAW = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{y}/{id}.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={ids}"
VULNCHECK_URL = "https://api.vulncheck.com/v3/index/vulncheck-kev"
HUNTS_TREE = "https://api.github.com/repos/indocanadian416/CyberDetect/git/trees/main?recursive=1"
HUNTS_RAW = "https://raw.githubusercontent.com/indocanadian416/CyberDetect/main/{path}"
HUNTS_BLOB = "https://github.com/indocanadian416/CyberDetect/blob/main/{path}"

# CIRCL catalogue issuers, from the gcve.origin_uuid values listed in the Vulnerability-Lookup README.
CIRCL_ORIGINS = {
    "1a89b78e-f703-45f3-bb86-59eb712668bd": ("circl", "CIRCL"),
    "405284c2-e461-4670-8979-7fd2c9755a60": ("cisa-copy", "CISA"),
    "cce329bf-df49-4c6e-a027-80be2e6483bd": ("enisa-copy", "ENISA"),
    "caeb2787-0d58-4236-9039-7c86c3e566f3": ("kevintel", "KEVIntel"),
    "c8fb6bf1-f81f-4cb8-95b1-eadbb3b54ee8": ("shadowserver", "The Shadowserver Foundation"),
}
SENSOR_EVIDENCE = {"honeypot", "sinkhole"}


def gh_headers():
    tok = os.environ.get("GITHUB_TOKEN")
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def parse_time(s):
    if not s:
        return None
    s = str(s).strip()
    try:
        if len(s) == 10:
            return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def sane_date(s, *, lo="1999-01-01", now=None):
    """A YYYY-MM-DD string between 1999 and tomorrow, else None."""
    if not isinstance(s, str) or not re.match(r"^\d{4}-\d{2}-\d{2}$", s[:10]):
        return None
    s = s[:10]
    hi = ((now or datetime.now(timezone.utc)) + timedelta(days=2)).date().isoformat()
    return s if lo <= s <= hi else None


def check_size(name, count, last_count):
    if last_count and count < 0.8 * last_count:
        raise FeedError(f"{name}: {count} records, below 80% of last good size {last_count}")


# --------------------------------------------------------------------------- A1 CISA KEV
def cisa_kev(now, last_count=None):
    best, errors = None, []
    for url in KEV_URLS:
        try:
            d, _ = net.fetch_json(url)
            if not isinstance(d, dict) or not isinstance(d.get("vulnerabilities"), list) or not d.get("dateReleased"):
                raise FeedError(f"unexpected KEV shape from {url}")
            if best is None or str(d["dateReleased"]) > str(best[0]["dateReleased"]):
                best = (d, url)
        except FeedError as e:
            errors.append(str(e))
    if not best:
        raise FeedError("; ".join(errors) or "no KEV copy")
    d, url = best
    items = {}
    for v in d["vulnerabilities"]:
        cve, added = v.get("cveID"), sane_date(v.get("dateAdded"), now=now)
        if not (isinstance(cve, str) and CVE_RE.match(cve) and added):
            continue
        items[cve] = {
            "added": added,
            "due": sane_date(v.get("dueDate"), now=now + timedelta(days=400)),
            "vendor": (v.get("vendorProject") or "").strip(),
            "product": (v.get("product") or "").strip(),
            "name": (v.get("vulnerabilityName") or "").strip(),
            "desc": (v.get("shortDescription") or "").strip(),
            "action": (v.get("requiredAction") or "").strip(),
            "ransomware": (v.get("knownRansomwareCampaignUse") or "").strip(),
        }
    if len(items) < 0.95 * len(d["vulnerabilities"]):
        raise FeedError("too many KEV rows failed validation")
    check_size("cisa", len(items), last_count)
    return {"dateReleased": d["dateReleased"], "catalogVersion": d.get("catalogVersion"), "copy": url, "items": items}


# --------------------------------------------------------------------------- A2 CIRCL
def _cve_of(vuln):
    ids = [vuln.get("vulnId")] + list(vuln.get("altId") or [])
    for i in ids:
        if isinstance(i, str) and CVE_RE.match(i.strip()):
            return i.strip()
    return None


def circl(now, cache, last_count=None):
    """Original CIRCL listings, other catalogues, and CISA-copy recorded_at times."""
    try:
        body, h = net.fetch(CIRCL_URL, etag=cache.get("etag"), last_modified=cache.get("last_modified"))
    except NotModified:
        return None  # caller keeps last good data, counts as a successful check
    out = {"circl": {}, "other": {}, "cisa_recorded": {}, "skipped_sensor": 0}
    rows = 0
    for line in body.decode("utf-8", "replace").splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        rows += 1
        cve = _cve_of(r.get("vulnerability") or {})
        origin = (r.get("gcve") or {}).get("origin_uuid")
        if not cve or not origin:
            continue
        ev = r.get("evidence") or []
        types = {(e or {}).get("type") for e in ev} if isinstance(ev, list) else set()
        ts = r.get("timestamps") or {}
        role, label = CIRCL_ORIGINS.get(origin, ("other", "Another catalogue (via CIRCL)"))
        if role == "cisa-copy":
            rec = parse_time(ts.get("recorded_at"))
            if rec:
                out["cisa_recorded"][cve] = iso(rec)
            continue
        if role == "enisa-copy":
            continue  # a copy of ENISA: never an extra source
        if types & SENSOR_EVIDENCE or role == "shadowserver":
            out["skipped_sensor"] += 1
            continue
        at = parse_time(ts.get("asserted_at") or ts.get("first_seen_at"))
        if not at or at > now + timedelta(days=1):
            continue
        entry = {"at": iso(at), "source": label}
        bucket = out["circl"] if role == "circl" else out["other"]
        prev = bucket.get(cve)
        if not prev or entry["at"] < prev["at"]:
            bucket[cve] = entry
    if rows == 0:
        raise FeedError("CIRCL dump empty")
    check_size("circl", rows, last_count)
    out["rows"] = rows
    out["etag"], out["last_modified"] = h.get("ETag") or h.get("Etag"), h.get("Last-Modified")
    return out


# --------------------------------------------------------------------------- A3 ENISA EUVD
def parse_euvd_date(s):
    """EUVD writes "Oct 16, 2026, 12:00:00 AM" with no zone. We treat it as UTC (docs/METHODOLOGY.md)."""
    if not s:
        return None
    for f in ("%b %d, %Y, %I:%M:%S %p", "%b %d, %Y, %I:%M:%S\u202f%p"):
        try:
            return datetime.strptime(s.strip(), f).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def enisa(now, last_count=None, sleep=time.sleep):
    items, page, total = {}, 0, None
    while True:
        d, _ = net.fetch_json(EUVD_URL.format(page=page))
        if not isinstance(d, dict) or not isinstance(d.get("items"), list):
            raise FeedError("unexpected EUVD shape")
        total = d.get("total") if total is None else total
        for it in d["items"]:
            aliases = [a.strip() for a in str(it.get("aliases") or "").split("\n")]
            cves = [a for a in aliases if CVE_RE.match(a)]
            since = parse_euvd_date(it.get("exploitedSince"))
            if not cves or not since or since > now + timedelta(days=1):
                continue  # no CVE ID: cannot be merged by CVE
            for cve in cves:
                at = None if (since.hour, since.minute, since.second) == (0, 0, 0) else iso(since)
                entry = {"date": since.date().isoformat(), "at": at, "euvd": it.get("id")}
                if cve not in items or entry["date"] < items[cve]["date"]:
                    items[cve] = entry
        page += 1
        if not d["items"] or page * 100 >= (total or 0) or page > 200:
            break
        sleep(0.5)
    if not isinstance(total, int) or total <= 0:
        raise FeedError("EUVD returned no exploited records")
    check_size("enisa", len(items), last_count)
    return {"items": items, "total": total}


# --------------------------------------------------------------------------- A4 NVD KEV filter
def _nvd_cvss(cve):
    m = cve.get("metrics") or {}
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for x in m.get(k) or []:
            s = (x.get("cvssData") or {}).get("baseScore")
            if isinstance(s, (int, float)):
                return float(s)
    return None


def nvd_kev(now, cisa_count, last_count=None, sleep=time.sleep):
    items, start, total = {}, 0, None
    while True:
        d, _ = net.fetch_json(f"{NVD_URL}?hasKev&resultsPerPage=2000&startIndex={start}")
        total = d.get("totalResults") if total is None else total
        limit = max(int((cisa_count or 1500) * 1.5), (cisa_count or 1500) + 500)
        if not isinstance(total, int) or total > limit:
            raise FeedError(f"NVD KEV filter ignored: {total} results against about {cisa_count} in CISA KEV")
        for v in d.get("vulnerabilities") or []:
            c = v.get("cve") or {}
            if not c.get("cisaExploitAdd") or not CVE_RE.match(c.get("id", "")):
                continue
            items[c["id"]] = {
                "added": sane_date(c.get("cisaExploitAdd"), now=now),
                "due": c.get("cisaActionDue"),
                "published": (c.get("published") or "")[:19] or None,
                "status": c.get("vulnStatus"),
                "cvss": _nvd_cvss(c),
            }
        start += 2000
        if start >= total:
            break
        sleep(6.5)  # public rate limit: 5 requests in a rolling 30 seconds
    check_size("nvd", len(items), last_count)
    return {"items": items, "total": total}


def nvd_recent(now, since, sleep=time.sleep):
    """Fallback for new CVEs: NVD by published date."""
    out = {}
    s = since.strftime("%Y-%m-%dT%H:%M:%S.000")
    e = now.strftime("%Y-%m-%dT%H:%M:%S.000")
    start = 0
    while True:
        d, _ = net.fetch_json(f"{NVD_URL}?pubStartDate={s}&pubEndDate={e}&resultsPerPage=2000&startIndex={start}")
        for v in d.get("vulnerabilities") or []:
            c = v.get("cve") or {}
            if not CVE_RE.match(c.get("id", "")):
                continue
            desc = next((x.get("value") for x in c.get("descriptions") or [] if x.get("lang") == "en"), "")
            out[c["id"]] = {
                "u": c.get("lastModified"), "st": "REJECTED" if c.get("vulnStatus") == "Rejected" else "PUBLISHED",
                "pub": iso(parse_time(c.get("published"))), "cvss": _nvd_cvss(c), "cvssSrc": "NVD" if _nvd_cvss(c) else None,
                "desc": desc[:400], "vendor": "", "product": "", "via": "nvd",
            }
        start += 2000
        if start >= (d.get("totalResults") or 0):
            break
        sleep(6.5)
    return out


# --------------------------------------------------------------------------- A5 VulnCheck (optional)
def vulncheck(now):
    tok = os.environ.get("VULNCHECK_API_TOKEN")
    if not tok or os.environ.get("VULNCHECK_PUBLIC_DISPLAY_OK") != "true":
        return None  # skipped silently: no token, or display terms not confirmed
    items, cursor = {}, None
    for _ in range(100):
        url = VULNCHECK_URL + ("?start_cursor=" + cursor if cursor else "?start_cursor")
        d, _ = net.fetch_json(url, headers={"Authorization": f"Bearer {tok}"})
        for it in d.get("data") or []:
            at = parse_time(it.get("date_added"))
            for cve in it.get("cve") or []:
                if CVE_RE.match(cve) and at:
                    items[cve] = {"at": iso(at), "source": "VulnCheck KEV"}
        cursor = (d.get("_meta") or {}).get("next_cursor")
        if not cursor:
            break
    return {"items": items}


# --------------------------------------------------------------------------- B CVE records
def parse_record(j):
    meta = j.get("cveMetadata") or {}
    cid = meta.get("cveId")
    if not isinstance(cid, str) or not CVE_RE.match(cid):
        return None
    cna = (j.get("containers") or {}).get("cna") or {}
    rec = {"u": meta.get("dateUpdated"), "st": meta.get("state"), "pub": iso(parse_time(meta.get("datePublished")))}
    if rec["st"] == "REJECTED":
        return cid, rec
    desc = next((d.get("value") for d in cna.get("descriptions") or [] if str(d.get("lang", "")).startswith("en")), "")
    aff = (cna.get("affected") or [{}])[0]
    rec.update({"desc": (desc or "")[:400], "vendor": (aff.get("vendor") or "")[:80], "product": (aff.get("product") or "")[:120],
                "title": (cna.get("title") or "")[:200]})
    rec["cvss"], rec["cvssSrc"] = _metric_score(cna.get("metrics")), "CVE record"
    if rec["cvss"] is None:
        rec["cvssSrc"] = None
    for adp in (j.get("containers") or {}).get("adp") or []:
        pm = adp.get("providerMetadata") or {}
        if pm.get("shortName") != "CISA-ADP":
            continue
        rec["cisaTs"] = pm.get("dateUpdated")
        if rec["cvss"] is None:
            s = _metric_score(adp.get("metrics"))
            if s is not None:
                rec["cvss"], rec["cvssSrc"] = s, "CISA enrichment"
        for m in adp.get("metrics") or []:
            o = m.get("other") or {}
            if o.get("type") == "ssvc":
                for opt in (o.get("content") or {}).get("options") or []:
                    if "Exploitation" in opt:
                        rec["ssvc"] = str(opt["Exploitation"]).lower()
                        rec["ssvcAt"] = (o.get("content") or {}).get("timestamp")
            elif o.get("type") == "kev":
                rec["kev"] = (o.get("content") or {}).get("dateAdded")
    return cid, rec


def _metric_score(metrics):
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
        for m in metrics or []:
            s = (m.get(key) or {}).get("baseScore")
            if isinstance(s, (int, float)):
                return float(s)
    return None


def deltalog(cache):
    try:
        body, h = net.fetch(DELTALOG_URL, etag=cache.get("etag"))
    except NotModified:
        return None
    try:
        d = json.loads(body)
    except ValueError:
        raise FeedError("deltaLog is not valid JSON") from None
    if not isinstance(d, list) or not d or "fetchTime" not in d[0]:
        raise FeedError("unexpected deltaLog shape")
    changes = {}
    for e in d:
        for k in ("new", "updated"):
            for x in e.get(k) or []:
                cid, du = x.get("cveId"), x.get("dateUpdated")
                if isinstance(cid, str) and CVE_RE.match(cid) and du:
                    if cid not in changes or du > changes[cid]:
                        changes[cid] = du
    oldest = d[-1]["fetchTime"]
    return {"changes": changes, "oldest": oldest, "etag": h.get("ETag") or h.get("Etag")}


def _zip_records(url, headers=None):
    body, _ = net.fetch(url, headers=headers, timeout=120)
    out = {}
    with zipfile.ZipFile(io.BytesIO(body)) as z:
        for n in z.namelist():
            if not n.endswith(".json"):
                continue
            try:
                p = parse_record(json.loads(z.read(n)))
            except ValueError:
                continue
            if p:
                out[p[0]] = p[1]
    return out


def cve_records(now, need, done_eod, sleep=time.sleep, max_single=400):
    """Fetch records for `need` {cve: dateUpdated}. Uses the CVE Project's delta bundles first,
    then single records. Returns (records, processed_end_of_day_tags)."""
    got, new_done = {}, []
    days = sorted({du[:10] for du in need.values()})
    today = now.date().isoformat()
    for d in days:
        if d == today:
            continue
        tag = f"cve_{d}_at_end_of_day"
        if tag in done_eod:
            continue
        try:
            got.update(_zip_records(EOD_ZIP.format(d=d)))
            new_done.append(tag)
        except (FeedError, NotFound, zipfile.BadZipFile):
            pass
    if today in days or any(c not in got for c in need):
        try:
            rel, _ = net.fetch_json(RELEASES_API, headers=gh_headers())
            for r in rel:
                if r.get("tag_name", "").startswith(f"cve_{today}_") and not r["tag_name"].endswith("0000Z"):
                    a = next((a for a in r.get("assets") or [] if "_delta_CVEs_at_" in a.get("name", "")), None)
                    if a:
                        got.update(_zip_records(a["browser_download_url"]))
                    break
        except (FeedError, NotFound, zipfile.BadZipFile):
            pass
    missing = [c for c, du in need.items() if c not in got or (got[c].get("u") or "") < du]
    for cid in missing[:max_single]:
        y, num = cid.split("-")[1], cid.split("-")[2]
        bucket = num[:-3] if len(num) > 3 else "0"
        try:
            j, _ = net.fetch_json(CVE_RAW.format(y=y, bucket=bucket, id=cid), retries=1)
            p = parse_record(j)
            if p:
                got[p[0]] = p[1]
        except (FeedError, NotFound):
            continue
    return got, new_done


def cve_record_single(cid):
    y, num = cid.split("-")[1], cid.split("-")[2]
    bucket = num[:-3] if len(num) > 3 else "0"
    try:
        j, _ = net.fetch_json(CVE_RAW.format(y=y, bucket=bucket, id=cid), retries=1)
    except (FeedError, NotFound):
        return None
    p = parse_record(j)
    return p[1] if p else None


# --------------------------------------------------------------------------- C public exploit code
def nuclei(last_count=None):
    body, _ = net.fetch(NUCLEI_URL)
    ids = set()
    for line in body.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except ValueError:
            continue
        i = o.get("ID")
        if isinstance(i, str) and CVE_RE.match(i):
            ids.add(i)
    if not ids:
        raise FeedError("nuclei cves.json had no CVE IDs")
    check_size("nuclei", len(ids), last_count)
    return sorted(ids)


def metasploit(last_count=None):
    d, _ = net.fetch_json(MSF_URL, timeout=120)
    if not isinstance(d, dict) or len(d) < 1000:
        raise FeedError("unexpected Metasploit metadata")
    ids = set()
    for m in d.values():
        for ref in m.get("references") or []:
            if isinstance(ref, str) and ref.startswith("CVE-"):
                c = "CVE-" + ref[4:]
                if CVE_RE.match(c):
                    ids.add(c)
    # disclosure_date is the vulnerability's date, never an exploit date: not used.
    check_size("metasploit", len(ids), last_count)
    return sorted(ids)


def poc_tree(years):
    """{cve: blob_sha} for the given CVE-ID years in nomi-sec/PoC-in-GitHub."""
    root, _ = net.fetch_json(POC_TREE, headers=gh_headers())
    shas = {t["path"]: t["sha"] for t in root.get("tree") or [] if t.get("type") == "tree"}
    out = {}
    for y in sorted(years):
        if y not in shas:
            continue
        t, _ = net.fetch_json(f"https://api.github.com/repos/nomi-sec/PoC-in-GitHub/git/trees/{shas[y]}", headers=gh_headers())
        for f in t.get("tree") or []:
            p = f.get("path", "")
            if p.endswith(".json") and CVE_RE.match(p[:-5]):
                out[p[:-5]] = f["sha"]
    return out


def poc_entries(cve, published_date):
    """Repositories for one CVE created on or after its disclosure date. A 404 means no entry."""
    y = cve.split("-")[1]
    try:
        d, _ = net.fetch_json(POC_RAW.format(y=y, id=cve), retries=1)
    except NotFound:
        return []
    if not isinstance(d, list):
        raise FeedError(f"unexpected PoC-in-GitHub entry for {cve}")
    out = []
    for r in d:
        c = (r.get("created_at") or "")[:19]
        if not c or (published_date and c[:10] < published_date):
            continue  # created before disclosure: ignored
        out.append(c + "Z")
    return sorted(out)


# --------------------------------------------------------------------------- D EPSS
def epss(cves, sleep=time.sleep):
    out = {}
    ids = sorted(set(cves))
    for i in range(0, len(ids), 80):
        batch = ids[i:i + 80]
        d, _ = net.fetch_json(EPSS_URL.format(ids=",".join(batch)))
        if d.get("status-code") not in (200, None) or not isinstance(d.get("data"), list):
            raise FeedError("unexpected EPSS response")
        for r in d["data"]:
            try:
                out[r["cve"]] = {"epss": float(r["epss"]), "pct": float(r["percentile"]), "date": r.get("date")}
            except (KeyError, TypeError, ValueError):
                continue
        if i + 80 < len(ids):
            sleep(1)
    return out


# --------------------------------------------------------------------------- CyberDetect hunts
def cyberdetect(cache):
    """{cve: hunt_url} read from indocanadian416/CyberDetect hunts/*.md (read only)."""
    t, _ = net.fetch_json(HUNTS_TREE, headers=gh_headers())
    files = {f["path"]: f["sha"] for f in t.get("tree") or []
             if f.get("type") == "blob" and re.match(r"^hunts/CD-\d+.*\.md$", f.get("path", ""))}
    if not files:
        raise FeedError("CyberDetect has no hunts/CD-*.md files")
    old = cache.get("files") or {}
    out_files = {}
    for path, sha in files.items():
        if old.get(path, {}).get("sha") == sha:
            out_files[path] = old[path]
            continue
        body, _ = net.fetch(HUNTS_RAW.format(path=path), retries=1)
        text = body.decode("utf-8", "replace")
        out_files[path] = {"sha": sha, "cves": sorted(set(CVE_ANY.findall(text)))}
    return {"files": out_files}


def hunt_map(cd):
    m = {}
    for path in sorted((cd or {}).get("files") or {}):
        for c in cd["files"][path]["cves"]:
            m.setdefault(c, HUNTS_BLOB.format(path=path))
    return m
