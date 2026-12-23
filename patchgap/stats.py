"""Background history (page sections 4 to 7). CISA KEV only, CVEs listed within 365 days of disclosure.

gap = KEV dateAdded (calendar date) minus the UTC calendar date of disclosure (CVE publication).
A gap of 0 or less means defenders had no head start.
"""
from datetime import date, timedelta
from statistics import median

MAX_GAP = 365
SLIDER_MAX = 90


def gap_days(added, published):
    return (date.fromisoformat(added) - date.fromisoformat(published[:10])).days


def rows(kev_items, published):
    out = []
    for cve, it in kev_items.items():
        pub = published.get(cve)
        if not pub:
            continue
        g = gap_days(it["added"], pub)
        if g > MAX_GAP:
            continue
        out.append({"cve": cve, "vendor": it.get("vendor") or "", "product": it.get("product") or "",
                    "added": it["added"], "published": pub[:10], "gap": g})
    return sorted(out, key=lambda r: (r["added"], r["cve"]))


def _med(vals):
    m = median(vals)
    return int(m) if float(m).is_integer() else round(m, 1)


def history(kev_items, published, today):
    """`today` is the Toronto calendar date (datetime.date)."""
    all_rows = rows(kev_items, published)
    since = today - timedelta(days=365)
    rolling = [r for r in all_rows if since < date.fromisoformat(r["added"]) <= today]
    n = len(rolling)
    cumulative = [sum(1 for r in rolling if r["gap"] <= d) for d in range(SLIDER_MAX + 1)]
    no_head = sorted((r for r in rolling if r["gap"] <= 0), key=lambda r: (r["added"], r["cve"]), reverse=True)
    years = []
    for y in range(2023, today.year + 1):
        g = [r["gap"] for r in all_rows if r["added"][:4] == str(y) and r["added"] <= today.isoformat()]
        if g:
            years.append({"year": y, "median": _med(g), "n": len(g), "toDate": y == today.year})
    vend = {}
    for r in rolling:
        v = vend.setdefault(r["vendor"] or "Unknown", [])
        v.append(r["gap"])
    vendors = sorted(({"vendor": k, "n": len(v), "noHeadStart": sum(1 for g in v if g <= 0), "median": _med(v)}
                      for k, v in vend.items()), key=lambda x: (-x["n"], x["vendor"]))[:15]
    return {
        "asOf": today.isoformat(),
        "rule": "CISA KEV only; CVEs listed within 365 days of disclosure; gap = listing date minus UTC disclosure date",
        "rolling": {"from": (since + timedelta(days=1)).isoformat(), "to": today.isoformat(), "n": n,
                    "noHeadStart": len(no_head), "cumulative": cumulative},
        "medianByYear": years,
        "noHeadStart": no_head[:200],
        "noHeadStartTotal": len(no_head),
        "vendors": vendors,
    }
