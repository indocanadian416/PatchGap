# Public data

PatchGap publishes two JSON files. Reuse them freely under PatchGap's MIT licence, but remember that the facts inside stay under each source's terms (see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)) and credit the sources.

| File | Site | Data branch |
|---|---|---|
| Current items | `https://indocanadian416.github.io/PatchGap/data/today.json` | `https://raw.githubusercontent.com/indocanadian416/PatchGap/data/public/today.json` |
| Background history | `https://indocanadian416.github.io/PatchGap/data/history.json` | `https://raw.githubusercontent.com/indocanadian416/PatchGap/data/public/history.json` |

Both are rebuilt every 30 minutes. All times are UTC in ISO 8601 (`2026-12-22T17:44:22Z`); dates are `YYYY-MM-DD`. Fields with no value are left out of `cves` entries rather than set to `null` or `0`.

## today.json

```json
{
  "schema": 1,
  "generatedAt": "2026-12-23T01:49:57Z",
  "dataVersion": "20261223014957",
  "torontoDay": "2026-12-22",
  "window": { "start": "2026-12-22T01:49:57Z", "end": "2026-12-23T01:49:57Z", "kind": "weekday", "ending": "in the last 24 hours" },
  "cisaCheckedAt": "2026-12-23T01:49:57Z",
  "events": [
    { "id": "confirmed:CVE-2026-145459:cisa", "kind": "confirmed", "cve": "CVE-2026-145459", "source": "cisa",
      "at": "2026-12-22T21:36:43Z", "date": "2026-12-22", "firstSeen": "2026-12-22T21:36:43Z",
      "late": false, "label": null, "bulk": null }
  ],
  "cves": {
    "CVE-2026-145459": {
      "cve": "CVE-2026-145459", "vendor": "Apple", "product": "iOS and iPadOS",
      "name": "Apple iOS and iPadOS SQL Injection Vulnerability", "desc": "Apple iOS and iPadOS contain …",
      "published": "2026-12-21T20:46:03Z", "cvss": 7.0, "cvssSource": "CVE record",
      "epss": 0.00355, "epssPercentile": 0.30893, "due": "2026-12-25", "action": "Apply mitigations …", "ransomware": "Unknown",
      "sources": [
        { "key": "cisa", "name": "CISA KEV", "date": "2026-12-22", "at": "2026-12-22T21:36:43Z",
          "how": "approximate (CISA timestamp in the CVE record)", "confirmed": true,
          "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-145459" }
      ],
      "earliest": { "date": "2026-12-22", "source": "CISA KEV" },
      "gapDays": 1,
      "exploit": { "signals": [ { "name": "CISA: active exploitation", "at": "2026-12-22T18:42:04Z", "note": "CISA enrichment timestamp" } ],
                   "first": { "name": "CISA: active exploitation", "at": "2026-12-22T18:42:04Z", "note": "CISA enrichment timestamp" } },
      "hunt": "https://github.com/indocanadian416/CyberDetect/blob/main/hunts/CD-168-cve-exposure-2026-12-22.md"
    }
  },
  "feeds": [ { "id": "cisa", "name": "CISA Known Exploited Vulnerabilities", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
               "lastSuccess": "2026-12-23T01:49:57Z", "behind": false } ]
}
```

### Top level

| Field | Meaning |
|---|---|
| `schema` | Format version. Changes that break readers increase it. |
| `generatedAt` | When this file was built. |
| `dataVersion` | `generatedAt` as digits, for cache keys. |
| `torontoDay` | The Toronto calendar date at build time. |
| `window` | The window at build time: `start`, `end`, `kind` (`weekday`, `weekend`, `monday`) and the headline `ending`. Readers should recalculate it for their own clock (see [METHODOLOGY.md](METHODOLOGY.md#the-window)). |
| `cisaCheckedAt` | Last time the CISA catalogue was read successfully. A "nothing new" claim is only valid if this is within 3 hours. |
| `events` | Every item first seen in the last 4 days, newest first. Filter by `firstSeen >= window.start` for the current window. |
| `cves` | One view per CVE in `events`. |
| `feeds` | Each source, its link, last successful update, and `behind` (failing now, or no success in 24 hours). |

### events[]

| Field | Meaning |
|---|---|
| `id` | Stable ID: `<kind>:<cve>[:<source>]`. |
| `kind` | `confirmed` (counts in the headline unless `bulk`), `reported` (other catalogues only), `exploit` (new CVE with public exploit code). |
| `cve` | CVE ID. |
| `source` | `cisa`, `cisa-ssvc`, `enisa`, `circl`, `kevintel`, `other`, `vulncheck`, or `exploit`. |
| `at` | Event time if known, otherwise `null`. For CISA listings this can be approximate (see `cves[].sources[].how`). |
| `date` | Event date (the catalogue's listing date). |
| `firstSeen` | When PatchGap first saw it. Decides window membership. |
| `late` | `true` if first seen more than 6 hours after its own date. |
| `label` | `Now confirmed by CISA`, `CISA reports active exploitation`, `Published with public exploit code`, `Gained public exploit code`, or `null`. |
| `bulk` | Group ID when part of a bulk import (more than 50 older CVEs from one catalogue in one run), else `null`. |

### cves{}

| Field | Meaning |
|---|---|
| `vendor`, `product`, `name`, `desc` | From CISA KEV for listed CVEs, else from the CVE record. |
| `published` | Disclosure time (CVE record, else NVD). |
| `cvss`, `cvssSource` | Base score and where it came from (`CVE record`, `CISA enrichment`, `NVD`). Absent when not scored. |
| `epss`, `epssPercentile` | FIRST EPSS probability (0 to 1) and percentile. Absent when not yet scored. |
| `due`, `action`, `ransomware` | CISA's federal due date, required action and known ransomware use. |
| `sources[]` | Each catalogue: `key`, `name`, `date`, `at`, `how` (how a time was derived), `confirmed`, `url` to its record. |
| `earliest` | The earliest confirmed listing date and its source. |
| `gapDays` | `earliest.date` minus the UTC date of `published`, in days. Negative means listed before disclosure. |
| `exploit.signals[]` | Public exploit code signals: `name`, `at` (or `null`), `note` (`seen by PatchGap`, `repository created (unverified)`, `CISA enrichment timestamp`, `known before PatchGap started`). |
| `exploit.first` | The earliest dated signal. |
| `hunt` | Link to a matching CyberDetect hunt, when there is one. |

## history.json

```json
{
  "asOf": "2026-12-22",
  "rule": "CISA KEV only; CVEs listed within 365 days of disclosure; gap = listing date minus UTC disclosure date",
  "rolling": { "from": "2025-12-23", "to": "2026-12-22", "n": 310, "noHeadStart": 80, "cumulative": [80, 113, "…", 268] },
  "medianByYear": [ { "year": 2023, "median": 4, "n": 141, "toDate": false } ],
  "noHeadStart": [ { "cve": "CVE-2026-…", "vendor": "…", "product": "…", "added": "2026-12-04", "published": "2026-12-04", "gap": 0 } ],
  "noHeadStartTotal": 80,
  "vendors": [ { "vendor": "Microsoft", "n": 40, "noHeadStart": 9, "median": 0 } ]
}
```

| Field | Meaning |
|---|---|
| `asOf` | The Toronto date the history was calculated for. |
| `rolling.n` | CISA KEV listings in the 365 days up to `asOf` that were listed within 365 days of disclosure. |
| `rolling.noHeadStart` | Of those, listed on or before the day of disclosure. |
| `rolling.cumulative[d]` | Of those, listed within `d` days of disclosure, for `d` = 0 to 90. Divide by `n` for the share. |
| `medianByYear[]` | Median gap for listings in each year from 2023; `toDate` marks the current year. |
| `noHeadStart[]` | Up to 200 of those CVEs, newest first; `noHeadStartTotal` is the full count. |
| `vendors[]` | Top 15 vendors in the rolling window with listing count, no-head-start count and median gap. |
