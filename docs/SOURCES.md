# Sources

Every feed PatchGap reads, checked by calling it once before its collector was written. **Date checked: 2026-12-23.** If an address below changes, the collector fails for that feed only, keeps its last good copy, and the [runbook](RUNBOOK.md) explains what to do.

The collector sends the User-Agent `PatchGap-collector/1.0 (+https://github.com/indocanadian416/PatchGap)`, waits up to 60 seconds per request, retries 3 times with increasing waits, honours `Retry-After`, and uses `ETag` / `Last-Modified` where the server supports them.

## A. Exploited vulnerabilities

### 1. CISA Known Exploited Vulnerabilities (KEV)

| | |
|---|---|
| Addresses | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` and CISA's own GitHub copy `https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json` |
| Use | Both are fetched every run; the copy with the newer `dateReleased` wins. They count as one source. |
| Fields used | `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded` (date only), `shortDescription`, `requiredAction`, `dueDate`, `knownRansomwareCampaignUse`; catalogue `dateReleased` |
| Observed | 1,863 entries, `dateReleased` 2026-12-22T17:44:22Z, about 2 MB |
| Limits | None published. The cisa.gov address may refuse automated requests; the GitHub copy is then used. |
| Terms | CC0 1.0 ([licence](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)). The CISA logo and DHS seal are not licensed and are not used. |
| Role | Confirmed. Also the only source for the background history. |

### 2. CIRCL Vulnerability-Lookup

| | |
|---|---|
| Address | `https://vulnerability.circl.lu/dumps/kev_entries.ndjson` (one JSON object per line) |
| Use | One conditional download per run (`ETag`/`Last-Modified`; a 304 counts as a successful check). The paged `/api/kev/` endpoint is **not** used, because CIRCL asks people not to copy its dataset through the API. |
| Fields used | `vulnerability.vulnId` / `altId` (CVE ID), `gcve.origin_uuid` (who issued the entry), `evidence[].type`, `timestamps.asserted_at`, `timestamps.recorded_at` |
| Observed | 7,115 entries, about 12.7 MB |
| Issuers | From the Vulnerability-Lookup README: `1a89b78e-…` CIRCL; `405284c2-…` CISA; `cce329bf-…` ENISA; `caeb2787-…` KEVIntel; `c8fb6bf1-…` The Shadowserver Foundation. `fc16d4f5-…` is an unlisted honeypot catalogue. |
| Rules | Only entries issued by CIRCL count as confirmed. Entries issued by CISA or ENISA are copies and never count as extra sources; the `recorded_at` time of CISA copies is used as an approximate time for CISA's date-only listings. Entries with evidence type `honeypot` or `sinkhole` are skipped as sensor sightings. Other issuers (KEVIntel) are "reported elsewhere". |
| Terms | No separate data licence is published for the dumps. They are published openly by CIRCL for bootstrapping. PatchGap credits CIRCL and links to each record. |
| Role | Confirmed when CIRCL is the issuer; reported elsewhere otherwise. |

### 3. ENISA EU Vulnerability Database (EUVD)

| | |
|---|---|
| Address | `https://euvdservices.enisa.europa.eu/api/search?exploited=true&page=N&size=100` |
| Use | All pages, every run. `/api/exploitedvulnerabilities` is not used because it returns only a handful of recent records. |
| Fields used | `id` (EUVD ID), `aliases` (newline-separated; may hold several IDs or none), `exploitedSince` |
| Observed | `total` 1,898 |
| Dates | Written like `Dec 22, 2026, 12:00:00 AM` with no time zone. **Assumption: UTC.** A midnight value is treated as a date without a time. |
| Rules | Records without a CVE ID in `aliases` are skipped (they cannot be merged by CVE). |
| Terms | [ENISA legal notice](https://www.enisa.europa.eu/about-enisa/legal-notice): "Reproduction of ENISA material published on this website is authorized, provided the source is acknowledged." |
| Role | Confirmed. |

### 4. NVD CVE API 2.0 (KEV filter)

| | |
|---|---|
| Address | `https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage=2000&startIndex=N` |
| Use | A third copy of CISA's list, CVSS scores, and NVD publication dates for the history. Also, by `pubStartDate`/`pubEndDate`, the fallback for new CVEs when the CVE List cannot be read. |
| Check | A badly formed request returns every CVE (452,797 on 2026-12-23). A record is accepted only if it has `cisaExploitAdd`, and the feed fails if `totalResults` is more than 1.5 times CISA's catalogue (or 500 more). |
| Observed | `totalResults` 1,865 |
| Limits | Without an API key: 5 requests in a rolling 30 seconds. The collector waits 6.5 seconds between pages. |
| Terms | [NVD terms of use](https://nvd.nist.gov/developers/terms-of-use). Required notice, shown on the page: "This product uses the NVD API but is not endorsed or certified by the NVD." |
| Role | Copy of CISA (never an extra confirmed source); scores; dates. |

### 5. VulnCheck KEV (optional)

Read only when a `VULNCHECK_API_TOKEN` secret exists **and** the repository variable `VULNCHECK_PUBLIC_DISPLAY_OK` is set to `true` after confirming that VulnCheck's terms allow public display. Otherwise it is skipped silently. Not active at launch: no token is configured. Role: reported elsewhere.

## B. New and updated CVEs

### CVE List (CVEProject/cvelistV5)

| | |
|---|---|
| Change list | `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json` (about 30 MB, 30 days of changes; conditional request with `ETag`). Downloaded only by the collector, never by the browser. |
| Records | The CVE Project's own delta bundles on the same repository's releases (`…/releases/download/cve_<date>_at_end_of_day/<date>_delta_CVEs_at_end_of_day.zip` for past days, the latest hourly `…_delta_CVEs_at_HHMMZ.zip` for today), then single records `…/cves/<year>/<nnn>xxx/<CVE>.json` for anything missing. Each end-of-day bundle is read once. |
| Fields used | `cveMetadata.state`, `datePublished`, `dateUpdated`; CNA description, affected vendor and product, CVSS; CISA ADP container (`shortName` `CISA-ADP`): SSVC `Exploitation` (`none`, `poc`, `active`) and its timestamp, the `kev` entry, `providerMetadata.dateUpdated` |
| Observed | 3,314 changed CVEs in 24 hours; 8,773 in 96 hours |
| Rules | CVEs whose state is `REJECTED` are removed everywhere, including ones rejected after they were shown. |
| Terms | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse): MITRE grants a licence to reproduce and publicly display CVE records, provided MITRE's copyright designation and the licence are reproduced (see THIRD_PARTY_NOTICES.md). CISA's vulnrichment data is CC0 1.0. |
| Fallback | NVD by publication date (above). |

## C. Public exploit code

| Source | Address | What is read | Date used | Terms |
|---|---|---|---|---|
| CISA enrichment | in the CVE record (above) | SSVC `poc` or `active` | the SSVC timestamp | CC0 1.0 |
| ProjectDiscovery nuclei templates | `https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json` (one JSON object per line) | CVE IDs only | none given: "seen by PatchGap" | MIT |
| Metasploit Framework | `https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json` | CVE IDs in `references` only. `disclosure_date` is the vulnerability's date and is **never** used as an exploit date. | none given: "seen by PatchGap" | BSD 3-Clause |
| PoC-in-GitHub (nomi-sec) | `https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/<year>/<CVE>.json`; which files exist is read from the GitHub tree API for each year | repository `created_at` only | earliest creation on or after disclosure, labelled "unverified" | CC0 1.0 |

PoC-in-GitHub: a 404 means no entry, not a failure. Repositories created before the CVE was disclosed are ignored. Only CVEs published in the last 30 days are checked, and only when their file changes. PatchGap never links visitors to exploit code, templates, modules or repositories.

## D. Scores

| Score | Source | Notes |
|---|---|---|
| CVSS | CVE record (CNA), then CISA enrichment, then NVD | Shown as "Not scored" when missing, never 0 |
| EPSS | `https://api.first.org/data/v1/epss?cve=<IDs>`, batches of 80 IDs | Only for CVEs the page shows. New CVEs often have no score yet: "Not yet scored". FIRST publishes EPSS as freely and openly accessible data. |

## E. CyberDetect hunts

`https://api.github.com/repos/indocanadian416/CyberDetect/git/trees/main?recursive=1` lists `hunts/CD-*.md`; each changed file is read once from `raw.githubusercontent.com` and scanned for CVE IDs. A matching CVE gets a "Hunt for it" link to the file on GitHub. Read only. The maintainer's own repository.

## Not used

- Zero Day Clock's site or data: PatchGap is only inspired by it and does not scrape it.
- The CIRCL `/api/kev/` endpoint (see above).
- EUVD `/api/exploitedvulnerabilities` (too few records).
