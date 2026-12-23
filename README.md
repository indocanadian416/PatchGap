# PatchGap

**How long did defenders really have?**

[![Update](https://github.com/indocanadian416/PatchGap/actions/workflows/update.yml/badge.svg)](https://github.com/indocanadian416/PatchGap/actions/workflows/update.yml)
[![CI](https://github.com/indocanadian416/PatchGap/actions/workflows/ci.yml/badge.svg)](https://github.com/indocanadian416/PatchGap/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-informational.svg)](LICENSE)

**Live site: https://indocanadian416.github.io/PatchGap/**

PatchGap shows, every 30 minutes:

- vulnerabilities **confirmed exploited** in the current window, with a timeline from disclosure to public exploit code to the exploited listing and CISA's federal deadline, and the number of days defenders had;
- **new CVEs with public exploit code**, with CVSS and EPSS;
- background history from CISA KEV: a patch-cycle slider ("Would you have made it?"), the median head start by year, CVEs with no head start at all, and the vendors hit most.

![PatchGap on a desktop browser](docs/screenshot.png)

## How the window works

All times are Toronto time (`America/Toronto`, daylight saving handled).

- **Tuesday to Friday:** the last 24 hours.
- **Saturday, Sunday and Monday:** one combined edition that starts at whichever is earlier, 24 hours ago or Friday at 5:00 p.m.
- Every item stays visible for at least 24 hours from when PatchGap first saw it. Items first seen more than 6 hours after their own date are marked "Late report".

The full rules, with test cases, are in [docs/METHODOLOGY.md](docs/METHODOLOGY.md#the-window).

## What counts

- **Confirmed** means listed by CISA KEV, ENISA EUVD, or CIRCL as the original issuer, or marked "active" in CISA's enrichment of the CVE record. Only these count in the headline.
- Listings only in other catalogues appear separately as **"Reported by other sources, not yet confirmed"**.
- "Listed as exploited" is the date a catalogue confirmed it, **not** the date attacks began. PatchGap does not show or estimate patch dates.
- Every fact comes from a feed and links to its record. PatchGap never links to exploit code.

## Sources

CISA Known Exploited Vulnerabilities, CIRCL Vulnerability-Lookup, ENISA EU Vulnerability Database, NVD, the CVE List with CISA's enrichment, ProjectDiscovery nuclei templates, Metasploit, PoC-in-GitHub, and FIRST EPSS. Addresses, limits, terms and the date each was checked: [docs/SOURCES.md](docs/SOURCES.md). This product uses the NVD API but is not endorsed or certified by the NVD.

The collector runs in GitHub Actions and publishes ready-made JSON with the site, so visitors' browsers never contact the feeds. If a feed is down, its last good copy is used. How it fits together: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Reuse the data: [docs/DATA.md](docs/DATA.md).

## Quick start

You need Python 3.11 or newer. The collector uses only the standard library.

```bash
git clone https://github.com/indocanadian416/PatchGap.git
cd PatchGap
python3 -m unittest discover -s tests -t .      # unit and scenario tests, offline
python3 -m tests.e2e.build_site                  # build the site from saved sample data
python3 -m http.server 8000 --directory tests/e2e/.site
```

Open http://localhost:8000/. To build from the live feeds instead (about 2 minutes on the first run):

```bash
python3 -m patchgap.build --data ./databranch --out ./_site
python3 -m http.server 8000 --directory _site
```

Browser tests need Node.js 20 or newer:

```bash
npm ci
npx playwright install --with-deps chromium firefox webkit
npm run test:e2e
```

## Limits

- CISA, ENISA and CIRCL confirm exploitation after it happens; the real head start is often shorter than shown.
- CISA KEV lists only vulnerabilities that meet its criteria, so the history undercounts exploitation of products without clear remediation.
- Times for CISA's date-only listings are approximate and labelled so.
- Public exploit code signals vary in quality; PoC-in-GitHub repositories are unverified.
- GitHub can delay scheduled runs. The status line on the page shows the real age of the data.

More in [docs/METHODOLOGY.md](docs/METHODOLOGY.md#known-weaknesses).

## How to help

- Found a wrong date or a missing CVE? Use the [Data mistake](https://github.com/indocanadian416/PatchGap/issues/new?template=data-mistake.yml) or [Missing CVE](https://github.com/indocanadian416/PatchGap/issues/new?template=missing-cve.yml) forms.
- Know a feed PatchGap should read? [Suggest it](https://github.com/indocanadian416/PatchGap/issues/new?template=new-feed.yml).
- Want to contribute code? Start with [CONTRIBUTING.md](CONTRIBUTING.md). Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).
- Security problems: see [SECURITY.md](SECURITY.md). Questions: [SUPPORT.md](SUPPORT.md).

## Credits

Created by [Pratik](https://github.com/indocanadian416). Inspired by [Zero Day Clock](https://zerodayclock.com/). [See their open pipelines on GitHub](https://github.com/eppser/zerodayclock-pipelines).

PatchGap is independent and not affiliated with Zero Day Clock, CISA or any listed source. No code, text, design or data from Zero Day Clock is used.

Code and documentation: [MIT](LICENSE). Feed data stays under each source's own terms; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Archivo font: SIL Open Font License 1.1.
