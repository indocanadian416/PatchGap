# Third-party notices

PatchGap's own code is MIT licensed (see [LICENSE](LICENSE)). It uses the following third-party material.

## Font

**Archivo** by the Archivo Project Authors (Omnibus-Type), https://github.com/Omnibus-Type/Archivo. Licensed under the SIL Open Font License, Version 1.1. The licence text is in [site/assets/fonts/OFL.txt](site/assets/fonts/OFL.txt). The font file is the Latin variable subset distributed by Fontsource (`@fontsource-variable/archivo` 5.3.1), renamed `archivo-variable.woff2`.

## Libraries

- The site uses no third-party JavaScript or CSS libraries.
- The collector uses only the Python standard library.
- Tests use [Playwright](https://playwright.dev/) (`@playwright/test`, Apache License 2.0) as a development dependency. It is not shipped with the site.

## Data sources

Data shown on the site and stored on the `data` branch stays under each source's terms. Details, addresses and dates checked are in [docs/SOURCES.md](docs/SOURCES.md).

| Source | Terms |
|---|---|
| CISA Known Exploited Vulnerabilities catalog | Creative Commons 0 1.0 (CC0). Use of the CISA logo or DHS seal is not authorised and PatchGap does not use them. |
| CVE List (CVEProject/cvelistV5), including CISA ADP enrichment | CVE Terms of Use: "MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE®). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy." CVE® is a registered trademark of The MITRE Corporation. The vulnrichment data is CC0 1.0. |
| NVD API | This product uses the NVD API but is not endorsed or certified by the NVD. |
| ENISA EU Vulnerability Database | ENISA legal notice: "Reproduction of ENISA material published on this website is authorized, provided the source is acknowledged, unless it is stated otherwise." Source: ENISA EUVD. |
| CIRCL Vulnerability-Lookup | Public NDJSON dump published by CIRCL (Computer Incident Response Center Luxembourg). No separate data licence is stated; PatchGap credits CIRCL and links to each record. The Vulnerability-Lookup software is AGPL-3.0; PatchGap does not use its code. |
| FIRST EPSS | Published by FIRST as freely and openly accessible data. Scores credited to FIRST EPSS. |
| ProjectDiscovery nuclei-templates (CVE index only) | MIT License. Only CVE IDs are read; no templates are copied or linked. |
| Metasploit Framework module metadata (CVE references only) | BSD 3-Clause, Rapid7, Inc. Only CVE IDs are read; no modules are copied or linked. |
| PoC-in-GitHub (nomi-sec) | CC0 1.0. Only CVE IDs and repository creation dates are read; repositories are never linked. |
| CyberDetect (indocanadian416/CyberDetect) | The maintainer's own repository; read only, to link "Hunt for it". |

## Inspiration

PatchGap is inspired by [Zero Day Clock](https://zerodayclock.com/) ([open pipelines](https://github.com/eppser/zerodayclock-pipelines)). No code, text, design or data from Zero Day Clock is used. PatchGap is independent and not affiliated with Zero Day Clock, CISA or any listed source.
