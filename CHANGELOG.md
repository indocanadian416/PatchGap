# Changelog

All notable changes to PatchGap are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Removed
- Automatic dependency update pull requests. Security alerts stay on, and updates are made by hand.

## [1.0.0] - 2026-12-23

### Added
- Collector that merges CISA KEV (both official copies), CIRCL Vulnerability-Lookup, ENISA EUVD and NVD into one list per CVE, keeps saved state on a `data` branch, and never publishes files that fail validation.
- Confirmed versus "reported elsewhere" listings, "Now confirmed by CISA", "CISA reports active exploitation", late reports, bulk-import grouping, and removal of CVEs rejected later.
- New CVEs with public exploit code from CISA enrichment, nuclei templates, Metasploit and PoC-in-GitHub, with CVSS and EPSS.
- The daily window with the combined Saturday to Monday edition, implemented in Python and JavaScript and tested against one shared case file.
- Background history from CISA KEV: patch-cycle slider, median days by year, CVEs with no head start, and top vendors.
- Static site with a strict Content Security Policy, self-hosted Archivo font, light and dark mode, stacked tables on phones, and a no-JavaScript fallback.
- Fallback loading order: site data, the `data` branch, CISA's GitHub copy, then today's saved browser copy.
- Update workflow every 30 minutes with Pages deployment, a pipeline-health issue and a weekly heartbeat; CI workflow with unit tests and Playwright tests in Chromium, Firefox and WebKit.
- "Hunt for it" links to matching queries in the CyberDetect repository.

[1.0.0]: https://github.com/indocanadian416/PatchGap/releases/tag/v1.0.0
