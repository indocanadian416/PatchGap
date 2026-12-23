# Methodology

How PatchGap decides what to show, in plain language. Field names refer to [DATA.md](DATA.md); feed details are in [SOURCES.md](SOURCES.md).

## The question

**How long did defenders really have?** For each exploited vulnerability, PatchGap counts the calendar days between the CVE's public disclosure and the day a trusted catalogue listed it as exploited.

## Dates

- **Disclosure** is when the CVE record was published (`datePublished` in the CVE List; NVD's `published` when the record is not available). Day gaps use the **UTC calendar date** of disclosure.
- **Exploited listing** is the date a catalogue added the CVE. CISA gives only a date. **It is not the date attacks began.** Attacks usually start earlier and are confirmed later, so the head start shown is an upper bound on the time defenders really had.
- **Days of head start** = listing date minus disclosure date, in whole calendar days. 0 means listed on the day of disclosure; a negative number means listed before the CVE record was published ("Listed 2 days before disclosure").
- When confirmed catalogues give different listing dates, the **earliest** is used and its source is named.
- **Times for date-only CISA listings.** Used only to order and label items, never to compute gaps. In this order, and only if it falls on the listing date in US Eastern time: the catalogue's `dateReleased` (for a listing that is new in this run); CIRCL's `recorded_at` for its copy of the CISA entry; CISA's timestamp in the CVE record; the time PatchGap first saw it. Otherwise no time is shown. PatchGap never invents a time.
- **ENISA dates** have no time zone; PatchGap treats them as UTC. A value of exactly midnight is treated as a date without a time.
- **Patch dates are not shown or estimated**: reliable dates are not available for every vendor. CISA's federal due date is shown as a benchmark.

## Confirmed and reported

- **Confirmed**: listed by CISA KEV, ENISA EUVD (exploited), or CIRCL as the original issuer, or marked `active` in CISA's enrichment of the CVE record ("CISA reports active exploitation"). Only confirmed items drive the headline and the timelines.
- **Reported elsewhere**: listed only by another catalogue (KEVIntel through CIRCL, or VulnCheck if enabled). Shown in a separate list, "Reported by other sources, not yet confirmed", and not counted in the headline.
- Copies are not sources: CISA and ENISA entries inside CIRCL, and NVD's KEV fields, never add a source.
- Honeypot and sinkhole sightings in CIRCL are skipped entirely.

## What counts as new

An item enters the window when PatchGap first sees one of these:

1. A CVE's **first** listing in any exploited catalogue, even for an old CVE.
2. CISA (or ENISA, or CIRCL) listing a CVE that until then only other catalogues had: "Now confirmed by CISA".
3. CISA's enrichment changing to `active` for a CVE no confirmed catalogue lists yet: "CISA reports active exploitation". It counts as confirmed. Only changes timestamped within the look-back are used, so an old `active` flag on a re-edited record does not appear as news.
4. A newly published CVE with public exploit code: "Published with public exploit code" (exploit code seen within 24 hours of publication).
5. A CVE published in the last 30 days that gains public exploit code: "Gained public exploit code".

**Not new:** another catalogue adding a CVE that is already confirmed. Its name is added to the sources.

**Bulk imports:** if one catalogue adds more than 50 CVEs in one run that were disclosed more than a year before their listing, they are grouped into one summary line with a "Show all" button and left out of the headline number, so they do not bury new listings.

**Rejected CVEs** are removed from every list, including ones rejected after they were shown.

## The window

Time zone: `America/Toronto`, with daylight saving handled by the time-zone database. "24 hours" means 24 elapsed hours, so the window is 24 real hours long even on the nights the clocks change.

- **Tuesday to Friday:** from 24 hours ago to now. Headline ending: "in the last 24 hours".
- **Saturday, Sunday and Monday:** one combined edition. It starts at whichever is **earlier**: 24 hours ago, or the most recent Friday at 5:00 p.m. Headline endings: "since Friday" (Saturday, Sunday) and "since Friday evening" (Monday).
- At 12:00 a.m. on Tuesday the normal 24-hour window resumes.

| Now (Toronto) | Window starts |
|---|---|
| Tue Dec 22, 12:01 a.m. | Mon Dec 21, 12:01 a.m. |
| Fri Dec 25, 4:59 p.m. | Thu Dec 24, 4:59 p.m. |
| Sat Dec 26, 9:00 a.m. | Fri Dec 25, 9:00 a.m. |
| Sat Dec 26, 6:00 p.m. | Fri Dec 25, 5:00 p.m. |
| Sun Dec 27, 12:00 p.m. | Fri Dec 25, 5:00 p.m. |
| Mon Dec 28, 11:59 p.m. | Fri Dec 25, 5:00 p.m. |
| Tue Dec 29, 12:00 a.m. | Mon Dec 28, 12:00 a.m. |

The rule is written twice, in `patchgap/window.py` and `site/assets/window.js`, and both are tested against the same file, `tests/window_cases.json`, which also covers both daylight-saving changes and New Year. A further test steps through 160 days in 30-minute steps and checks that every item stays visible for at least 24 hours.

**Which time decides membership.** An item is in the window from the moment PatchGap first saw it (`firstSeen`), so every item is visible for at least 24 hours even if the feed published it slightly before the collector ran. The real date is always shown. The page recalculates the window itself every minute, so expired items disappear even if its data file is a little old.

## Nothing gets missed

- `firstSeen` is saved for every CVE and every event, and state is kept for 30 days.
- Each run looks back at least 96 hours, or to the last successful run if that was longer ago.
- **Late report:** an item first seen more than 6 hours after its own date (for a date-only listing, after the end of that day in Eastern time) is labelled "Late report". It shows its real date and is counted in the window from `firstSeen`.
- **First run:** `firstSeen` is set to each event's own time, so old history is not shown as new.
- Every count on the page is the full count. Shortened lists always offer "Show all".

## Public exploit code

A CVE has public exploit code when CISA's enrichment says `poc` or `active`, or it appears in ProjectDiscovery's nuclei templates, in Metasploit, or in PoC-in-GitHub. Nuclei and Metasploit give no reliable date, so PatchGap shows when it first saw them ("seen by PatchGap"). Metasploit's `disclosure_date` is the vulnerability's date and is never used. PoC-in-GitHub repositories created before disclosure are ignored and the rest are labelled "unverified". PatchGap never links to exploit code.

The "New CVEs with public exploit code" table is sorted by CVSS, then EPSS. CVEs without a CVSS score are listed last and counted in the caption.

## Background history (sections 4 to 7)

Recalculated on every run from **CISA KEV only**, using CVEs listed within 365 days of disclosure, so other catalogues and very old CVEs do not distort the trend. Disclosure dates come from the CVE record when PatchGap has it, otherwise from NVD.

- **Rolling 12 months:** listings from 365 days before today (Toronto date) up to today.
- **Would you have made it?** For a patch cycle of *d* days, the count of those CVEs listed as exploited within *d* days of disclosure (gap ≤ *d*). The slider runs from 0 to 90 days.
- **The head start is only days:** the median gap for each listing year from 2023. The current year is marked "to date".
- **No head start at all:** CVEs listed on or before the day of disclosure (gap ≤ 0) in the rolling 12 months.
- **Vendors attackers hit most:** the 15 vendors with the most listings in the rolling 12 months, with their no-head-start count and median gap.

### Calculation check against the approved draft

The brief asked that, with the clock fixed at 2026-12-23T01:14:52Z and the data embedded in the approved design draft (`patchgap.html`), the code give 310 CVEs in the rolling 12 months with 77 without a head start, 232 of 310 (75%) for a 30-day cycle, 168 of 310 (54%) for a 7-day cycle, and medians 2023 = 4, 2024 = 6, 2025 = 7, 2026 = 5.

The draft file was not available when PatchGap was built, so that exact check could not be run. `tests/test_stats.py::DraftCheck` holds those expected numbers unchanged and runs as soon as the draft's data is saved in `tests/fixtures/draft/` (`kev.json`: CVE → `{"added": "YYYY-MM-DD", "vendor": …}`; `published.json`: CVE → disclosure date). On live data at the same clock (CISA KEV catalogue 2026.12.22 and NVD on 2026-12-23), the code gives **310** CVEs, **80** without a head start, **234 of 310 (75%)** for 30 days, **173 of 310 (56%)** for 7 days, and medians **4, 6, 7, 5**. The total and all four medians match; the three counts differ by 2 to 5 CVEs. Changing the disclosure source (CVE record, NVD, or the Toronto date instead of UTC) or the 12-month boundary did not reproduce the draft's counts, so the most likely cause is that the draft's embedded snapshot had slightly different dates for a few CVEs. This should be confirmed against the draft data.

## Known weaknesses

- Listing dates measure when a catalogue confirmed exploitation, not when it began. The real head start is often shorter.
- CISA lists only vulnerabilities that meet its criteria (an assigned CVE, reliable evidence, clear remediation), so the history undercounts exploitation in products without remediation guidance.
- Catalogue disagreements are resolved by taking the earliest confirmed date; an early date from one catalogue may reflect a different definition of "exploited".
- Exploit-code signals vary in quality. CISA's `poc` flag is broad; PoC-in-GitHub repositories are unverified and can be fake or harmful.
- Times for date-only listings are approximate and labelled so.
- A feed outage delays items. The look-back recovers them, and they are labelled "Late report" when more than 6 hours late.
- GitHub can delay scheduled workflow runs; the status line shows the real age of the data.
