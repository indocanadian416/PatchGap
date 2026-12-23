# Architecture

PatchGap is a static site. A collector in GitHub Actions does all the work; visitors' browsers never contact the feeds, so a blocked feed or a company firewall cannot break the page.

```mermaid
flowchart LR
  subgraph Feeds
    KEV[CISA KEV<br/>cisa.gov + GitHub copy]
    CIRCL[CIRCL dump]
    EUVD[ENISA EUVD]
    NVD[NVD API]
    CVE[CVE List deltaLog<br/>+ delta bundles]
    EX[nuclei / Metasploit /<br/>PoC-in-GitHub]
    EPSS[FIRST EPSS]
    CD[CyberDetect hunts]
  end
  subgraph Actions["GitHub Actions: update.yml every 30 min"]
    C[collect<br/>patchgap/feeds.py] --> M[merge + events<br/>patchgap/engine.py]
    M --> V[validate + quick tests]
    V --> B[build<br/>patchgap/build.py]
  end
  Feeds --> C
  DB[(data branch<br/>state/ cache/ public/)] <--> C
  B --> DB
  B --> P[GitHub Pages<br/>index.html + data/today.json + data/history.json]
  P --> Browser
  DB -. fallback 2 .-> Browser
  KEV -. fallback 3: GitHub copy only .-> Browser
  LS[(today's saved copy<br/>localStorage)] -. fallback 4 .-> Browser
```

## Collector (Python, standard library only)

| File | Job |
|---|---|
| `patchgap/net.py` | HTTP with a 60-second timeout, 3 retries with increasing waits, `Retry-After`, conditional requests |
| `patchgap/feeds.py` | One function per feed. Each checks the response (type, expected fields, valid CVE IDs, sensible dates, not below 80% of its last good size) and raises `FeedError` if it is unusable |
| `patchgap/engine.py` | Saved state, merging by CVE ID, confirmed versus reported, events, late reports, bulk imports, rejections, pruning to 30 days |
| `patchgap/stats.py` | Background history from CISA KEV |
| `patchgap/window.py` | The daily window (mirrored in `site/assets/window.js`) |
| `patchgap/build.py` | Runs everything, writes `today.json` and `history.json`, renders `index.html` with a built-in copy, and publishes only if validation passes |
| `patchgap/health.py` | Opens, updates or closes the single pipeline-health issue |

### One run

1. Load `state/state.json` from the `data` branch. If it is missing or damaged, start again from the feeds (the first-run rule keeps old history from showing as new).
2. Collect each feed in its own `try`. A failing feed is logged in `state/feeds.json` with `failingSince`, and its last good copy in `cache/<feed>.json` is used instead. One failure never stops the others or fails the run.
3. Merge listings (CISA, ENISA, CIRCL, then others), then CVE records (SSVC, rejections), then exploit signals. Each new item gets `firstSeen`.
4. Build `today.json` (events first seen in the last 4 days, with a view of each CVE) and `history.json`.
5. Validate both files. If anything fails, nothing is published and the previous site stays live.
6. Render `index.html` from `site/index.template.html`, embedding the current window's items as a JSON block and as plain HTML for visitors without JavaScript.
7. Save state, cache and `public/` to the `data` branch as a single replaced commit.

## Workflows

| Workflow | When | What |
|---|---|---|
| `update.yml` | minutes 13 and 43 of every hour, manual, push to `main` | quick unit tests, collect, build, save the `data` branch, deploy to Pages, health issue, weekly heartbeat commit to `status/heartbeat.json` |
| `ci.yml` | pull requests, push to `main`, Mondays 09:27 UTC, manual | full unit tests and Playwright tests in Chromium, Firefox and WebKit at 320 to 1920 px |

They are separate so a slow browser test can never hold up fresh data. Overlapping update runs queue (`cancel-in-progress: false`), so a deployment is never cut off. Every action is pinned to a full commit SHA; each job has only the permissions it needs. Pull requests from forks run CI with a read-only token and no secrets, and cannot deploy.

GitHub may delay or skip scheduled runs; the 96-hour look-back covers that. It also disables schedules after 60 days without repository activity; the weekly heartbeat commit prevents it.

## Page (plain HTML, CSS and JavaScript)

| File | Job |
|---|---|
| `site/index.template.html` | Structure, Content Security Policy, built-in copy placeholders |
| `site/assets/app.js` | Loading, fallbacks, rendering. Every section draws in its own `try`, so bad data in one leaves the others intact. All feed text is inserted with `textContent`; only `https` links are allowed |
| `site/assets/window.js` | The window rule |
| `site/assets/styles.css` | Light and dark themes, stacked tables on phones, reduced motion |
| `site/assets/fonts/` | Archivo (OFL), self-hosted |

### Loading order

1. The built-in copy in the HTML is shown at once, so the page is never blank.
2. `./data/today.json` from the site.
3. If that fails or is over 90 minutes old: `https://raw.githubusercontent.com/indocanadian416/PatchGap/data/public/today.json`.
4. If the newest copy is still over 90 minutes old: CISA's GitHub copy of KEV, read by the browser, adding any listings the saved data does not have (labelled "Seen by your browser in CISA's catalogue").
5. If all of those fail: today's copy saved in the browser.

Each attempt has 8 seconds. Newer data is never replaced by older data (compared by `generatedAt`). The page checks again every 10 minutes and when the tab becomes visible, and re-draws every minute so expired items leave the window. Data requests carry a `v=` value that changes every 10 minutes so stale copies are not served.

The browser copy is stored with its Toronto date and deleted when the day changes; a page left open across midnight fetches new data and redraws without a reload. No service worker, cookies, trackers or outside scripts are used. `history.json` loads after the main content.

### Content Security Policy

GitHub Pages cannot send headers, so the policy is a `<meta>` tag: scripts, styles, fonts and images from the site only; connections to the site and `https://raw.githubusercontent.com` only; no inline scripts or styles (the built-in copy is a non-executable `application/json` block).
