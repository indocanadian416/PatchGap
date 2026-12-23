# Contributing to PatchGap

Thank you for helping. This guide assumes you have never contributed to PatchGap before. If anything here does not work, that is a bug: please open an issue.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ground rules

PatchGap stays useful because it stays strict. Changes should keep these rules:

- Every fact on the page comes from a feed and links to its record. No hand-written facts about CVEs.
- "Listed as exploited" is never presented as the date attacks began. No estimated patch dates.
- No links to exploit code.
- No search box, filters or refresh button; no outside scripts, fonts, trackers or cookies.
- Feed text is always inserted as text, never as HTML, and only `https` links are allowed.

## Set up

You need **Git**, **Python 3.11 or newer**, and, for browser tests only, **Node.js 20 or newer**.

```bash
git clone https://github.com/indocanadian416/PatchGap.git
cd PatchGap
```

There is nothing to install for the collector: it uses only the Python standard library.

## Run the tests

All tests use saved sample data, so they pass even when feeds are down.

```bash
python3 -m unittest discover -s tests -t .   # window, parsers, scenarios, statistics, health
node --test tests/js/window.test.mjs                        # the JavaScript window rule against the same cases
```

Browser tests (Chromium, Firefox and WebKit at 320 to 1920 px):

```bash
npm ci
npx playwright install --with-deps chromium firefox webkit
npm run test:e2e
```

`npm run test:e2e` first builds the site from the offline sample world in `tests/fake.py` into `tests/e2e/.site/`, then runs `tests/e2e/patchgap.spec.js`. To run one browser: `npx playwright test --project=chromium`.

## Look at the site

```bash
python3 -m tests.e2e.build_site
python3 -m http.server 8000 --directory tests/e2e/.site
```

Then open http://localhost:8000/. Page files are in `site/`: `index.template.html`, `assets/app.js`, `assets/styles.css`. Rebuild after editing them.

## Run the collector against live feeds

```bash
python3 -m patchgap.build --data ./databranch --out ./_site
python3 -m http.server 8000 --directory _site
```

The first run downloads about 200 MB of CVE records and takes a couple of minutes. Later runs reuse `./databranch`. Setting `GITHUB_TOKEN` (any token with public read access, for example from `gh auth token`) raises GitHub's API limits. Never commit a token.

## Where things are

| Path | What |
|---|---|
| `patchgap/feeds.py` | One collector function per feed |
| `patchgap/engine.py` | Merging, events, confirmed versus reported, late reports, bulk imports |
| `patchgap/stats.py` | Background history |
| `patchgap/window.py` and `site/assets/window.js` | The window rule, twice |
| `patchgap/build.py` | One full run, validation and page rendering |
| `tests/fake.py` | An offline world of feeds for scenario tests |
| `tests/fixtures/real/` | Trimmed real feed responses for parser tests |
| `docs/` | Sources, methodology, architecture, data format, runbook |

## Add a feed

1. Open a [New feed suggestion](https://github.com/indocanadian416/PatchGap/issues/new?template=new-feed.yml) first, with the official address and its terms. Feeds whose terms do not allow public display cannot be added.
2. Call the feed once and save a small, trimmed copy of the response in `tests/fixtures/real/`. Remove anything personal.
3. Write a function in `patchgap/feeds.py` that returns normalised data and raises `FeedError` if the response is unusable: wrong type, missing fields, invalid CVE IDs, impossible dates, or `check_size(...)` below 80% of the last good size.
4. Call it from `collect()` in `patchgap/build.py` through `run.guarded(...)`, so its failure cannot stop other feeds. Decide whether it is a confirmed source (`CONFIRMED` in `patchgap/engine.py`) or "reported elsewhere".
5. Add a parser test in `tests/test_feeds.py` and, if it changes what appears on the page, a scenario in `tests/test_scenarios.py`. Teach `tests/fake.py` to serve it.
6. Add it to `FEEDS` in `patchgap/build.py`, to [docs/SOURCES.md](docs/SOURCES.md) (address, fields, limits, terms, date checked) and to [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Suggest a correction

If a date or label on the page is wrong, use the [Data mistake](https://github.com/indocanadian416/PatchGap/issues/new?template=data-mistake.yml) form with a link to the source record. If the source itself is wrong, please report it to that source too; PatchGap does not hand-edit catalogue data.

## Open a pull request

1. Fork the repository and create a branch: `git checkout -b fix-late-label`.
2. Make your change with tests. If you change the window rule, change both implementations and add cases to `tests/window_cases.json`.
3. Run the tests above.
4. Update the docs and add a line to `CHANGELOG.md` under a new "Unreleased" heading.
5. Push and open a pull request. The template has a short checklist.

CI runs the full test suite on every pull request. Pull requests from forks run without secrets and cannot deploy anything. `@indocanadian416` reviews every change.
