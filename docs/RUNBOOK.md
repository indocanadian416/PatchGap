# Runbook

What to do when something goes wrong. The site is built so visitors keep seeing the last good data while you fix things: a failing feed keeps its last good copy, and a build that fails validation is never deployed.

Useful places:

- Runs: https://github.com/indocanadian416/PatchGap/actions
- Saved state: the `data` branch, files `state/feeds.json` (per-feed status and last error) and `state/runs.json` (every run, whether it published)
- Health issue: open issues with the `pipeline-health` label, opened and closed automatically

## A feed is failing

1. Open `state/feeds.json` on the `data` branch, or the health issue. `lastError` says what happened (timeout, HTTP status, failed check).
2. Open the feed's address from [SOURCES.md](SOURCES.md) in a browser.
   - **Temporary outage:** nothing to do. The last good copy is used and the feed recovers by itself. The Sources section on the page shows only its last update date.
   - **Address changed:** find the new official address in the provider's documentation, update the constant at the top of `patchgap/feeds.py` and `docs/SOURCES.md`, and push.
   - **Format changed:** save a trimmed copy of the new response in `tests/fixtures/real/`, update the parser in `patchgap/feeds.py` and its test in `tests/test_feeds.py`, and push.
   - **"below 80% of last good size":** the feed shrank suddenly. Check whether it was a real removal. If it was, delete that feed's `lastCount` under `feeds` in `state/state.json` on the `data` branch, then run the Update workflow. (`state/feeds.json` is only a readable copy.)
   - **"NVD KEV filter ignored":** NVD changed its parameters. Check the [NVD API documentation](https://nvd.nist.gov/developers/vulnerabilities) for the KEV filter name.
3. If CISA itself is failing for more than 3 hours, the page automatically stops saying "No new vulnerabilities" and shows "Latest confirmed update: …" instead.

## The schedule stopped

1. Look at https://github.com/indocanadian416/PatchGap/actions/workflows/update.yml.
2. If GitHub shows "This scheduled workflow is disabled because there hasn't been activity in this repository for at least 60 days", select **Enable workflow**. The weekly heartbeat commit normally prevents this; check why `status/heartbeat.json` stopped changing.
3. Run it now: **Actions → Update → Run workflow** (or `gh workflow run update.yml`). The collector looks back to the last successful run, so nothing in between is lost; items found late are labelled "Late report".
4. GitHub sometimes delays scheduled runs by up to an hour at busy times. The status line on the page always shows the real age of the data.

## The build fails validation

The previous site stays live. The run log shows the Python traceback after "build failed validation". Reproduce locally with the commands in [CONTRIBUTING.md](../CONTRIBUTING.md#run-the-collector-against-live-feeds), fix, and push. If the saved state itself is the cause, delete `state/state.json` on the `data` branch: the next run rebuilds from the feeds and, as on a first run, does not show old history as new.

## The data branch is missing or damaged

Nothing to do: the next run starts again from the feeds. To force it, delete the branch (`git push origin --delete data`) and run the Update workflow.

## A wrong CVE appears

1. Find the CVE in `public/today.json` on the `data` branch and look at `sources[]`: which catalogue listed it, and when.
2. **The catalogue is wrong** (for example it listed the wrong CVE ID): report it to that catalogue. PatchGap shows what confirmed catalogues say and does not hand-edit their data. When the catalogue corrects it, the next run reflects the change. A CVE rejected in the CVE List disappears from the page automatically.
3. **PatchGap is wrong** (wrong date, wrong label, copied entry counted as a source, wrong window): open a [Data mistake](https://github.com/indocanadian416/PatchGap/issues/new?template=data-mistake.yml) issue, write a failing test in `tests/test_scenarios.py` that reproduces it with the offline world in `tests/fake.py`, fix `patchgap/engine.py` or `patchgap/feeds.py`, and push.
4. **It needs to go now:** delete its entries from `state/state.json` (`cves`, `events`) on the `data` branch and run the Update workflow. Fix the cause before the next run re-adds it.

## Pages deployment fails

Check **Settings → Pages** still says "Source: GitHub Actions", and that the `github-pages` environment allows the `main` branch. Re-run the failed workflow.
