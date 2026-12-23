"""Pipeline health: one GitHub issue, opened at the next run that works, updated, closed on recovery.

    python -m patchgap.health --data DATA_DIR [--dry-run]

Problems: no successful run for 3 hours (reported for 24 hours after the gap), or a feed failing for 24 hours.
Uses the gh CLI with GH_TOKEN; needs `issues: write`.
"""
import argparse
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .feeds import parse_time

LABEL = "pipeline-health"
TITLE = "PatchGap pipeline health"
RUN_GAP = timedelta(hours=3)
FEED_DOWN = timedelta(hours=24)
REMEMBER_GAP = timedelta(hours=24)


def problems(runs, feeds, now):
    out = []
    ok = [parse_time(r["at"]) for r in runs if r.get("published")]
    for a, b in zip(ok, ok[1:]):
        if b - a > RUN_GAP and now - b <= REMEMBER_GAP:
            out.append(f"No successful run between {a:%Y-%m-%d %H:%M} UTC and {b:%Y-%m-%d %H:%M} UTC "
                       f"({(b - a).total_seconds() / 3600:.1f} hours). The look-back covered the gap; check that scheduled runs are enabled.")
    for name, f in sorted(feeds.items()):
        since = parse_time(f.get("failingSince"))
        if since and now - since > FEED_DOWN:
            out.append(f"Feed `{name}` has failed since {since:%Y-%m-%d %H:%M} UTC. Last error: {f.get('lastError') or 'unknown'}. "
                       f"Last good copy: {f.get('lastSuccess') or 'none'}. See docs/RUNBOOK.md.")
    return out


def gh(*args, input=None):
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True, input=input).stdout


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    st = Path(a.data) / "state"
    runs = json.loads((st / "runs.json").read_text()) if (st / "runs.json").exists() else []
    feeds = json.loads((st / "feeds.json").read_text()) if (st / "feeds.json").exists() else {}
    if not runs or not runs[-1].get("published"):
        print("this run did not publish; the issue is updated at the next run that works")
        return 0
    now = parse_time(runs[-1]["at"]) or datetime.now(timezone.utc)
    found = problems(runs, feeds, now)
    if a.dry_run:
        print(json.dumps(found, indent=1))
        return 0
    existing = json.loads(gh("issue", "list", "--label", LABEL, "--state", "open", "--json", "number", "--limit", "1") or "[]")
    if found:
        body = "Automatic report from the update workflow.\n\n" + "\n".join(f"- {p}" for p in found) + \
               f"\n\nLast checked {now:%Y-%m-%d %H:%M} UTC. This issue closes itself when the problems clear."
        if existing:
            gh("issue", "edit", str(existing[0]["number"]), "--body-file", "-", input=body)
        else:
            subprocess.run(["gh", "label", "create", LABEL, "--color", "B0241B", "--description", "Automatic pipeline health reports"],
                           capture_output=True, text=True)
            gh("issue", "create", "--title", TITLE, "--label", LABEL, "--body-file", "-", input=body)
    elif existing:
        gh("issue", "close", str(existing[0]["number"]), "--comment", f"Recovered: all checks healthy at {now:%Y-%m-%d %H:%M} UTC.")
    print(f"health: {len(found)} problem(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
