"""The daily cycle (docs/METHODOLOGY.md, "The window").

Tuesday to Friday: the window is the last 24 elapsed hours.
Saturday, Sunday and Monday: one combined edition that starts at whichever is earlier,
24 hours ago or the most recent Friday at 5:00 p.m. Toronto time.

site/assets/window.js implements the same rule; both are tested against tests/window_cases.json.
"""
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

TORONTO = ZoneInfo("America/Toronto")
DAY = timedelta(hours=24)

ENDINGS = {
    "weekday": "in the last 24 hours",
    "weekend": "since Friday",
    "monday": "since Friday evening",
}


def _utc(now):
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    return now.astimezone(timezone.utc)


def window(now):
    """Return (start, end, kind) for the window ending at `now` (aware datetime)."""
    now = _utc(now)
    local = now.astimezone(TORONTO)
    dow = local.weekday()  # Monday=0 ... Sunday=6
    elapsed = now - DAY
    if dow in (5, 6, 0):
        back = {5: 1, 6: 2, 0: 3}[dow]
        fri = (local - timedelta(days=back)).date()
        fri17 = datetime(fri.year, fri.month, fri.day, 17, 0, tzinfo=TORONTO).astimezone(timezone.utc)
        start = min(elapsed, fri17)
        kind = "monday" if dow == 0 else "weekend"
    else:
        start = elapsed
        kind = "weekday"
    return start, now, kind


def ending(now):
    return ENDINGS[window(now)[2]]


def toronto_day(now):
    """The Toronto calendar date (YYYY-MM-DD) for `now`; used for the browser cache key."""
    return _utc(now).astimezone(TORONTO).date().isoformat()
