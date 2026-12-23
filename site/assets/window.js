/* The daily cycle. Same rule as patchgap/window.py; both are tested against tests/window_cases.json.
   Tue-Fri: last 24 elapsed hours. Sat/Sun/Mon: from the earlier of 24 hours ago or Friday 5:00 p.m. Toronto. */
(function (root) {
  "use strict";
  var TZ = "America/Toronto";
  var DAY = 864e5;
  var fmt = new Intl.DateTimeFormat("en-CA", {
    timeZone: TZ, hourCycle: "h23", weekday: "short",
    year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit"
  });
  var DOW = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };

  function parts(ms) {
    var o = {};
    fmt.formatToParts(new Date(ms)).forEach(function (p) { o[p.type] = p.value; });
    return { y: +o.year, m: +o.month, d: +o.day, h: +o.hour % 24, mi: +o.minute, s: +o.second, dow: DOW[o.weekday] };
  }
  // Offset (local - UTC) in ms at instant ms.
  function offset(ms) {
    var p = parts(ms);
    return Date.UTC(p.y, p.m - 1, p.d, p.h, p.mi, p.s) - Math.floor(ms / 1000) * 1000;
  }
  // Toronto wall-clock time -> UTC ms (wall times that exist; 17:00 always does).
  function zoned(y, m, d, h, mi) {
    var guess = Date.UTC(y, m - 1, d, h, mi);
    var t = guess - offset(guess);
    return guess - offset(t);
  }
  function window_(nowMs) {
    var p = parts(nowMs);
    var elapsed = nowMs - DAY;
    if (p.dow === 6 || p.dow === 0 || p.dow === 1) {
      var back = p.dow === 6 ? 1 : p.dow === 0 ? 2 : 3;
      var noonUtc = Date.UTC(p.y, p.m - 1, p.d, 12) - back * DAY; // date arithmetic only
      var f = new Date(noonUtc);
      var fri17 = zoned(f.getUTCFullYear(), f.getUTCMonth() + 1, f.getUTCDate(), 17, 0);
      return { start: Math.min(elapsed, fri17), end: nowMs, kind: p.dow === 1 ? "monday" : "weekend" };
    }
    return { start: elapsed, end: nowMs, kind: "weekday" };
  }
  var ENDINGS = { weekday: "in the last 24 hours", weekend: "since Friday", monday: "since Friday evening" };
  function torontoDay(ms) {
    var p = parts(ms);
    return p.y + "-" + String(p.m).padStart(2, "0") + "-" + String(p.d).padStart(2, "0");
  }
  var api = { window: window_, ending: function (ms) { return ENDINGS[window_(ms).kind]; }, torontoDay: torontoDay, parts: parts };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.PatchGapWindow = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
