/* PatchGap page. No framework, no outside scripts. All feed text is inserted as text, never HTML. */
(function () {
  "use strict";
  var W = window.PatchGapWindow;
  var RAW = "https://raw.githubusercontent.com/indocanadian416/PatchGap/data/public/";
  var CISA_RAW = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
  var STORE = "patchgap.today.v1";
  var FRESH_MS = 90 * 6e4, STATUS_FRESH_MS = 3 * 36e5, TIMEOUT = 8000, RECHECK = 10 * 6e4;
  var SHOW = { exploited: 25, reported: 10, fresh: 20, zero: 15 };

  var S = { data: null, history: null, cisaExtra: null, cisaDirectAt: null, day: null, timer: null };

  /* ------------------------------------------------------------ helpers */
  function $(id) { return document.getElementById(id); }
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      var v = attrs[k];
      if (v == null || v === false) continue;
      if (k === "text") el.textContent = v;
      else if (k === "class") el.className = v;
      else if (k === "href") { var u = safeUrl(v); if (u) el.setAttribute("href", u); }
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (var i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, c) {
    if (c == null || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(el, x); }); return; }
    el.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
  }
  function svg(tag, attrs) {
    var el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (var k in attrs || {}) if (k === "text") el.textContent = attrs[k]; else el.setAttribute(k, attrs[k]);
    return el;
  }
  function safeUrl(u) { return typeof u === "string" && /^https:\/\//i.test(u) ? u : (typeof u === "string" && /^(\.\/|#)/.test(u) ? u : null); }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
  function t(iso) { var n = Date.parse(iso); return isNaN(n) ? null : n; }
  var MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  function fmtET(iso, withDate) {
    var ms = typeof iso === "number" ? iso : t(iso);
    if (ms == null) return "";
    var p = W.parts(ms), hr = p.h % 12 || 12, ap = p.h < 12 ? "a.m." : "p.m.";
    var time = hr + ":" + String(p.mi).padStart(2, "0") + " " + ap + " ET";
    return withDate === false ? time : MON[p.m - 1] + " " + p.d + ", " + time;
  }
  function fmtDate(d) { // "YYYY-MM-DD" -> "Dec 22, 2026"
    if (!d || !/^\d{4}-\d{2}-\d{2}/.test(d)) return "";
    return MON[+d.slice(5, 7) - 1] + " " + (+d.slice(8, 10)) + ", " + d.slice(0, 4);
  }
  function utcDate(iso) { return iso ? String(iso).slice(0, 10) : null; }
  function plural(n, one, many) { return n === 1 ? one : many; }
  function trim(s, n) { s = String(s || ""); return s.length > n ? s.slice(0, n - 1).replace(/\s+\S*$/, "") + "…" : s; }
  function section(id, fn) {
    try { fn(); } catch (e) {
      var el = $(id);
      if (el) { clear(el); el.appendChild(h("p", { class: "empty", text: "This part could not be drawn from the current data. The rest of the page is unaffected." })); }
      if (window.console) console.warn("PatchGap section", id, e);
    }
  }
  function moreButton(holder, total, shown, label, onAll) {
    clear(holder);
    if (total <= shown) { holder.hidden = true; return; }
    holder.hidden = false;
    var b = h("button", { class: "btn", type: "button", "aria-expanded": "false" }, "Show all " + total + " " + label);
    b.addEventListener("click", function () { b.setAttribute("aria-expanded", "true"); holder.hidden = true; onAll(); });
    holder.appendChild(b);
  }

  /* ------------------------------------------------------------ data validity and storage */
  function valid(d) {
    return d && d.schema === 1 && t(d.generatedAt) != null && Array.isArray(d.events) && d.cves && typeof d.cves === "object" &&
      d.events.every(function (e) { return e && typeof e.cve === "string" && d.cves[e.cve] && t(e.firstSeen) != null; });
  }
  function storeGet() {
    try {
      var raw = localStorage.getItem(STORE);
      if (!raw) return null;
      var o = JSON.parse(raw);
      if (!o || o.day !== W.torontoDay(Date.now())) { localStorage.removeItem(STORE); return null; }
      return valid(o.data) ? o.data : null;
    } catch (e) { return null; }
  }
  function storePut(d) {
    try { localStorage.setItem(STORE, JSON.stringify({ day: W.torontoDay(Date.now()), data: d })); } catch (e) { /* storage off */ }
  }
  function storeDrop() { try { localStorage.removeItem(STORE); } catch (e) { /* storage off */ } }

  function getJSON(url) {
    var ctl = typeof AbortController !== "undefined" ? new AbortController() : null;
    var timer = setTimeout(function () { if (ctl) ctl.abort(); }, TIMEOUT);
    return fetch(url, { cache: "no-store", signal: ctl ? ctl.signal : undefined, credentials: "omit" })
      .then(function (r) { if (!r.ok) throw new Error("status"); return r.json(); })
      .finally(function () { clearTimeout(timer); });
  }
  function bust() { return "v=" + Math.floor(Date.now() / RECHECK); }
  function offer(d) { // keep only the newest valid copy
    if (!valid(d)) return false;
    if (S.data && t(d.generatedAt) <= t(S.data.generatedAt)) return false;
    S.data = d; storePut(d); return true;
  }
  function age() { return S.data ? Date.now() - t(S.data.generatedAt) : Infinity; }

  function refresh() {
    var changed = false;
    return getJSON("./data/today.json?" + bust()).then(function (d) { changed = offer(d) || changed; }, function () {})
      .then(function () {
        if (age() > FRESH_MS) return getJSON(RAW + "today.json?" + bust()).then(function (d) { changed = offer(d) || changed; }, function () {});
      })
      .then(function () {
        if (age() > FRESH_MS) return cisaDirect().then(function (c) { if (c) changed = true; });
      })
      .then(function () {
        if (!S.data) { var s = storeGet(); if (s) changed = offer(s) || changed; }
        if (changed) render();
        else renderStatus();
      });
  }

  // Last resort: read CISA's GitHub copy directly and add listings the saved data does not have yet.
  function cisaDirect() {
    return getJSON(CISA_RAW).then(function (k) {
      if (!k || !Array.isArray(k.vulnerabilities)) return false;
      var w = W.window(Date.now()), extra = {};
      var startDay = W.torontoDay(w.start);
      k.vulnerabilities.forEach(function (v) {
        if (!v || !/^CVE-\d{4}-\d{4,}$/.test(v.cveID || "") || !(v.dateAdded >= startDay)) return;
        if (S.data && S.data.cves[v.cveID]) return;
        extra[v.cveID] = {
          cve: v.cveID, vendor: v.vendorProject || "", product: v.product || "", name: v.vulnerabilityName || "",
          desc: v.shortDescription || "", action: v.requiredAction || null, due: v.dueDate || null,
          ransomware: v.knownRansomwareCampaignUse || null, published: null, cvss: null, epss: null, gapDays: null,
          sources: [{ key: "cisa", name: "CISA KEV", date: v.dateAdded, confirmed: true, url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=" + v.cveID }],
          earliest: { date: v.dateAdded, source: "CISA KEV" }, exploit: { signals: [], first: null }, hunt: null,
          links: { cve: "https://www.cve.org/CVERecord?id=" + v.cveID, nvd: "https://nvd.nist.gov/vuln/detail/" + v.cveID },
          browser: true
        };
      });
      S.cisaExtra = extra; S.cisaDirectAt = t(k.dateReleased) || Date.now();
      return true;
    }, function () { return false; });
  }

  // Records are compacted (empty fields dropped); fill in defaults once.
  function norm(v) {
    if (!v || v._n) return v;
    v._n = true;
    v.vendor = v.vendor || ""; v.product = v.product || ""; v.name = v.name || ""; v.desc = v.desc || "";
    v.sources = Array.isArray(v.sources) ? v.sources : [];
    v.exploit = v.exploit && Array.isArray(v.exploit.signals) ? v.exploit : { signals: [], first: null };
    if (v.cvss === undefined) v.cvss = null;
    if (v.epss === undefined) v.epss = null;
    if (v.gapDays === undefined) v.gapDays = null;
    v.links = v.links || { cve: "https://www.cve.org/CVERecord?id=" + v.cve, nvd: "https://nvd.nist.gov/vuln/detail/" + v.cve };
    return v;
  }

  /* ------------------------------------------------------------ window selection */
  function inWindow(e, w) { var f = t(e.firstSeen); return f != null && f >= w.start && f <= w.end + 6e4; }
  function confirmedCve(c) { return (c.sources || []).some(function (s) { return s.confirmed; }); }
  function current() {
    var now = Date.now(), w = W.window(now), d = S.data || { events: [], cves: {} };
    var evs = d.events.filter(function (e) { return inWindow(e, w); });
    var seen = {}, confirmed = [], bulk = {}, reported = [], fresh = [];
    evs.forEach(function (e) {
      if (e.kind === "confirmed") {
        if (e.bulk) { (bulk[e.bulk] = bulk[e.bulk] || []).push(e); return; }
        if (!seen[e.cve]) { seen[e.cve] = 1; confirmed.push(e); }
      } else if (e.kind === "reported") {
        if (!confirmedCve(norm(d.cves[e.cve]))) reported.push(e);
      } else if (e.kind === "exploit") fresh.push(e);
    });
    var extra = S.cisaExtra || {};
    Object.keys(extra).forEach(function (c) {
      if (seen[c]) return;
      var day = extra[c].earliest.date;
      if (W.torontoDay(w.start) <= day) { seen[c] = 1; confirmed.push({ cve: c, kind: "confirmed", source: "cisa", date: day, firstSeen: null, browser: true }); }
    });
    return { now: now, w: w, d: d, confirmed: confirmed, bulk: bulk, reported: reported, fresh: fresh, cve: function (id) { return norm(d.cves[id]) || extra[id]; } };
  }

  /* ------------------------------------------------------------ rendering */
  function renderStatus() {
    var el = $("status-text"), box = $("status");
    if (!S.data) return;
    var g = t(S.data.generatedAt), stale = Date.now() - g > STATUS_FRESH_MS;
    el.textContent = stale ? "Last confirmed update " + fmtET(g) : "Updated " + fmtET(g, false);
    box.classList.toggle("stale", stale);
  }

  function renderHeadline(c) {
    var n = c.confirmed.length, el = clear($("headline")), end = W.ending(c.now);
    var cisaAt = Math.max(t(S.data && S.data.cisaCheckedAt) || 0, S.cisaDirectAt ? Date.now() : 0);
    if (n) {
      el.appendChild(h("span", { class: "num" }, String(n)));
      el.appendChild(document.createTextNode(" " + plural(n, "vulnerability", "vulnerabilities") + " confirmed exploited " + end));
    } else if (cisaAt && c.now - cisaAt <= STATUS_FRESH_MS) {
      el.textContent = "No new vulnerabilities confirmed exploited " + end;
    } else {
      var last = (S.data && (S.data.cisaCheckedAt || S.data.generatedAt));
      el.textContent = last ? "Latest confirmed update: " + fmtET(last) : "Loading the latest confirmed update…";
    }
    $("window-text").textContent = "Window: " + fmtET(c.w.start) + " to " + fmtET(c.w.end) +
      (c.w.kind === "weekday" ? "" : ". Weekend edition, covering Saturday to Monday.");
    var note = $("window-note");
    if (S.cisaExtra && Object.keys(S.cisaExtra).length) {
      note.hidden = false;
      note.textContent = "Some listings below were read directly from CISA's catalogue by your browser because the saved data is more than 90 minutes old.";
    } else note.hidden = true;
  }

  function daysBlock(v) {
    var g = v.gapDays;
    if (g == null) return h("div", { class: "days" }, h("span", { class: "n", "aria-hidden": "true" }, "?"), h("span", { class: "sub" }, "Disclosure date not available yet"));
    if (g < 0) return h("div", { class: "days" }, h("span", { class: "n" }, String(-g)), h("span", { class: "unit" }, plural(-g, "day", "days") + " early"),
      h("span", { class: "sub" }, "Listed " + -g + " " + plural(-g, "day", "days") + " before disclosure"));
    return h("div", { class: "days" }, h("span", { class: "n" }, String(g)), h("span", { class: "unit" }, plural(g, "day", "days")),
      h("span", { class: "sub" }, g === 0 ? "Listed on the day of disclosure" : "from disclosure to exploited listing"));
  }

  function timeline(v) {
    var steps = [];
    steps.push(h("li", { class: "disc" }, h("span", { class: "shape", "aria-hidden": "true" }), h("span", { class: "k" }, "Disclosed"),
      v.published ? h("time", { datetime: utcDate(v.published) }, fmtDate(utcDate(v.published))) : h("span", { class: "v" }, "Not available")));
    var f = v.exploit && v.exploit.first;
    steps.push(h("li", { class: "expl" }, h("span", { class: "shape", "aria-hidden": "true" }), h("span", { class: "k" }, "Public exploit"),
      f ? [h("time", { datetime: utcDate(f.at) }, fmtDate(utcDate(f.at))), h("span", { class: "v" }, " · " + f.name + ", " + f.note)]
        : h("span", { class: "v" }, (v.exploit && v.exploit.signals.length) ? "Known; date not available" : "None found")));
    steps.push(h("li", { class: "list" }, h("span", { class: "shape", "aria-hidden": "true" }), h("span", { class: "k" }, "Listed as exploited"),
      v.earliest ? [h("time", { datetime: v.earliest.date }, fmtDate(v.earliest.date)), h("span", { class: "v" }, " · " + v.earliest.source)] : h("span", { class: "v" }, "Not available")));
    if (v.due) steps.push(h("li", { class: "due" }, h("span", { class: "shape", "aria-hidden": "true" }), h("span", { class: "k" }, "US federal deadline"),
      h("time", { datetime: v.due }, fmtDate(v.due))));
    var ol = h("ol", { class: "tl", "aria-label": "Timeline for " + v.cve }, steps);
    ol.style.setProperty("--steps", String(steps.length));
    return ol;
  }

  function card(e, v) {
    var badges = [];
    if (e.label) badges.push(h("li", { class: "badge hot" }, e.label));
    if (e.late) badges.push(h("li", { class: "badge" }, "Late report"));
    if (v.browser || e.browser) badges.push(h("li", { class: "badge" }, "Seen by your browser in CISA's catalogue"));
    if (v.ransomware === "Known") badges.push(h("li", { class: "badge hot" }, "Known ransomware use"));
    if (v.exploit && v.exploit.signals.length) badges.push(h("li", { class: "badge amber" }, "Public exploit code"));
    var srcs = (v.sources || []).filter(function (s) { return s.confirmed || true; });
    return h("li", { class: "card" },
      daysBlock(v),
      h("div", null,
        h("h3", null, h("a", { href: v.links.cve }, h("span", { class: "cve" }, v.cve)), v.name ? " " + v.name : ""),
        (v.vendor || v.product) ? h("p", { class: "prod" }, [v.vendor, v.product].filter(Boolean).join(" · ")) : null,
        badges.length ? h("ul", { class: "badges", "aria-label": "Labels" }, badges) : null,
        v.desc ? h("p", { class: "desc" }, trim(v.desc, 320)) : null,
        v.action ? h("p", { class: "what-to-do" }, h("b", null, "What to do (CISA)"), trim(v.action, 480)) : null,
        h("p", { class: "meta" },
          h("span", null, "Sources: ", srcs.map(function (s, i) {
            return [i ? ", " : "", h("a", { href: s.url }, s.name), s.date ? " (" + fmtDate(s.date) + ")" : ""];
          })),
          v.hunt ? h("a", { class: "hunt", href: v.hunt }, "Hunt for it") : null,
          h("a", { href: v.links.nvd }, "NVD record"))),
      timeline(v));
  }

  function renderExploited(c) {
    var list = clear($("exploited-list"));
    var items = c.confirmed.slice().sort(function (a, b) { return (t(b.firstSeen) || 0) - (t(a.firstSeen) || 0) || (a.cve < b.cve ? -1 : 1); });
    function draw(n) {
      clear(list);
      items.slice(0, n).forEach(function (e) {
        var v = c.cve(e.cve);
        if (!v) return;
        try { list.appendChild(card(e, v)); } catch (err) { list.appendChild(h("li", { class: "card" }, h("p", null, e.cve + " could not be drawn."))); }
      });
    }
    draw(SHOW.exploited);
    moreButton($("exploited-more"), items.length, SHOW.exploited, "vulnerabilities", function () { draw(items.length); });
    var bulkBox = clear($("bulk")), keys = Object.keys(c.bulk);
    bulkBox.hidden = !keys.length;
    keys.forEach(function (k) {
      var evs = c.bulk[k], src = (c.cve(evs[0].cve).sources || []).filter(function (s) { return s.key === evs[0].source; })[0];
      var name = src ? src.name : "One catalogue";
      var ul = h("ul", { hidden: true }), btn = h("button", { class: "btn", type: "button", "aria-expanded": "false" }, "Show all " + evs.length);
      btn.addEventListener("click", function () {
        var open = ul.hidden; ul.hidden = !open; btn.setAttribute("aria-expanded", String(open));
        btn.textContent = open ? "Hide the list" : "Show all " + evs.length;
        if (open && !ul.firstChild) evs.forEach(function (e) { var v = c.cve(e.cve); ul.appendChild(h("li", null, h("a", { href: v.links.cve }, e.cve), " " + [v.vendor, v.product].filter(Boolean).join(" "))); });
      });
      bulkBox.appendChild(h("p", null, h("strong", null, "Bulk import: "), name + " added " + evs.length + " older CVEs at once. They are not counted in the headline. ", btn));
      bulkBox.appendChild(ul);
    });
  }

  function renderReported(c) {
    var box = $("reported"), ul = clear($("reported-list"));
    box.hidden = !c.reported.length;
    function draw(n) {
      clear(ul);
      c.reported.slice(0, n).forEach(function (e) {
        var v = c.cve(e.cve), s = (v.sources || [])[0] || {};
        ul.appendChild(h("li", null, h("a", { href: v.links.cve }, h("span", { class: "cve" }, e.cve)), " ",
          [v.vendor, v.product].filter(Boolean).join(" · "), h("span", { class: "muted" }, " · reported by "),
          s.url ? h("a", { href: s.url }, s.name) : s.name || "another catalogue", s.date ? h("span", { class: "muted" }, " (" + fmtDate(s.date) + ")") : null));
      });
    }
    draw(SHOW.reported);
    moreButton($("reported-more"), c.reported.length, SHOW.reported, "reports", function () { draw(c.reported.length); });
  }

  function hoursSince(iso, now) { var p = t(iso); return p == null ? null : Math.max(0, Math.floor((now - p) / 36e5)); }
  function renderFresh(c) {
    var host = clear($("new-table"));
    var rows = c.fresh.map(function (e) { return { e: e, v: c.cve(e.cve) }; }).filter(function (r) { return r.v; });
    rows.sort(function (a, b) {
      var sa = a.v.cvss, sb = b.v.cvss;
      if ((sa == null) !== (sb == null)) return sa == null ? 1 : -1;
      if (sa !== sb) return sb - sa;
      var ea = a.v.epss == null ? -1 : a.v.epss, eb = b.v.epss == null ? -1 : b.v.epss;
      return eb - ea || (a.e.cve < b.e.cve ? -1 : 1);
    });
    var unscored = rows.filter(function (r) { return r.v.cvss == null; }).length;
    if (!rows.length) {
      host.appendChild(h("p", { class: "empty", text: S.data ? "No new CVEs with public exploit code in this window." : "Loading…" }));
      $("new-more").hidden = true;
      return;
    }
    function draw(n) {
      clear(host);
      var tb = h("tbody");
      rows.slice(0, n).forEach(function (r) {
        var v = r.v, hs = hoursSince(v.published, c.now);
        tb.appendChild(h("tr", { class: v.cvss == null ? "unscored" : null },
          h("td", { "data-label": "CVE" }, h("a", { href: v.links.cve, class: "cve" }, v.cve), r.e.label ? h("div", { class: "muted" }, r.e.label) : null),
          h("td", { "data-label": "Product" }, [v.vendor, v.product].filter(Boolean).join(" · ") || h("span", { class: "muted" }, "Not stated")),
          h("td", { "data-label": "Description" }, trim(v.desc, 180) || h("span", { class: "muted" }, "No description yet")),
          h("td", { "data-label": "CVSS", class: "num" }, v.cvss == null ? h("span", { class: "muted" }, "Not scored") : v.cvss.toFixed(1)),
          h("td", { "data-label": "EPSS", class: "num" }, v.epss == null ? h("span", { class: "muted" }, "Not yet scored") : (v.epss * 100).toFixed(1) + "%"),
          h("td", { "data-label": "Since published", class: "num" }, hs == null ? "—" : hs + " h"),
          h("td", { "data-label": "Exploit code" }, (v.exploit.signals || []).map(function (s) { return s.name; }).join(", ") || "—")));
      });
      var cap = rows.length + " " + plural(rows.length, "CVE", "CVEs") + " in this window, sorted by CVSS, then EPSS." +
        (unscored ? " " + unscored + " without a CVSS score " + plural(unscored, "is", "are") + " listed last." : "");
      host.appendChild(h("table", { class: "stack" }, h("caption", null, cap),
        h("thead", null, h("tr", null, ["CVE", "Product", "Description", "CVSS", "EPSS", "Since published", "Exploit code"].map(function (x, i) {
          return h("th", { scope: "col", class: i >= 3 && i <= 5 ? "num" : null }, x);
        }))), tb));
    }
    draw(SHOW.fresh);
    moreButton($("new-more"), rows.length, SHOW.fresh, "CVEs", function () { draw(rows.length); });
  }

  function renderSources() {
    var host = clear($("sources-table")), tb = h("tbody");
    (S.data.feeds || []).forEach(function (f) {
      tb.appendChild(h("tr", null,
        h("td", { "data-label": "Source" }, h("a", { href: f.url }, f.name)),
        h("td", { "data-label": "Last successful update" }, f.lastSuccess ? (f.behind ? "Last updated " : "") + fmtET(f.lastSuccess) : "Not yet collected")));
    });
    host.appendChild(h("table", { class: "stack" }, h("thead", null, h("tr", null, h("th", { scope: "col" }, "Source"), h("th", { scope: "col" }, "Last successful update"))), tb));
  }

  /* ------------------------------------------------------------ history sections */
  function renderCycle(H) {
    var R = H.rolling, input = $("cycle-days"), out = $("cycle-out"), res = $("cycle-result"), fig = $("cycle-chart");
    var W_ = 640, H_ = 240, L = 44, B = 30, T = 14, Rr = 16;
    var x = function (d) { return L + d / 90 * (W_ - L - Rr); }, y = function (p) { return T + (1 - p) * (H_ - T - B); };
    var s = svg("svg", { viewBox: "0 0 " + W_ + " " + H_, role: "img", "aria-labelledby": "cycle-cap" });
    [0, .25, .5, .75, 1].forEach(function (p) {
      s.appendChild(svg("line", { class: "axis", x1: L, x2: W_ - Rr, y1: y(p), y2: y(p) }));
      s.appendChild(svg("text", { x: L - 8, y: y(p) + 4, "text-anchor": "end", text: Math.round(p * 100) + "%" }));
    });
    [0, 7, 14, 30, 60, 90].forEach(function (d) { s.appendChild(svg("text", { x: x(d), y: H_ - 8, "text-anchor": "middle", text: d + "d" })); });
    var pts = R.cumulative.map(function (k, d) { return x(d) + "," + y(R.n ? k / R.n : 0); });
    s.appendChild(svg("polygon", { class: "area", points: x(0) + "," + y(0) + " " + pts.join(" ") + " " + x(90) + "," + y(0) }));
    s.appendChild(svg("polyline", { class: "curve", points: pts.join(" ") }));
    var mark = svg("line", { class: "marker", y1: T, y2: y(0) }), lbl = svg("text", { class: "lbl", y: T + 12 });
    s.appendChild(mark); s.appendChild(lbl);
    clear(fig).appendChild(h("figcaption", { id: "cycle-cap", class: "sr-only" }, "Share of exploited CVEs listed within each number of days after disclosure, last 12 months"));
    fig.appendChild(s);
    fig.appendChild(h("p", { class: "chart-note" }, R.n + " CVEs listed in CISA KEV from " + fmtDate(R.from) + " to " + fmtDate(R.to) + ". " + R.noHeadStart + " had no head start."));
    function update() {
      var d = Math.max(0, Math.min(90, parseInt(input.value, 10) || 0)), k = R.cumulative[d], pct = R.n ? Math.round(k / R.n * 100) : 0;
      out.textContent = String(d);
      input.setAttribute("aria-valuetext", d + " days");
      clear(res);
      if (!R.n) { res.textContent = "Not enough history yet."; return; }
      add(res, d === 0 ? ["Same-day patching: ", h("strong", null, k + " of " + R.n), " (" + pct + "%) were listed as exploited on or before the day of disclosure."]
        : ["With a " + d + "-day patch cycle, ", h("strong", null, k + " of " + R.n), " (" + pct + "%) were listed as exploited before your cycle would have closed them."]);
      mark.setAttribute("x1", x(d)); mark.setAttribute("x2", x(d));
      lbl.setAttribute("x", Math.min(x(d) + 6, W_ - 60)); lbl.textContent = pct + "%";
    }
    input.oninput = update; input.onchange = update;
    update();
  }

  function renderYears(H) {
    var fig = $("years-chart"), ys = H.medianByYear || [];
    clear(fig).appendChild(h("figcaption", { id: "years-cap", class: "sr-only" }, "Median days from disclosure to exploited listing, by year of listing"));
    if (!ys.length) { fig.appendChild(h("p", { class: "empty", text: "Not enough history yet." })); return; }
    var max = Math.max.apply(null, ys.map(function (y) { return Math.max(1, y.median); })) * 1.15;
    var W_ = 640, H_ = 230, B = 40, T = 26, bw = Math.min(90, (W_ - 40) / ys.length * 0.55);
    var s = svg("svg", { viewBox: "0 0 " + W_ + " " + H_, role: "img", "aria-labelledby": "years-cap" });
    s.appendChild(svg("line", { class: "axis", x1: 10, x2: W_ - 10, y1: H_ - B, y2: H_ - B }));
    ys.forEach(function (y, i) {
      var cx = 20 + (i + .5) * (W_ - 40) / ys.length, bh = Math.max(2, Math.max(0, y.median) / max * (H_ - B - T));
      s.appendChild(svg("rect", { class: "bar" + (y.toDate ? " partial" : ""), x: cx - bw / 2, y: H_ - B - bh, width: bw, height: bh, rx: 3 }));
      s.appendChild(svg("text", { class: "val", x: cx, y: H_ - B - bh - 8, "text-anchor": "middle", text: String(y.median) }));
      s.appendChild(svg("text", { class: "lbl", x: cx, y: H_ - B + 18, "text-anchor": "middle", text: y.year + (y.toDate ? " to date" : "") }));
      s.appendChild(svg("text", { x: cx, y: H_ - B + 33, "text-anchor": "middle", text: y.n + " CVEs" }));
    });
    fig.appendChild(s);
    var tb = h("tbody");
    ys.forEach(function (y) { tb.appendChild(h("tr", null, h("td", null, y.year + (y.toDate ? " (to date)" : "")), h("td", { class: "num" }, String(y.median)), h("td", { class: "num" }, String(y.n)))); });
    fig.appendChild(h("div", { class: "sr-only" }, h("table", null, h("caption", null, "Median days by year"), h("thead", null, h("tr", null, h("th", null, "Year"), h("th", null, "Median days"), h("th", null, "CVEs"))), tb)));
    fig.appendChild(h("p", { class: "chart-note" }, "Dashed bar: the current year so far."));
  }

  function renderZero(H) {
    var host = clear($("zero-table")), rows = H.noHeadStart || [], total = H.noHeadStartTotal || rows.length;
    $("zero-lede").textContent = total + " " + plural(total, "CVE was", "CVEs were") + " listed as exploited on or before the day " + plural(total, "it was", "they were") + " disclosed, in the last 12 months (" + (H.rolling.n ? Math.round(total / H.rolling.n * 100) : 0) + "% of " + H.rolling.n + ").";
    if (!rows.length) { host.appendChild(h("p", { class: "empty", text: "None in the last 12 months." })); return; }
    function draw(n) {
      clear(host);
      var tb = h("tbody");
      rows.slice(0, n).forEach(function (r) {
        tb.appendChild(h("tr", null,
          h("td", { "data-label": "CVE" }, h("a", { class: "cve", href: "https://www.cve.org/CVERecord?id=" + r.cve }, r.cve)),
          h("td", { "data-label": "Vendor · product" }, [r.vendor, r.product].filter(Boolean).join(" · ")),
          h("td", { "data-label": "Disclosed", class: "num" }, fmtDate(r.published)),
          h("td", { "data-label": "Listed", class: "num" }, fmtDate(r.added)),
          h("td", { "data-label": "Head start", class: "num" }, r.gap === 0 ? "Same day" : -r.gap + " " + plural(-r.gap, "day", "days") + " before disclosure")));
      });
      host.appendChild(h("table", { class: "stack" }, h("thead", null, h("tr", null, ["CVE", "Vendor · product", "Disclosed", "Listed", "Head start"].map(function (x, i) {
        return h("th", { scope: "col", class: i >= 2 ? "num" : null }, x);
      }))), tb));
    }
    draw(SHOW.zero);
    moreButton($("zero-more"), rows.length, SHOW.zero, "CVEs", function () { draw(rows.length); });
  }

  function renderVendors(H) {
    var host = clear($("vendors-table")), tb = h("tbody");
    (H.vendors || []).forEach(function (v) {
      tb.appendChild(h("tr", null, h("td", { "data-label": "Vendor" }, v.vendor), h("td", { "data-label": "Exploited CVEs", class: "num" }, String(v.n)),
        h("td", { "data-label": "No head start", class: "num" }, String(v.noHeadStart)), h("td", { "data-label": "Median days", class: "num" }, String(v.median))));
    });
    host.appendChild(h("table", { class: "stack" }, h("caption", null, "Top " + (H.vendors || []).length + " vendors by CISA KEV listings, " + fmtDate(H.rolling.from) + " to " + fmtDate(H.rolling.to) + "."),
      h("thead", null, h("tr", null, h("th", { scope: "col" }, "Vendor"), h("th", { scope: "col", class: "num" }, "Exploited CVEs"),
        h("th", { scope: "col", class: "num" }, "No head start"), h("th", { scope: "col", class: "num" }, "Median days"))), tb));
  }

  function renderHistory() {
    var H = S.history;
    if (!H || !H.rolling) return;
    $("history-asof").textContent = "Last recalculated for " + fmtDate(H.asOf) + ".";
    section("cycle-chart", function () { renderCycle(H); });
    section("years-chart", function () { renderYears(H); });
    section("zero-table", function () { renderZero(H); });
    section("vendors-table", function () { renderVendors(H); });
  }
  function loadHistory() {
    return getJSON("./data/history.json?" + bust()).catch(function () { return getJSON(RAW + "history.json?" + bust()); })
      .then(function (H) { if (H && H.rolling && Array.isArray(H.rolling.cumulative)) { S.history = H; renderHistory(); } }, function () {
        if (!S.history) $("history-asof").textContent = "The history will appear when it can be loaded.";
      });
  }

  function render() {
    renderStatus();
    var c = current();
    section("headline", function () { renderHeadline(c); });
    section("exploited-list", function () { renderExploited(c); });
    section("reported-list", function () { renderReported(c); });
    section("new-table", function () { renderFresh(c); });
    section("sources-table", function () { if (S.data) renderSources(); });
  }

  /* ------------------------------------------------------------ boot */
  function tick() {
    var day = W.torontoDay(Date.now());
    if (S.day && day !== S.day) { storeDrop(); S.cisaExtra = null; S.cisaDirectAt = null; refresh(); loadHistory(); }
    else refresh();
    S.day = day;
  }
  function boot() {
    S.day = W.torontoDay(Date.now());
    try {
      var el = $("snapshot");
      offer(JSON.parse(el.textContent));
    } catch (e) { /* the built-in copy stays on screen */ }
    var saved = storeGet();
    if (saved) offer(saved);
    if (S.data) render();
    refresh().then(loadHistory, loadHistory);
    S.timer = setInterval(tick, RECHECK);
    setInterval(render, 6e4); // the window moves every minute; expired items drop off
    document.addEventListener("visibilitychange", function () { if (document.visibilityState === "visible") tick(); });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot); else boot();
})();
