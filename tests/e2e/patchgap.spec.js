// PatchGap browser tests. Saved sample data only (tests/e2e/build_site.py); no live feeds.
const { test, expect } = require("@playwright/test");
const fs = require("fs");
const path = require("path");

const SITE = path.join(__dirname, ".site");
const TODAY = JSON.parse(fs.readFileSync(path.join(SITE, "data", "today.json"), "utf8"));
const GEN = Date.parse(TODAY.generatedAt);
const MIN = 6e4, HOUR = 36e5;
const WIDTHS = [320, 390, 768, 1280, 1920];
const FEED_ERROR = /not reachable|HTTP \d{3}|feed error|failed to (load|fetch)|could not (load|reach)|network error|offline/i;

function confirmedInWindow(data, now) {
  const start = now - 24 * HOUR; // the sample clock is a Tuesday
  return new Set(data.events.filter((e) => e.kind === "confirmed" && !e.bulk && Date.parse(e.firstSeen) >= start).map((e) => e.cve));
}

async function open(page, { at = GEN + 10 * MIN, before } = {}) {
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  // Nothing may leave the test machine: block every outside request unless a test routes it.
  await page.route(/^https:\/\/(?!raw\.githubusercontent\.com)/, (r) => r.abort());
  await page.route("https://raw.githubusercontent.com/**", (r) => r.abort());
  await page.clock.setFixedTime(new Date(at));
  if (before) await before(page);
  await page.goto("/");
  await page.waitForLoadState("networkidle");
  return errors;
}

async function expectHealthy(page, errors) {
  await expect(page.locator("h1")).not.toBeEmpty();
  const body = await page.locator("body").innerText();
  expect(body.length).toBeGreaterThan(500);
  expect(body).not.toMatch(FEED_ERROR);
  expect(errors).toEqual([]);
}

test.describe("content", () => {
  test("headline and counts match the JSON", async ({ page }) => {
    const errors = await open(page);
    const n = confirmedInWindow(TODAY, GEN + 10 * MIN).size;
    await expect(page.locator("h1")).toHaveText(`${n} vulnerabilities confirmed exploited in the last 24 hours`);
    await expect(page.locator("#exploited-list > li")).toHaveCount(n);
    const fresh = TODAY.events.filter((e) => e.kind === "exploit").length;
    await expect(page.locator("#new-table tbody tr")).toHaveCount(fresh);
    await expect(page.locator("#reported-list li")).toHaveCount(TODAY.events.filter((e) => e.kind === "reported").length);
    await expectHealthy(page, errors);
  });

  test("timeline, before-disclosure wording, hunt link and what to do", async ({ page }) => {
    await open(page);
    const apple = page.locator("#exploited-list > li", { hasText: "CVE-2026-145459" });
    await expect(apple.locator(".tl li")).toHaveCount(4);
    await expect(apple.getByRole("link", { name: "Hunt for it" })).toHaveAttribute("href", /CyberDetect\/blob\/main\/hunts\/CD-168/);
    await expect(apple.locator(".what-to-do")).toContainText("What to do (CISA)");
    const early = page.locator("#exploited-list > li", { hasText: "CVE-2026-150001" });
    await expect(early).toContainText("Listed 1 day before disclosure");
    await expect(page.locator("#exploited-list > li", { hasText: "CVE-2026-138442" }).getByRole("link", { name: "Hunt for it" })).toHaveCount(0);
  });

  test("unscored CVEs are last and counted", async ({ page }) => {
    await open(page);
    const rows = page.locator("#new-table tbody tr");
    await expect(rows.last()).toContainText("Not scored");
    await expect(page.locator("#new-table caption")).toContainText("1 without a CVSS score is listed last");
    // The caption must use the table's width, never one letter per line (iPhone Safari with stacked tables).
    const cap = await page.locator("#new-table caption").boundingBox();
    const tbl = await page.locator("#new-table").boundingBox();
    expect(cap.width).toBeGreaterThan(tbl.width * 0.6);
    expect(cap.height).toBeLessThan(120);
  });

  test("no search, filter or refresh controls anywhere", async ({ page }) => {
    await open(page);
    await expect(page.locator('input[type="search"], input[type="text"], [role="search"], select, form')).toHaveCount(0);
    await expect(page.getByRole("button", { name: /search|refresh|reload|filter/i })).toHaveCount(0);
    await expect(page.getByRole("link", { name: /search|refresh/i })).toHaveCount(0);
    expect(await page.locator("body").innerHTML()).not.toMatch(/fa-search|icon-search|magnif/i);
  });

  test("credits and links", async ({ page }) => {
    await open(page);
    const foot = page.locator("footer");
    await expect(foot).toContainText("Created by Pratik. Inspired by Zero Day Clock.");
    await expect(foot.getByRole("link", { name: "Pratik" })).toHaveAttribute("href", "https://github.com/indocanadian416");
    await expect(foot.getByRole("link", { name: "Zero Day Clock" })).toHaveAttribute("href", "https://zerodayclock.com/");
    await expect(foot.getByRole("link", { name: "See their open pipelines on GitHub" })).toHaveAttribute("href", "https://github.com/eppser/zerodayclock-pipelines");
    await expect(foot).toContainText("PatchGap is independent and not affiliated with Zero Day Clock, CISA or any listed source.");
    for (const name of ["Repository", "Report a mistake", "Contribute"]) await expect(foot.getByRole("link", { name })).toBeVisible();
    await expect(page.locator("header")).not.toContainText("Created by");  // credit lives in the footer only
  });

  test("every link is https or relative", async ({ page }) => {
    await open(page);
    const hrefs = await page.locator("a[href]").evaluateAll((as) => as.map((a) => a.getAttribute("href")));
    for (const h of hrefs) expect(h).toMatch(/^(https:\/\/|\.\/|#)/);
  });

  test("status text and window", async ({ page }) => {
    await open(page);
    await expect(page.locator("#status-text")).toHaveText("Updated 8:14 p.m. ET");
    await expect(page.locator("#window-text")).toContainText("Dec 21, 8:24 p.m. ET to Dec 22, 8:24 p.m. ET");
  });

  test("history sections draw from history.json", async ({ page }) => {
    await open(page);
    await expect(page.locator("#cycle-result")).toContainText("With a 30-day patch cycle");
    await expect(page.locator("#years-chart svg")).toBeVisible();
    await expect(page.locator("#vendors-table table")).toBeVisible();
  });
});

test.describe("layout", () => {
  for (const w of WIDTHS) {
    test(`no sideways scrolling at ${w}px`, async ({ page }) => {
      await page.setViewportSize({ width: w, height: 900 });
      const errors = await open(page);
      const sw = await page.evaluate(() => document.documentElement.scrollWidth);
      expect(sw).toBeLessThanOrEqual(w);
      await expectHealthy(page, errors);
    });
  }

  test("200 items and long names do not break the layout", async ({ page }) => {
    const big = JSON.parse(JSON.stringify(TODAY));
    big.generatedAt = new Date(GEN + MIN).toISOString().replace(/\.\d+Z$/, "Z");
    for (let i = 0; i < 200; i++) {
      const id = `CVE-2026-${900000 + i}`;
      big.events.push({ id: "confirmed:" + id, kind: "confirmed", cve: id, source: "cisa", at: null, date: "2026-12-22", firstSeen: TODAY.generatedAt, late: i % 7 === 0, label: null, bulk: null });
      big.cves[id] = i % 2 ? { cve: id } : { cve: id, vendor: "V".repeat(120), product: "Product-name-without-spaces-".repeat(8), name: "N".repeat(300), desc: "D ".repeat(400), gapDays: i - 100, sources: [{ key: "cisa", name: "CISA KEV", date: "2026-12-22", confirmed: true, url: "https://www.cisa.gov/" }] };
    }
    await page.setViewportSize({ width: 320, height: 800 });
    const errors = await open(page, { before: (p) => p.route("**/data/today.json*", (r) => r.fulfill({ json: big })) });
    await expect(page.locator("h1")).toContainText("203 vulnerabilities");
    await expect(page.locator("#exploited-more button")).toHaveText("Show all 203 vulnerabilities");
    await page.locator("#exploited-more button").click();
    await expect(page.locator("#exploited-list > li")).toHaveCount(203);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    await expectHealthy(page, errors);
  });

  test("zero items", async ({ page }) => {
    const empty = { ...TODAY, generatedAt: new Date(GEN + MIN).toISOString().replace(/\.\d+Z$/, "Z"), events: [], cves: {} };
    const errors = await open(page, { before: (p) => p.route("**/data/today.json*", (r) => r.fulfill({ json: empty })) });
    await expect(page.locator("h1")).toHaveText("No new vulnerabilities confirmed exploited in the last 24 hours");
    await expect(page.locator("#new-table")).toContainText("No new CVEs with public exploit code in this window.");
    await expectHealthy(page, errors);
  });
});

test.describe("slider", () => {
  test("keyboard and mouse", async ({ page }) => {
    await open(page);
    const s = page.locator("#cycle-days");
    await s.focus();
    await page.keyboard.press("ArrowRight");
    await expect(page.locator("#cycle-out")).toHaveText("31");
    await page.keyboard.press("End");
    await expect(page.locator("#cycle-out")).toHaveText("90");
    await page.keyboard.press("Home");
    await expect(page.locator("#cycle-result")).toContainText("Same-day patching");
    const box = await s.boundingBox();
    await page.mouse.click(box.x + box.width * 0.5, box.y + box.height / 2);
    const v = Number(await page.locator("#cycle-out").textContent());
    expect(v).toBeGreaterThan(35);
    expect(v).toBeLessThan(55);
    expect(box.height).toBeGreaterThanOrEqual(44);
  });
});

test.describe("time", () => {
  test("expired items leave the window even with an old data file", async ({ page }) => {
    const errors = await open(page, { at: GEN + 26 * HOUR, before: (p) => p.route("**/data/today.json*", (r) => r.fulfill({ json: TODAY })) });
    await expect(page.locator("#exploited-list > li")).toHaveCount(0);
    // CISA last checked 26 hours ago: must not claim nothing happened
    await expect(page.locator("h1")).toHaveText("Latest confirmed update: Dec 22, 8:14 p.m. ET");
    await expect(page.locator("#status-text")).toHaveText("Last confirmed update Dec 22, 8:14 p.m. ET");
    await expectHealthy(page, errors);
  });

  test("yesterday's saved browser copy is deleted", async ({ page }) => {
    await open(page, {
      before: (p) => p.addInitScript(() => {
        if (!sessionStorage.getItem("seeded")) {
          sessionStorage.setItem("seeded", "1");
          localStorage.setItem("patchgap.today.v1", JSON.stringify({ day: "2026-12-21", data: { schema: 1 } }));
        }
      }),
    });
    const saved = await page.evaluate(() => JSON.parse(localStorage.getItem("patchgap.today.v1")));
    expect(saved.day).toBe("2026-12-22");
  });
});

test.describe("failures", () => {
  const cases = {
    "today.json missing": (r) => r.fulfill({ status: 404, body: "" }),
    "invalid JSON": (r) => r.fulfill({ status: 200, contentType: "application/json", body: "{not json" }),
    "empty response": (r) => r.fulfill({ status: 200, contentType: "application/json", body: "" }),
    "missing fields": (r) => r.fulfill({ json: { schema: 1, events: [{ cve: "CVE-2026-1" }] } }),
    "server error": (r) => r.fulfill({ status: 503, body: "Service Unavailable" }),
  };
  for (const [name, handler] of Object.entries(cases)) {
    test(name, async ({ page }) => {
      const errors = await open(page, { before: (p) => p.route("**/data/today.json*", handler) });
      // built-in copy stays on screen
      await expect(page.locator("h1")).toHaveText(/3 vulnerabilities confirmed exploited/);
      await expectHealthy(page, errors);
    });
  }

  test("slow feed falls back after 8 seconds", async ({ page }) => {
    test.setTimeout(45_000);
    let rawAsked = false;
    const errors = await open(page, {
      at: GEN + 2 * HOUR,
      before: async (p) => {
        await p.route("**/data/today.json*", () => { /* never answers */ });
        await p.route("https://raw.githubusercontent.com/indocanadian416/**", (r) => { rawAsked = true; r.fulfill({ json: TODAY }); });
      },
    }).catch(() => []);
    await expect.poll(() => rawAsked, { timeout: 15_000 }).toBe(true);
    await expect(page.locator("h1")).not.toBeEmpty();
    expect(errors).toEqual([]);
  });

  test("all data requests blocked after the page loads", async ({ page }) => {
    const errors = await open(page);
    await page.route("**/*", (r) => r.abort());
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await page.waitForTimeout(500);
    await expect(page.locator("h1")).toHaveText(/3 vulnerabilities/);
    await expectHealthy(page, errors);
  });

  test("browser storage disabled", async ({ page }) => {
    const errors = await open(page, {
      before: (p) => p.addInitScript(() => {
        Object.defineProperty(window, "localStorage", { get() { throw new Error("storage disabled"); } });
      }),
    });
    await expect(page.locator("h1")).toHaveText(/3 vulnerabilities/);
    await expectHealthy(page, errors);
  });

  test("old data, CISA copy read by the browser, no false nothing-new claim", async ({ page }) => {
    const kev = { dateReleased: new Date(GEN + 3 * HOUR).toISOString(), vulnerabilities: [{ cveID: "CVE-2026-170001", vendorProject: "Fresh", product: "Thing", vulnerabilityName: "Fresh flaw", dateAdded: "2026-12-23", shortDescription: "x", requiredAction: "Patch.", dueDate: "2027-01-13" }] };
    const errors = await open(page, {
      at: GEN + 4 * HOUR,
      before: (p) => p.route("https://raw.githubusercontent.com/cisagov/**", (r) => r.fulfill({ json: kev })),
    });
    await expect(page.locator("#exploited-list")).toContainText("CVE-2026-170001");
    await expect(page.locator("#window-note")).toContainText("read directly from CISA");
    await expectHealthy(page, errors);
  });

  test("every source down: page still complete, no error wording", async ({ page }) => {
    const errors = await open(page, {
      at: GEN + 5 * HOUR,
      before: async (p) => { await p.route("**/data/*.json*", (r) => r.abort()); },
    });
    await expect(page.locator("h1")).toHaveText(/3 vulnerabilities|Latest confirmed update/);
    await expectHealthy(page, errors);
  });
});

test.describe("no JavaScript", () => {
  test.use({ javaScriptEnabled: false });
  test("headline and list from the built copy", async ({ page }) => {
    await page.goto("/");
    await expect(page.locator("h1")).toHaveText("3 vulnerabilities confirmed exploited in the last 24 hours");
    await expect(page.locator(".static-list li")).toHaveCount(3);
    await expect(page.locator(".static")).toContainText("This copy was built Dec 22, 8:14 p.m. ET");
  });
});
