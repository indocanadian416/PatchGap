// node --test tests/js/window.test.mjs  : same cases as tests/test_window.py
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const W = require("../../site/assets/window.js");
const { cases } = JSON.parse(readFileSync(new URL("../window_cases.json", import.meta.url)));

test("shared window cases", () => {
  for (const c of cases) {
    const now = Date.parse(c.now);
    const w = W.window(now);
    assert.equal(new Date(w.start).toISOString(), new Date(Date.parse(c.start)).toISOString(), c.name);
    assert.equal(W.ending(now), c.ending, c.name);
  }
});

test("every event visible for 24 hours across 160 days in 30-minute steps", () => {
  const t0 = Date.parse("2026-09-01T00:00:00Z"), step = 18e5, n = 160 * 48;
  const starts = [];
  for (let i = 0; i < n + 49; i++) starts.push(W.window(t0 + i * step).start);
  for (let i = 0; i < n; i++) {
    for (let k = 0; k < 49; k++) assert.ok(starts[i + k] <= t0 + i * step, `drop at ${i}+${k}`);
    assert.ok(starts[i] <= starts[i + 1], `backwards at ${i}`);
  }
});

test("toronto day", () => assert.equal(W.torontoDay(Date.parse("2027-01-01T03:00:00Z")), "2026-12-31"));
