// Unit tests for static/theme.js (TASK-048), run by `node --test` through tests/test_watchlist_js.py.
// The script is a classic <head> script, so each test runs it in a fresh vm context with fake browser objects.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const src = readFileSync(new URL("../../src/secbrief/web/static/theme.js", import.meta.url), "utf8");

function load({ stored, throws = false, osLight = false, noMatchMedia = false } = {}) {
  const store = new Map(stored === undefined ? [] : [["secbrief-theme", stored]]);
  const listeners = [];
  const media = { matches: osLight, addEventListener: (_, fn) => listeners.push(fn) };
  const button = {
    hidden: true, dataset: {}, attrs: {}, click: null,
    setAttribute(k, v) { this.attrs[k] = v; },
    addEventListener(type, fn) { if (type === "click") this.click = fn; },
  };
  const status = { textContent: "" };
  let ready = null;
  const document = {
    documentElement: { dataset: {} },
    addEventListener: (type, fn) => { if (type === "DOMContentLoaded") ready = fn; },
    getElementById: (id) => ({ "theme-toggle": button, "theme-status": status })[id] ?? null,
  };
  const localStorage = {
    getItem: (k) => { if (throws) throw new Error("blocked"); return store.has(k) ? store.get(k) : null; },
    setItem: (k, v) => { if (throws) throw new Error("blocked"); store.set(k, v); },
  };
  const ctx = { document, localStorage };
  if (!noMatchMedia) ctx.matchMedia = () => media;
  vm.runInNewContext(src, ctx);
  return {
    theme: () => document.documentElement.dataset.theme,
    store, button, status, media,
    start: () => ready(),
    click: () => button.click(),
    osChange: (light) => { media.matches = light; listeners.forEach((fn) => fn()); },
  };
}

test("absent, invalid or unreadable storage gives dark", () => {
  assert.equal(load().theme(), "dark");
  assert.equal(load({ stored: "purple" }).theme(), "dark");
  assert.equal(load({ stored: "LIGHT" }).theme(), "dark");
  assert.equal(load({ throws: true }).theme(), "dark");
  assert.equal(load({ noMatchMedia: true, stored: "system" }).theme(), "dark");
});

test("light is applied as saved; system follows the operating system", () => {
  assert.equal(load({ stored: "light" }).theme(), "light");
  assert.equal(load({ stored: "system", osLight: true }).theme(), "light");
  assert.equal(load({ stored: "system", osLight: false }).theme(), "dark");
});

test("an operating system change moves System without a reload, and nothing else", () => {
  const sys = load({ stored: "system", osLight: false });
  sys.osChange(true);
  assert.equal(sys.theme(), "light");
  sys.osChange(false);
  assert.equal(sys.theme(), "dark");
  const fixed = load({ stored: "dark" });
  fixed.osChange(true);
  assert.equal(fixed.theme(), "dark"); // an explicit choice ignores the OS
});

test("the button appears, names the current choice, and cycles dark, light, system", () => {
  const t = load();
  t.start();
  assert.equal(t.button.hidden, false);
  assert.equal(t.button.attrs["aria-label"], "Theme: Dark");
  assert.equal(t.button.dataset.state, "dark");
  assert.equal(t.status.textContent, ""); // nothing is announced on load
  const seen = [];
  for (let i = 0; i < 4; i++) {
    t.click();
    seen.push([t.button.attrs["aria-label"], t.button.dataset.state, t.theme(), t.store.get("secbrief-theme"), t.status.textContent]);
  }
  assert.deepEqual(seen, [
    ["Theme: Light", "light", "light", "light", "Theme: Light"],
    ["Theme: System", "system", "dark", "system", "Theme: System"],
    ["Theme: Dark", "dark", "dark", "dark", "Theme: Dark"],
    ["Theme: Light", "light", "light", "light", "Theme: Light"],
  ]);
  assert.equal(t.button.attrs["aria-pressed"], undefined); // a three-way cycle is not a toggle
});

test("a saved System choice starts on System and resolves from the OS", () => {
  const t = load({ stored: "system", osLight: true });
  t.start();
  assert.equal(t.button.attrs["aria-label"], "Theme: System");
  assert.equal(t.theme(), "light");
});

test("blocked storage still cycles for this visit", () => {
  const t = load({ throws: true });
  t.start();
  t.click();
  assert.equal(t.theme(), "light");
  assert.equal(t.button.attrs["aria-label"], "Theme: Light");
});
