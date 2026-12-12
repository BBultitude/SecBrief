// Unit tests for the watchlist's pure logic (run by `node --test`, driven from tests/test_watchlist_js.py).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const src = readFileSync(new URL("../../src/secbrief/web/static/watchlist-core.js", import.meta.url), "utf8");
const core = await import("data:text/javascript;base64," + Buffer.from(src).toString("base64"));
const { KEY, MAX_ENTRIES, CHUNK, normaliseId, chunk, snapshotOf, detectChanges, parseImport, serialise, mergeEntries, loadEntries, saveEntries } = core;

const base = { kev: false, epss: 0.05, remediation_count: 1, eol: false, last_modified_at: "2026-01-01T00:00:00Z" };
const summary = (over = {}) => ({ cve_id: "CVE-2024-0001", cached: true, kev: false, epss: 0.05, remediation_count: 1, eol: false, last_modified_at: "2026-01-01T00:00:00Z", ...over });
const codes = (snapshot, current, threshold = 0.1) => detectChanges(snapshot, current, threshold).map((c) => c.code);

test("storage key and limits match the design", () => {
  assert.equal(KEY, "secbrief.watchlist.v1");
  assert.equal(MAX_ENTRIES, 500);
  assert.equal(CHUNK, 50);
});

test("normaliseId accepts only well-formed CVE ids, case-insensitively", () => {
  assert.equal(normaliseId(" cve-2021-44228 "), "CVE-2021-44228");
  for (const bad of ["", "CVE-1-1", "CVE-2021-12", "CVE-2021-1234; DROP", "<script>", null, undefined, 5, {}, "CVE-2021-44228/../x"]) {
    assert.equal(normaliseId(bad), null, String(bad));
  }
});

test("chunk splits into groups of at most the size", () => {
  const ids = Array.from({ length: 120 }, (_, i) => i);
  assert.deepEqual(chunk(ids).map((c) => c.length), [50, 50, 20]);
  assert.deepEqual(chunk([], 50), []);
});

test("snapshotOf keeps only the compared fields and is null for uncached records", () => {
  assert.equal(snapshotOf({ cached: false }), null);
  assert.equal(snapshotOf(null), null);
  assert.deepEqual(snapshotOf(summary({ extra: "ignored", state: "published" })), base);
  assert.deepEqual(snapshotOf(summary({ kev: null, epss: null })), { ...base, kev: null, epss: null });
});

test("no changes when nothing moved", () => {
  assert.deepEqual(codes(base, summary()), []);
});

test("KEV: reported when newly listed, not when it was already listed or is unknown", () => {
  assert.deepEqual(codes(base, summary({ kev: true })), ["kev"]);
  assert.deepEqual(codes({ ...base, kev: true }, summary({ kev: true })), []);
  assert.deepEqual(codes(base, summary({ kev: null })), []);
  assert.deepEqual(codes({ ...base, kev: null }, summary({ kev: true })), ["kev"]);
});

test("EPSS: a change of at least the threshold in either direction, using the server's threshold", () => {
  assert.deepEqual(codes(base, summary({ epss: 0.15 })), ["epss"]); // exactly 0.10 up
  assert.deepEqual(codes(base, summary({ epss: 0.149 })), []);
  assert.deepEqual(codes({ ...base, epss: 0.5 }, summary({ epss: 0.3 })), ["epss"]); // falling counts too
  assert.deepEqual(codes(base, summary({ epss: 0.07 }), 0.01), ["epss"]);
  assert.deepEqual(codes(base, summary({ epss: null })), []); // no score: nothing to compare
  assert.deepEqual(codes({ ...base, epss: null }, summary({ epss: 0.9 })), []);
  const [c] = detectChanges(base, summary({ epss: 0.5 }), 0.1);
  assert.match(c.text, /rose from 5\.0% to 50\.0%/);
});

test("remediation: only an increase in the count is new remediation", () => {
  assert.deepEqual(codes(base, summary({ remediation_count: 4 })), ["remediation"]);
  assert.match(detectChanges(base, summary({ remediation_count: 4 }), 0.1)[0].text, /^3 new remediation/);
  assert.deepEqual(codes(base, summary({ remediation_count: 0 })), []);
});

test("EOL: only when an affected platform becomes end of life", () => {
  assert.deepEqual(codes(base, summary({ eol: true })), ["eol"]);
  assert.deepEqual(codes({ ...base, eol: true }, summary({ eol: true })), []);
  assert.deepEqual(codes({ ...base, eol: true }, summary({ eol: false })), []);
});

test("modified: the record's last-modified time changed since the snapshot", () => {
  assert.deepEqual(codes(base, summary({ last_modified_at: "2026-02-01T00:00:00Z" })), ["modified"]);
  assert.deepEqual(codes({ ...base, last_modified_at: null }, summary({ last_modified_at: "2026-02-01T00:00:00Z" })), []);
  assert.deepEqual(codes(base, summary({ last_modified_at: null })), []);
});

test("several changes are all reported", () => {
  const got = codes(base, summary({ kev: true, remediation_count: 2, eol: true, epss: 0.9, last_modified_at: "2027-01-01T00:00:00Z" }));
  assert.deepEqual(got, ["kev", "epss", "remediation", "eol", "modified"]);
});

test("no snapshot or an uncached record reports nothing", () => {
  assert.deepEqual(codes(null, summary({ kev: true })), []);
  assert.deepEqual(codes(base, { cve_id: "CVE-2024-0001", cached: false }), []);
  assert.deepEqual(codes(base, undefined), []);
});

const entry = (id, extra = {}) => ({ cve_id: id, added_at: "2026-03-04T05:06:07.000Z", last_seen_snapshot: null, ...extra });

test("parseImport accepts the exported format and a bare list, normalises and de-duplicates", () => {
  const text = serialise([entry("CVE-2024-0001", { last_seen_snapshot: base }), entry("CVE-2024-0002")], "2026-12-12T00:00:00Z");
  const got = parseImport(text);
  assert.equal(got.entries.length, 2);
  assert.deepEqual(got.entries[0], entry("CVE-2024-0001", { last_seen_snapshot: base }));
  const bare = parseImport(JSON.stringify([{ cve_id: "cve-2024-0003" }, { cve_id: "CVE-2024-0003" }]), "2026-12-12T00:00:00.000Z");
  assert.deepEqual(bare.entries, [{ cve_id: "CVE-2024-0003", added_at: "2026-12-12T00:00:00.000Z", last_seen_snapshot: null }]);
});

test("parseImport rejects bad files with a clear message", () => {
  const err = (t) => parseImport(t).error;
  assert.match(err("not json"), /not valid JSON/);
  assert.match(err('"a string"'), /entries/);
  assert.match(err('{"entries": "x"}'), /entries/);
  assert.match(err("null"), /entries/);
  assert.match(err(JSON.stringify({ entries: [1] })), /Entry 1 is not an object/);
  assert.match(err(JSON.stringify({ entries: [{ cve_id: "nope" }] })), /valid CVE id/);
  assert.match(err(JSON.stringify({ entries: [{ cve_id: "CVE-2024-0001; <script>" }] })), /valid CVE id/);
  assert.match(err(JSON.stringify({ entries: [{ cve_id: "CVE-2024-0001", last_seen_snapshot: "x" }] })), /snapshot/);
  assert.match(err("x".repeat(1024 * 1024 + 1)), /too large/);
  assert.match(err(JSON.stringify({ entries: [[]] })), /not an object/);
});

test("parseImport enforces the 500 entry limit exactly", () => {
  const make = (n) => JSON.stringify({ entries: Array.from({ length: n }, (_, i) => ({ cve_id: `CVE-2024-${String(i + 1000).padStart(4, "0")}` })) });
  assert.equal(parseImport(make(500)).entries.length, 500);
  assert.match(parseImport(make(501)).error, /501 entries; the limit is 500/);
});

test("parseImport cleans snapshots and dates instead of trusting them", () => {
  const raw = { cve_id: "CVE-2024-0001", added_at: "garbage", extra: { evil: 1 }, last_seen_snapshot: { kev: "yes", epss: "high", remediation_count: -3, eol: "true", last_modified_at: "x".repeat(100), __proto__: { polluted: true }, surprise: 1 } };
  const [e] = parseImport(JSON.stringify({ entries: [raw] }), "2026-12-12T00:00:00.000Z").entries;
  assert.deepEqual(Object.keys(e).sort(), ["added_at", "cve_id", "last_seen_snapshot"]);
  assert.equal(e.added_at, "2026-12-12T00:00:00.000Z");
  assert.deepEqual(e.last_seen_snapshot, { kev: null, epss: null, remediation_count: 0, eol: false, last_modified_at: null });
  assert.equal({}.polluted, undefined);
});

test("mergeEntries keeps existing entries and enforces the total limit", () => {
  const a = [entry("CVE-2024-0001", { last_seen_snapshot: base })];
  const merged = mergeEntries(a, [entry("CVE-2024-0001"), entry("CVE-2024-0002")]);
  assert.equal(merged.entries.length, 2);
  assert.deepEqual(merged.entries[0].last_seen_snapshot, base); // existing wins
  const full = Array.from({ length: 500 }, (_, i) => entry(`CVE-2024-${String(i + 1000).padStart(4, "0")}`));
  assert.match(mergeEntries(full, [entry("CVE-2025-0001")]).error, /exceed 500/);
  assert.equal(mergeEntries(full, [full[0]]).entries.length, 500);
});

const fakeStorage = () => {
  const data = new Map();
  return { getItem: (k) => (data.has(k) ? data.get(k) : null), setItem: (k, v) => data.set(k, v), data };
};

test("saveEntries and loadEntries round-trip under the documented key", () => {
  const s = fakeStorage();
  assert.deepEqual(loadEntries(s), { entries: [] });
  assert.equal(saveEntries(s, [entry("CVE-2024-0001")]), true);
  assert.ok(s.data.has("secbrief.watchlist.v1") && s.data.size === 1);
  assert.deepEqual(loadEntries(s).entries, [entry("CVE-2024-0001")]);
});

test("blocked, full or damaged storage never throws", () => {
  const blocked = { getItem() { throw new Error("denied"); }, setItem() { throw new Error("denied"); } };
  assert.deepEqual(loadEntries(blocked), { entries: [], unavailable: true });
  assert.equal(saveEntries(blocked, []), false);
  const s = fakeStorage();
  s.setItem(KEY, "{broken");
  assert.deepEqual(loadEntries(s), { entries: [], damaged: true });
  s.setItem(KEY, JSON.stringify({ entries: [{ cve_id: "bad" }] }));
  assert.equal(loadEntries(s).damaged, true);
});
