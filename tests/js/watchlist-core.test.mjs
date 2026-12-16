// Unit tests for the watchlist's pure logic (run by `node --test`, driven from tests/test_watchlist_js.py).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const src = readFileSync(new URL("../../src/secbrief/web/static/watchlist-core.js", import.meta.url), "utf8");
const core = await import("data:text/javascript;base64," + Buffer.from(src).toString("base64"));
const {
  KEY, LEGACY_KEY, MAX_ENTRIES, MAX_KEYWORDS, MAX_SEEN, CHUNK, normaliseId, chunk, snapshotOf, detectChanges, parseImport, serialise,
  mergeEntries, mergeKeywords, loadState, saveState, checkKeyword, keywordSummaryUrl, baselineKeyword, newKeywordIds, markKeywordSeen,
  indexReady, addKeyword,
} = core;

const base = { kev: false, epss: 0.05, remediation_count: 1, eol: false, last_modified_at: "2026-01-01T00:00:00Z" };
const summary = (over = {}) => ({ cve_id: "CVE-2024-0001", cached: true, kev: false, epss: 0.05, remediation_count: 1, eol: false, last_modified_at: "2026-01-01T00:00:00Z", ...over });
const codes = (snapshot, current, threshold = 0.1) => detectChanges(snapshot, current, threshold).map((c) => c.code);

test("storage key and limits match the design", () => {
  assert.equal(KEY, "secbrief.watchlist.v2");
  assert.equal(LEGACY_KEY, "secbrief.watchlist.v1");
  assert.equal(MAX_ENTRIES, 500);
  assert.equal(MAX_KEYWORDS, 20);
  assert.equal(MAX_SEEN, 500);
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
  const text = serialise([entry("CVE-2024-0001", { last_seen_snapshot: base }), entry("CVE-2024-0002")], [], "2026-12-12T00:00:00Z");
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

const fakeStorage = (initial = {}) => {
  const data = new Map(Object.entries(initial));
  return { getItem: (k) => (data.has(k) ? data.get(k) : null), setItem: (k, v) => data.set(k, v), removeItem: (k) => data.delete(k), data };
};
const state = (over = {}) => ({ entries: [], keywords: [], ...over });

test("saveState and loadState round-trip under the v2 key", () => {
  const s = fakeStorage();
  assert.deepEqual(loadState(s), { entries: [], keywords: [] });
  assert.equal(saveState(s, state({ entries: [entry("CVE-2024-0001")] })), true);
  assert.deepEqual([...s.data.keys()], ["secbrief.watchlist.v2"]);
  assert.deepEqual(loadState(s).entries, [entry("CVE-2024-0001")]);
  assert.equal(JSON.parse(s.data.get(KEY)).version, 2);
});

test("blocked, full or damaged storage never throws", () => {
  const blocked = { getItem() { throw new Error("denied"); }, setItem() { throw new Error("denied"); }, removeItem() {} };
  assert.deepEqual(loadState(blocked), { entries: [], keywords: [], unavailable: true });
  assert.equal(saveState(blocked, state()), false);
  const s = fakeStorage();
  s.setItem(KEY, "{broken");
  assert.deepEqual(loadState(s), { entries: [], keywords: [], damaged: true });
  s.setItem(KEY, JSON.stringify({ entries: [{ cve_id: "bad" }] }));
  assert.equal(loadState(s).damaged, true);
});

// ---- v1 -> v2 migration ------------------------------------------------------------------------------

const v1 = (entries) => JSON.stringify({ version: 1, entries });

test("migration converts v1, verifies the v2 write, then removes v1 (one key left)", () => {
  const s = fakeStorage({ [LEGACY_KEY]: v1([entry("CVE-2024-0001", { last_seen_snapshot: base }), entry("CVE-2024-0002")]) });
  const got = loadState(s);
  assert.equal(got.migrated, true);
  assert.deepEqual(got.entries.map((e) => e.cve_id), ["CVE-2024-0001", "CVE-2024-0002"]);
  assert.deepEqual(got.entries[0].last_seen_snapshot, base);
  assert.deepEqual(got.keywords, []);
  assert.deepEqual([...s.data.keys()], [KEY]);
  assert.deepEqual(JSON.parse(s.data.get(KEY)), { version: 2, entries: got.entries, keywords: [] });
  const again = loadState(s); // loads normally afterwards; nothing is migrated twice
  assert.equal(again.migrated, undefined);
  assert.deepEqual(again.entries, got.entries);
});

test("migration with a failed v2 write keeps v1 untouched and reports it", () => {
  const raw = v1([entry("CVE-2024-0001")]);
  const s = fakeStorage({ [LEGACY_KEY]: raw });
  s.setItem = () => { throw new Error("quota"); };
  const got = loadState(s);
  assert.equal(got.upgradeFailed, true);
  assert.equal(got.entries.length, 1); // the converted list is still shown
  assert.equal(s.data.get(LEGACY_KEY), raw);
  assert.equal(s.data.has(KEY), false);
});

test("migration whose write cannot be read back keeps v1 and does not leave a v2 key", () => {
  const raw = v1([entry("CVE-2024-0001")]);
  const s = fakeStorage({ [LEGACY_KEY]: raw });
  s.setItem = (k, v) => s.data.set(k, k === KEY ? v.slice(0, -2) : v); // silently truncated
  const got = loadState(s);
  assert.equal(got.upgradeFailed, true);
  assert.equal(s.data.get(LEGACY_KEY), raw);
  assert.equal(s.data.has(KEY), false);
});

test("a damaged v1 list is left alone and not migrated", () => {
  const s = fakeStorage({ [LEGACY_KEY]: "{broken" });
  assert.deepEqual(loadState(s), { entries: [], keywords: [], damaged: true });
  assert.equal(s.data.get(LEGACY_KEY), "{broken");
  assert.equal(s.data.has(KEY), false);
});

test("v2 wins when both keys exist, and v1 is not read", () => {
  const s = fakeStorage({ [LEGACY_KEY]: v1([entry("CVE-2024-0001")]) });
  saveState(s, state({ entries: [entry("CVE-2024-0009")] }));
  assert.deepEqual(loadState(s).entries.map((e) => e.cve_id), ["CVE-2024-0009"]);
});

test("a removeItem failure after a verified write still counts as migrated", () => {
  const s = fakeStorage({ [LEGACY_KEY]: v1([entry("CVE-2024-0001")]) });
  s.removeItem = () => { throw new Error("denied"); };
  const got = loadState(s);
  assert.equal(got.migrated, true);
  assert.equal(loadState(s).entries.length, 1);
});

// ---- keyword rules (same cases as tests/test_keyword.py) ---------------------------------------------------

test("checkKeyword normalises eligible keywords", () => {
  for (const [raw, kw] of [["Meraki", "meraki"], ["  Apache   HTTP  Server ", "apache http server"], ["openssl-3.0_x", "openssl-3.0_x"], ["ab", "ab"], ["a".repeat(64), "a".repeat(64)]]) {
    assert.deepEqual(checkKeyword(raw), { keyword: kw }, raw);
  }
});

test("checkKeyword rejects what the server rejects", () => {
  for (const bad of ["", " ", "a", "a".repeat(65), "one two three four five", "CVE-2021-44228", "cve-2021-44228 ", "foo&resultsPerPage=2000", "foo=bar", "a/b", 'quote"', "tab\u0000nul", "naïve", "日本語", "foo;bar", "<script>", null, undefined, 5]) {
    assert.ok(checkKeyword(bad).error, String(bad));
  }
});

test("keywordSummaryUrl repeats k and encodes each keyword", () => {
  assert.equal(keywordSummaryUrl(["meraki", "apache http"]), "/api/v1/keyword/summary?k=meraki&k=apache%20http");
});

// ---- keyword change detection -----------------------------------------------------------------------------

const READY = { state: "ok", records_held: 448021, total_results: 448021, last_success_at: "2026-12-12T00:00:00Z", stale: false };
const kwSummary = (ids, over = {}) => ({ keyword: "meraki", cached: true, retrieved_at: "2026-12-12T00:00:00Z", refresh_due: false, cve_ids: ids, index: READY, ...over });
const building = { ...READY, state: "building", records_held: 1000 };
const A = "CVE-2024-0001", B = "CVE-2024-0002", C = "CVE-2024-0003";
const NOW = "2026-12-12T01:00:00.000Z";
const pending = (extra = {}) => ({ keyword: "meraki", added_at: NOW, seen_ids: [], last_checked_at: null, index_baseline_at: null, ...extra });

test("adding a keyword baselines against stored results, so nothing is new at first", () => {
  const got = addKeyword([], "Meraki", kwSummary([A, B]), NOW);
  assert.deepEqual(got.keywords, [{ keyword: "meraki", added_at: NOW, seen_ids: [A, B], last_checked_at: NOW, index_baseline_at: NOW }]);
  assert.deepEqual(newKeywordIds(got.keyword, kwSummary([A, B])), []);
  assert.deepEqual(newKeywordIds(got.keyword, kwSummary([A, B, C])), [C]); // only later matches are flagged
});

test("adding a keyword with nothing stored leaves the baseline pending and reports nothing", () => {
  const got = addKeyword([], "meraki", kwSummary([], { cached: false }), NOW);
  assert.equal(got.keyword.last_checked_at, null);
  assert.equal(got.keyword.index_baseline_at, null);
  assert.deepEqual(newKeywordIds(got.keyword, kwSummary([A, B])), []);
  const baselined = baselineKeyword(got.keyword, kwSummary([A, B]), NOW);
  assert.deepEqual(baselined.seen_ids, [A, B]);
  assert.equal(baselined.last_checked_at, NOW);
  assert.equal(baselined.index_baseline_at, NOW);
  assert.equal(baselineKeyword(baselined, kwSummary([A, B, C]), NOW), baselined); // never re-baselined
  assert.equal(baselineKeyword(got.keyword, null, NOW), got.keyword);
});

test("addKeyword enforces the rules, duplicates and the limit of 20", () => {
  assert.match(addKeyword([], "a", null).error, /2 to 64/);
  assert.match(addKeyword([pending()], "MERAKI", null).error, /already watching/);
  const full = Array.from({ length: 20 }, (_, i) => pending({ keyword: `kw${i}` }));
  assert.match(addKeyword(full, "another", null).error, /full \(20 keywords\)/);
  assert.equal(addKeyword(full.slice(1), "another", null).keywords.length, 20);
});

test("markKeywordSeen adds the new ids and drops the oldest beyond 500", () => {
  const kw = pending({ seen_ids: [A], last_checked_at: NOW, index_baseline_at: NOW });
  assert.deepEqual(markKeywordSeen(kw, kwSummary([A, B, C]), "2026-12-13T00:00:00.000Z").seen_ids, [A, B, C]);
  assert.equal(markKeywordSeen(kw, kwSummary([A, B, C]), "2026-12-13T00:00:00.000Z").last_checked_at, "2026-12-13T00:00:00.000Z");
  const ids = (n, from = 0) => Array.from({ length: n }, (_, i) => `CVE-2024-${String(i + from + 1000).padStart(4, "0")}`);
  const big = pending({ seen_ids: ids(500), last_checked_at: NOW, index_baseline_at: NOW });
  const next = markKeywordSeen(big, kwSummary([...ids(500), ...ids(3, 500)]), NOW).seen_ids;
  assert.equal(next.length, 500);
  assert.deepEqual(next.slice(-3), ids(3, 500)); // newest kept
  assert.equal(next[0], ids(1, 3)[0]); // the three oldest were dropped
  assert.deepEqual(kw.seen_ids, [A]); // the input is not mutated
});

test("markKeywordSeen on a keyword without a baseline sets the baseline instead", () => {
  assert.deepEqual(markKeywordSeen(pending(), kwSummary([A, B]), NOW).seen_ids, [A, B]);
});

test("uncached or malformed summaries report nothing new", () => {
  const kw = pending({ seen_ids: [A], last_checked_at: NOW, index_baseline_at: NOW });
  assert.deepEqual(newKeywordIds(kw, { cached: false, cve_ids: [] }), []);
  assert.deepEqual(newKeywordIds(kw, undefined), []);
  assert.deepEqual(newKeywordIds(kw, kwSummary([B, "<script>", B, "CVE-1-1"])), [B]); // invalid ids dropped, de-duplicated
});

test("indexReady is true only once the index holds the whole list", () => {
  for (const state of ["ok", "failing", "stale"]) assert.equal(indexReady(kwSummary([], { index: { ...READY, state } })), true);
  for (const state of ["building", "never"]) assert.equal(indexReady(kwSummary([], { index: { ...READY, state } })), false);
  assert.equal(indexReady(kwSummary([], { index: undefined })), false);
  assert.equal(indexReady(kwSummary([], { cached: false })), false);
  assert.equal(indexReady(undefined), false);
});

test("while the index is building nothing is baselined, highlighted or recorded", () => {
  const partial = kwSummary([A, B], { index: building });
  assert.equal(addKeyword([], "meraki", partial, NOW).keyword.index_baseline_at, null);
  const kw = pending({ seen_ids: [A], last_checked_at: NOW, index_baseline_at: NOW });
  assert.deepEqual(newKeywordIds(kw, partial), []); // a partial index must not look like new CVEs
  assert.equal(baselineKeyword(pending(), partial, NOW).index_baseline_at, null);
  assert.deepEqual(markKeywordSeen(kw, partial, NOW).seen_ids, [A]); // seen list unchanged
});

test("a keyword saved before the local index is re-baselined once, silently", () => {
  const old = { keyword: "meraki", added_at: NOW, seen_ids: [A], last_checked_at: "2026-12-01T00:00:00.000Z" }; // no index_baseline_at
  assert.deepEqual(newKeywordIds(old, kwSummary([A, B, C])), []); // nothing is flagged before the re-baseline
  const again = baselineKeyword(old, kwSummary([A, B, C]), NOW);
  assert.deepEqual(again.seen_ids, [A, B, C]);
  assert.equal(again.index_baseline_at, NOW);
  assert.deepEqual(newKeywordIds(again, kwSummary([A, B, C])), []);
  assert.deepEqual(newKeywordIds(again, kwSummary([A, B, C, "CVE-2024-0004"])), ["CVE-2024-0004"]);
  assert.equal(baselineKeyword(old, kwSummary([A, B], { index: building }), NOW), old); // not while building
});

// ---- import / export with keywords -----------------------------------------------------------------------

const kwEntry = (extra = {}) => ({ keyword: "meraki", added_at: "2026-03-04T05:06:07.000Z", seen_ids: [A, B], last_checked_at: "2026-03-05T00:00:00.000Z", index_baseline_at: "2026-03-05T00:00:00.000Z", ...extra });

test("export writes v2 and imports back unchanged", () => {
  const text = serialise([entry(A)], [kwEntry(), kwEntry({ keyword: "nutanix ahv", seen_ids: [], last_checked_at: null, index_baseline_at: null })], NOW);
  const doc = JSON.parse(text);
  assert.equal(doc.version, 2);
  const got = parseImport(text);
  assert.deepEqual(got.entries, [entry(A)]);
  assert.deepEqual(got.keywords, [kwEntry(), kwEntry({ keyword: "nutanix ahv", seen_ids: [], last_checked_at: null, index_baseline_at: null })]);
});

test("import accepts a v1 file (no keywords) and a v2 file with only keywords", () => {
  const old = parseImport(JSON.stringify({ version: 1, exported_at: NOW, entries: [entry(A)] }));
  assert.deepEqual(old.keywords, []);
  assert.equal(old.entries.length, 1);
  const only = parseImport(JSON.stringify({ version: 2, keywords: [kwEntry()] }));
  assert.deepEqual(only.entries, []);
  assert.equal(only.keywords.length, 1);
});

test("import validates keywords and their seen ids", () => {
  const err = (kw) => parseImport(JSON.stringify({ version: 2, entries: [], keywords: kw })).error;
  assert.match(err([1]), /Keyword 1 is not an object/);
  assert.match(err([{ keyword: "a" }]), /Keyword 1: .*2 to 64/);
  assert.match(err([{ keyword: "x&y=1" }]), /Keyword 1/);
  assert.match(err([{ keyword: "CVE-2021-44228" }]), /CVE id/);
  assert.match(err([kwEntry({ seen_ids: ["nope"] })]), /invalid CVE id/);
  assert.match(err([kwEntry({ seen_ids: "x" })]), /seen_ids must be a list/);
  assert.match(err("x"), /"keywords" field must be a list/);
  assert.match(parseImport(JSON.stringify({ version: 3, entries: [] })).error, /version is not supported/);
});

test("import limits: 20 keywords and 500 seen ids per keyword, exactly", () => {
  const many = (n) => Array.from({ length: n }, (_, i) => kwEntry({ keyword: `kw${i}` }));
  assert.equal(parseImport(JSON.stringify({ entries: [], keywords: many(20) })).keywords.length, 20);
  assert.match(parseImport(JSON.stringify({ entries: [], keywords: many(21) })).error, /21 keywords; the limit is 20/);
  const ids = (n) => Array.from({ length: n }, (_, i) => `CVE-2024-${String(i + 1000).padStart(4, "0")}`);
  assert.equal(parseImport(JSON.stringify({ entries: [], keywords: [kwEntry({ seen_ids: ids(500) })] })).keywords[0].seen_ids.length, 500);
  assert.match(parseImport(JSON.stringify({ entries: [], keywords: [kwEntry({ seen_ids: ids(501) })] })).error, /more than 500/);
});

test("import normalises and de-duplicates keywords and cleans unknown fields", () => {
  const got = parseImport(JSON.stringify({ entries: [], keywords: [kwEntry({ keyword: " MERAKI ", extra: { evil: 1 }, added_at: "junk" }), kwEntry()] }), NOW);
  assert.equal(got.keywords.length, 1);
  assert.deepEqual(Object.keys(got.keywords[0]).sort(), ["added_at", "index_baseline_at", "keyword", "last_checked_at", "seen_ids"]);
  assert.equal(got.keywords[0].keyword, "meraki");
  assert.equal(got.keywords[0].added_at, NOW);
});

test("mergeKeywords keeps existing keywords and enforces the limit", () => {
  const a = [kwEntry({ seen_ids: [A] })];
  const merged = mergeKeywords(a, [kwEntry({ seen_ids: [B] }), kwEntry({ keyword: "nutanix" })]);
  assert.equal(merged.keywords.length, 2);
  assert.deepEqual(merged.keywords[0].seen_ids, [A]); // existing wins
  const full = Array.from({ length: 20 }, (_, i) => kwEntry({ keyword: `kw${i}` }));
  assert.match(mergeKeywords(full, [kwEntry({ keyword: "another" })]).error, /exceed 20 keywords/);
  assert.equal(mergeKeywords(full, [full[0]]).keywords.length, 20);
});

test("keywords survive a save and load", () => {
  const s = fakeStorage();
  saveState(s, state({ keywords: [kwEntry()] }));
  assert.deepEqual(loadState(s).keywords, [kwEntry()]);
});

test("a v2 file without index_baseline_at imports with it null, so it is re-baselined once", () => {
  const { index_baseline_at, ...legacy } = kwEntry();
  const got = parseImport(JSON.stringify({ version: 2, entries: [], keywords: [legacy] }));
  assert.equal(got.keywords[0].index_baseline_at, null);
  assert.equal(got.keywords[0].last_checked_at, "2026-03-05T00:00:00.000Z");
});
