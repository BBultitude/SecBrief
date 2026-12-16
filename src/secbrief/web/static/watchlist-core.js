// Watchlist logic with no DOM access, so it can be unit-tested under Node (tests/test_watchlist_js.py).
// Entries are stored only in this browser (localStorage); the server never sees the list.

export const KEY = "secbrief.watchlist.v2";
export const LEGACY_KEY = "secbrief.watchlist.v1"; // read once by the migration, then removed
export const MAX_ENTRIES = 500; // CVE entries (Design-v2 §7.9)
export const MAX_KEYWORDS = 20;
export const MAX_SEEN = 500; // remembered CVE ids per keyword
export const CHUNK = 50; // ids per summary request (Design-v2 §8.5)
export const MAX_IMPORT_BYTES = 1024 * 1024;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
const KEYWORD_CHARS = /^[a-z0-9 ._-]+$/;

export function normaliseId(raw) {
  if (typeof raw !== "string") return null;
  const id = raw.trim().toUpperCase();
  return CVE_RE.test(id) ? id : null;
}

// Same rules as the server (secbrief/keyword.py, Design-v2 §7.10); the server checks again.
// Returns {keyword} (trimmed, spaces collapsed, lower case) or {error}.
export function checkKeyword(raw) {
  if (typeof raw !== "string") return { error: "A keyword must be text." };
  const kw = raw.trim().split(/\s+/).join(" ").toLowerCase();
  if (normaliseId(kw)) return { error: "That is a CVE id: add it with the star on its page." };
  if (kw.length < 2 || kw.length > 64) return { error: "A keyword needs 2 to 64 characters." };
  if (kw.split(" ").length > 4) return { error: "A keyword can have at most 4 words." };
  if (!KEYWORD_CHARS.test(kw)) return { error: "A keyword can use letters, digits, spaces and . - _ only." };
  return { keyword: kw };
}

export function keywordSummaryUrl(keywords) {
  return "/api/v1/keyword/summary?" + keywords.map((k) => `k=${encodeURIComponent(k)}`).join("&");
}

export function chunk(items, size = CHUNK) {
  const out = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

// The fields compared between visits, taken from a /api/v1/cve/summary item (or null if uncached).
export function snapshotOf(summary) {
  if (!summary || !summary.cached) return null;
  return {
    kev: summary.kev === undefined ? null : summary.kev,
    epss: typeof summary.epss === "number" ? summary.epss : null,
    remediation_count: Number.isInteger(summary.remediation_count) ? summary.remediation_count : 0,
    eol: Boolean(summary.eol),
    last_modified_at: typeof summary.last_modified_at === "string" ? summary.last_modified_at : null,
  };
}

// What changed since `snapshot` (the last seen state). Each change is {code, text}; no snapshot or an
// uncached record means there is nothing to compare, so nothing is reported.
export function detectChanges(snapshot, current, threshold) {
  const now = snapshotOf(current);
  if (!snapshot || !now) return [];
  const changes = [];
  if (now.kev === true && snapshot.kev !== true) changes.push({ code: "kev", text: "Added to the CISA KEV catalogue" });
  // The tolerance makes a change of exactly the threshold count (0.15 - 0.05 is 0.0999... in floating point).
  if (now.epss !== null && snapshot.epss !== null && Math.abs(now.epss - snapshot.epss) + 1e-9 >= threshold) {
    const dir = now.epss > snapshot.epss ? "rose" : "fell";
    changes.push({ code: "epss", text: `EPSS ${dir} from ${(snapshot.epss * 100).toFixed(1)}% to ${(now.epss * 100).toFixed(1)}%` });
  }
  if (now.remediation_count > snapshot.remediation_count) {
    changes.push({ code: "remediation", text: `${now.remediation_count - snapshot.remediation_count} new remediation(s) published` });
  }
  if (now.eol && !snapshot.eol) changes.push({ code: "eol", text: "An affected platform is now end of life" });
  if (snapshot.last_modified_at !== null && now.last_modified_at !== null && now.last_modified_at !== snapshot.last_modified_at) {
    changes.push({ code: "modified", text: "The CVE record was modified" });
  }
  return changes;
}

function cleanSnapshot(s) {
  if (s === null || s === undefined) return null;
  if (typeof s !== "object" || Array.isArray(s)) throw new Error("last_seen_snapshot must be an object or null");
  const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
  return {
    kev: typeof s.kev === "boolean" ? s.kev : null,
    epss: num(s.epss),
    remediation_count: Number.isInteger(s.remediation_count) && s.remediation_count >= 0 && s.remediation_count < 1e6 ? s.remediation_count : 0,
    eol: s.eol === true,
    last_modified_at: typeof s.last_modified_at === "string" && s.last_modified_at.length <= 40 ? s.last_modified_at : null,
  };
}

function isoOrNow(v, now) {
  const t = typeof v === "string" && v.length <= 40 ? Date.parse(v) : NaN;
  return Number.isNaN(t) ? now : new Date(t).toISOString();
}

function cleanSeen(raw, label) {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) throw new Error(`${label}: seen_ids must be a list`);
  if (raw.length > MAX_SEEN) throw new Error(`${label}: seen_ids has more than ${MAX_SEEN} ids`);
  const ids = new Set();
  for (const r of raw) {
    const id = normaliseId(r);
    if (!id) throw new Error(`${label}: seen_ids has an invalid CVE id`);
    ids.add(id);
  }
  return [...ids];
}

function parseKeywords(list, now) {
  if (list.length > MAX_KEYWORDS) return { error: `The file has ${list.length} keywords; the limit is ${MAX_KEYWORDS}.` };
  const byKw = new Map();
  for (const [i, raw] of list.entries()) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { error: `Keyword ${i + 1} is not an object.` };
    const checked = checkKeyword(raw.keyword);
    if (checked.error) return { error: `Keyword ${i + 1}: ${checked.error}` };
    let seen;
    try {
      seen = cleanSeen(raw.seen_ids, `Keyword ${i + 1} (${checked.keyword})`);
    } catch (e) {
      return { error: `${e.message}.` };
    }
    // last_checked_at is null until the first comparison; "pending baseline" is how that is stored.
    const checkedAt = raw.last_checked_at === null || raw.last_checked_at === undefined ? null : isoOrNow(raw.last_checked_at, now);
    if (!byKw.has(checked.keyword)) {
      // index_baseline_at: when the seen list was last taken from the local NVD index (null: not yet).
      const indexAt = raw.index_baseline_at === null || raw.index_baseline_at === undefined ? null : isoOrNow(raw.index_baseline_at, now);
      byKw.set(checked.keyword, { keyword: checked.keyword, added_at: isoOrNow(raw.added_at, now), seen_ids: seen, last_checked_at: checkedAt, index_baseline_at: indexAt });
    }
  }
  return { keywords: [...byKw.values()] };
}

// Validate an uploaded file's text (v1 or v2 schema). Returns {entries, keywords} or {error}. Nothing
// is trusted: the shape, the ids, the keywords, the dates and the snapshot fields are all checked,
// unknown fields are dropped, and a file over the limits is rejected outright.
export function parseImport(text, now = new Date().toISOString()) {
  if (typeof text !== "string" || text.length > MAX_IMPORT_BYTES) return { error: "The file is too large." };
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    return { error: "The file is not valid JSON." };
  }
  const obj = doc && typeof doc === "object" && !Array.isArray(doc) ? doc : null;
  if (obj && obj.version !== undefined && obj.version !== 1 && obj.version !== 2) return { error: "The file's version is not supported." };
  const rawKeywords = obj && obj.keywords !== undefined ? obj.keywords : [];
  if (!Array.isArray(rawKeywords)) return { error: 'The "keywords" field must be a list.' };
  const list = Array.isArray(doc) ? doc : obj ? (obj.entries === undefined && rawKeywords.length ? [] : obj.entries) : null;
  if (!Array.isArray(list)) return { error: 'The file must contain an "entries" list.' };
  if (list.length > MAX_ENTRIES) return { error: `The file has ${list.length} entries; the limit is ${MAX_ENTRIES}.` };
  const byId = new Map();
  for (const [i, raw] of list.entries()) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { error: `Entry ${i + 1} is not an object.` };
    const id = normaliseId(raw.cve_id);
    if (!id) return { error: `Entry ${i + 1} does not have a valid CVE id (expected CVE-YYYY-NNNN).` };
    let snapshot;
    try {
      snapshot = cleanSnapshot(raw.last_seen_snapshot);
    } catch (e) {
      return { error: `Entry ${i + 1} (${id}): ${e.message}.` };
    }
    if (!byId.has(id)) byId.set(id, { cve_id: id, added_at: isoOrNow(raw.added_at, now), last_seen_snapshot: snapshot });
  }
  const kws = parseKeywords(rawKeywords, now);
  if (kws.error) return kws;
  return { entries: [...byId.values()], keywords: kws.keywords };
}

export function serialise(entries, keywords = [], now = new Date().toISOString()) {
  return JSON.stringify({ version: 2, exported_at: now, entries, keywords }, null, 2);
}

// Merge imported entries into the current list (existing entries win); the total may not exceed the limit.
export function mergeEntries(current, incoming) {
  const byId = new Map(current.map((e) => [e.cve_id, e]));
  for (const e of incoming) if (!byId.has(e.cve_id)) byId.set(e.cve_id, e);
  if (byId.size > MAX_ENTRIES) return { error: `The watchlist would exceed ${MAX_ENTRIES} entries.` };
  return { entries: [...byId.values()] };
}

export function mergeKeywords(current, incoming) {
  const byKw = new Map(current.map((k) => [k.keyword, k]));
  for (const k of incoming) if (!byKw.has(k.keyword)) byKw.set(k.keyword, k);
  if (byKw.size > MAX_KEYWORDS) return { error: `The watchlist would exceed ${MAX_KEYWORDS} keywords.` };
  return { keywords: [...byKw.values()] };
}

// ---- keywords: which stored matches are new since the visitor last looked ---------------------------

const COMPLETE_STATES = new Set(["ok", "failing", "stale"]);

// True once the search index holds the whole NVD list. While it is still being built (or has never
// run) a keyword's matches are partial, so nothing is compared or recorded: the results would look
// like a stream of "new" CVEs that were only missing from the partial index (Design-v3 N3-09).
export function indexReady(summary) {
  return Boolean(summary && summary.cached && summary.index && COMPLETE_STATES.has(summary.index.state));
}

// A keyword with no index_baseline_at has not been compared against the local index yet. The first time
// the index is complete its matches become the baseline (seen), silently, so only CVEs that appear later
// are highlighted. This also re-baselines keywords saved before the switch to the local index.
// Returns the (possibly new) keyword.
export function baselineKeyword(kw, summary, now = new Date().toISOString()) {
  if (kw.index_baseline_at || !indexReady(summary)) return kw;
  const ids = (summary.cve_ids || []).map(normaliseId).filter(Boolean);
  return { ...kw, seen_ids: [...new Set(ids)].slice(0, MAX_SEEN), last_checked_at: now, index_baseline_at: now };
}

// CVE ids in the index for the keyword that the visitor has not marked seen. Nothing before the
// baseline, and nothing while the index is incomplete.
export function newKeywordIds(kw, summary) {
  if (!kw.index_baseline_at || !indexReady(summary)) return [];
  const seen = new Set(kw.seen_ids);
  const ids = (summary.cve_ids || []).map(normaliseId).filter((id) => id && !seen.has(id));
  return [...new Set(ids)];
}

// Marking seen adds the new ids; the oldest remembered ids are dropped beyond MAX_SEEN.
export function markKeywordSeen(kw, summary, now = new Date().toISOString()) {
  if (!kw.index_baseline_at) return baselineKeyword(kw, summary, now);
  const seen = [...kw.seen_ids, ...newKeywordIds(kw, summary)];
  return { ...kw, seen_ids: seen.slice(Math.max(0, seen.length - MAX_SEEN)), last_checked_at: now };
}

// Add a keyword typed or chosen by the visitor. `summary` (the index's matches, may be absent) sets the baseline once the index is complete.
export function addKeyword(keywords, raw, summary, now = new Date().toISOString()) {
  const checked = checkKeyword(raw);
  if (checked.error) return { error: checked.error };
  if (keywords.some((k) => k.keyword === checked.keyword)) return { error: `You are already watching "${checked.keyword}".` };
  if (keywords.length >= MAX_KEYWORDS) return { error: `Your watchlist is full (${MAX_KEYWORDS} keywords).` };
  const kw = baselineKeyword({ keyword: checked.keyword, added_at: now, seen_ids: [], last_checked_at: null, index_baseline_at: null }, summary, now);
  return { keywords: [...keywords, kw], keyword: kw };
}

// ---- storage (never throws: private windows and blocked site data make localStorage fail) -----------

export function saveState(storage, state) {
  try {
    storage.setItem(KEY, JSON.stringify({ version: 2, entries: state.entries, keywords: state.keywords }));
    return true;
  } catch {
    return false;
  }
}

// Load the watchlist. A v1 list is converted once: write v2, read it back to verify, only then remove v1.
// If the write fails v1 is left untouched and `upgradeFailed` is set (the converted list is still returned).
// Flags: unavailable (storage blocked), damaged (stored data unreadable), migrated, upgradeFailed.
export function loadState(storage) {
  const empty = { entries: [], keywords: [] };
  try {
    const raw = storage.getItem(KEY);
    if (raw !== null) {
      const parsed = parseImport(raw);
      return parsed.error ? { ...empty, damaged: true } : { entries: parsed.entries, keywords: parsed.keywords };
    }
    const old = storage.getItem(LEGACY_KEY);
    if (old === null) return empty;
    const parsed = parseImport(old);
    if (parsed.error) return { ...empty, damaged: true }; // v1 is left as it is
    const state = { entries: parsed.entries, keywords: [] };
    if (!saveState(storage, state)) return { ...state, upgradeFailed: true };
    const written = JSON.stringify({ version: 2, entries: state.entries, keywords: state.keywords });
    if (storage.getItem(KEY) !== written) {
      try {
        storage.removeItem(KEY); // do not leave a v2 key that could not be verified
      } catch {
        /* nothing more can be done; v1 is still intact */
      }
      return { ...state, upgradeFailed: true };
    }
    try {
      storage.removeItem(LEGACY_KEY);
    } catch {
      /* v2 is verified and wins from now on; a leftover v1 key is harmless */
    }
    return { ...state, migrated: true };
  } catch {
    return { ...empty, unavailable: true };
  }
}
