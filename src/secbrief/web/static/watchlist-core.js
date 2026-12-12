// Watchlist logic with no DOM access, so it can be unit-tested under Node (tests/test_watchlist_js.py).
// Entries are stored only in this browser (localStorage); the server never sees the list.

export const KEY = "secbrief.watchlist.v1";
export const MAX_ENTRIES = 500; // import limit (Design-v1 §6.9)
export const CHUNK = 50; // ids per summary request (Design-v1 §9)
export const MAX_IMPORT_BYTES = 1024 * 1024;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

export function normaliseId(raw) {
  if (typeof raw !== "string") return null;
  const id = raw.trim().toUpperCase();
  return CVE_RE.test(id) ? id : null;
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

// Validate an uploaded file's text. Returns {entries} or {error}. Nothing is trusted: the shape, the
// ids, the dates and the snapshot fields are all checked, unknown fields are dropped, and a file with
// more than MAX_ENTRIES entries is rejected outright.
export function parseImport(text, now = new Date().toISOString()) {
  if (typeof text !== "string" || text.length > MAX_IMPORT_BYTES) return { error: "The file is too large." };
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    return { error: "The file is not valid JSON." };
  }
  const list = Array.isArray(doc) ? doc : doc && typeof doc === "object" ? doc.entries : null;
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
  return { entries: [...byId.values()] };
}

export function serialise(entries, now = new Date().toISOString()) {
  return JSON.stringify({ version: 1, exported_at: now, entries }, null, 2);
}

// Merge imported entries into the current list (existing entries win); the total may not exceed the limit.
export function mergeEntries(current, incoming) {
  const byId = new Map(current.map((e) => [e.cve_id, e]));
  for (const e of incoming) if (!byId.has(e.cve_id)) byId.set(e.cve_id, e);
  if (byId.size > MAX_ENTRIES) return { error: `The watchlist would exceed ${MAX_ENTRIES} entries.` };
  return { entries: [...byId.values()] };
}

// Storage access that never throws (private windows and blocked site data make localStorage fail).
export function loadEntries(storage) {
  try {
    const raw = storage.getItem(KEY);
    if (raw === null) return { entries: [] };
    const parsed = parseImport(raw);
    return parsed.entries ? { entries: parsed.entries } : { entries: [], damaged: true };
  } catch {
    return { entries: [], unavailable: true };
  }
}

export function saveEntries(storage, entries) {
  try {
    storage.setItem(KEY, JSON.stringify({ version: 1, entries }));
    return true;
  } catch {
    return false;
  }
}
