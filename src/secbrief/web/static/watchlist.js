// Watchlist UI: the star on CVE pages and the /watchlist page. All data stays in this browser.
// Text is always set with textContent (never parsed as markup), and there are no inline handlers.
import {
  CHUNK, MAX_ENTRIES, addKeyword, baselineKeyword, chunk, detectChanges, keywordSummaryUrl,
  loadState, markKeywordSeen, mergeEntries, mergeKeywords, newKeywordIds, normaliseId, parseImport, saveState,
  indexReady, serialise, snapshotOf,
} from "/static/watchlist-core.js";

const MAX_REFRESH = 3; // stale cached records refreshed per visit to the watchlist page
const $ = (id) => document.getElementById(id);
const NEW_SHOWN = 10; // new CVE ids listed per keyword before "and N more"
const UPGRADE_FAILED = "Your watchlist could not be upgraded to the new format, so it was left as it was. It is shown here but changes cannot be saved.";

function say(text) {
  const el = $("watch-status");
  if (el) el.textContent = text;
}

async function fetchJson(url) {
  const resp = await fetch(url, { headers: { Accept: "application/json" } });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

// Matches in the local NVD index for the keywords (read-only; no upstream call). Map keyword -> summary
// item; each item carries the shared `index` object so the callers can tell a partial index from a whole one.
async function fetchKeywordSummaries(keywords) {
  const out = new Map();
  if (!keywords.length) return out;
  const body = await fetchJson(keywordSummaryUrl(keywords));
  for (const s of body.summaries) out.set(s.keyword, { ...s, index: body.index });
  return out;
}

async function fetchSummaries(ids) {
  const out = new Map();
  let threshold = 0.1;
  for (const part of chunk(ids, CHUNK)) {
    const body = await fetchJson(`/api/v1/cve/summary?ids=${encodeURIComponent(part.join(","))}`);
    threshold = body.epss_threshold;
    for (const s of body.summaries) out.set(s.cve_id, s);
  }
  return { summaries: out, threshold };
}

// ---- star on a CVE page -------------------------------------------------------------------------
async function initStar(button) {
  const id = normaliseId(button.dataset.cve);
  const state = loadState(window.localStorage);
  if (state.upgradeFailed) say(UPGRADE_FAILED);
  if (!id || state.unavailable) {
    button.disabled = true;
    say("Your browser is blocking local storage, so the watchlist is unavailable.");
    return;
  }
  const paint = (on) => {
    button.setAttribute("aria-pressed", String(on));
    button.textContent = on ? "★ Watching" : "☆ Watch this CVE";
  };
  paint(state.entries.some((e) => e.cve_id === id));
  button.hidden = false;
  button.addEventListener("click", async () => {
    const { entries: current, keywords } = loadState(window.localStorage);
    if (current.some((e) => e.cve_id === id)) {
      saveState(window.localStorage, { entries: current.filter((e) => e.cve_id !== id), keywords });
      paint(false);
      say(`${id} removed from your watchlist.`);
      return;
    }
    if (current.length >= MAX_ENTRIES) return say(`Your watchlist is full (${MAX_ENTRIES} entries).`);
    let snapshot = null; // baseline: what the page shows now, so only later changes are flagged
    try {
      snapshot = snapshotOf((await fetchSummaries([id])).summaries.get(id));
    } catch {
      /* the baseline is taken on the first visit to the watchlist page instead */
    }
    const entry = { cve_id: id, added_at: new Date().toISOString(), last_seen_snapshot: snapshot };
    if (!saveState(window.localStorage, { entries: [...current, entry], keywords })) return say("Could not save: browser storage is blocked or full.");
    paint(true);
    say(`${id} added to your watchlist (stored only in this browser).`);
  });
}

// ---- "Watch this keyword" on the search page ------------------------------------------------------
async function initKeywordButton(btn) {
  const keyword = btn.dataset.keyword || "";
  const state = loadState(window.localStorage);
  if (state.unavailable) return; // the button stays hidden: storage is blocked
  if (state.upgradeFailed) say(UPGRADE_FAILED);
  const paint = (on) => {
    btn.setAttribute("aria-pressed", String(on));
    btn.textContent = on ? "★ Watching this keyword" : "☆ Watch this keyword";
  };
  paint(state.keywords.some((k) => k.keyword === keyword));
  btn.hidden = false;
  btn.addEventListener("click", async () => {
    const current = loadState(window.localStorage);
    if (current.keywords.some((k) => k.keyword === keyword)) {
      saveState(window.localStorage, { entries: current.entries, keywords: current.keywords.filter((k) => k.keyword !== keyword) });
      paint(false);
      return say(`"${keyword}" removed from your watchlist.`);
    }
    let summary = null; // stored results become the baseline, so only later matches are flagged
    try {
      summary = (await fetchKeywordSummaries([keyword])).get(keyword) ?? null;
    } catch {
      /* the baseline is taken on the first visit to the watchlist page instead */
    }
    const added = addKeyword(current.keywords, keyword, summary);
    if (added.error) return say(added.error);
    if (!saveState(window.localStorage, { entries: current.entries, keywords: added.keywords })) return say("Could not save: browser storage is blocked or full.");
    paint(true);
    say(`"${keyword}" added to your watchlist (stored only in this browser).`);
  });
}

// ---- the watchlist page ---------------------------------------------------------------------------
function cell(tr, text) {
  const td = document.createElement("td");
  td.textContent = text;
  tr.append(td);
  return td;
}

// `what` names the row ("CVE-2021-44228"), so a screen reader hears "Remove CVE-2021-44228", not
// just "Remove" repeated down the table.
function button(label, onClick, what) {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = label;
  b.setAttribute("aria-label", `${label} ${what}`);
  b.addEventListener("click", onClick);
  return b;
}

// A re-render replaces the buttons, which would drop keyboard focus to the page start. Put it on the
// same row's first button, or the row that took its place, or the status line when nothing is left.
function refocus(tbody, index) {
  const row = tbody.rows[Math.min(index, tbody.rows.length - 1)];
  const target = row ? row.querySelector("button") : $("watch-status");
  if (target && target.id === "watch-status") target.tabIndex = -1;
  if (target) target.focus();
}

function describe(summary) {
  if (!summary || !summary.cached) return ["Not stored on this site yet", "", "", "", ""];
  const kev = summary.kev === null ? "Unknown" : summary.kev ? `Listed${summary.kev_date_added ? ` (${summary.kev_date_added})` : ""}` : "Not listed";
  const epss = typeof summary.epss === "number" ? `${(summary.epss * 100).toFixed(1)}%` : "n/a";
  return [state(summary), kev, epss, String(summary.remediation_count), summary.eol ? "Yes" : "No"];
}

function state(summary) {
  return summary.state === "rejected" ? "Rejected" : summary.last_modified_at ? `Modified ${summary.last_modified_at.slice(0, 10)}` : "Cached";
}

async function initPage(root) {
  const loaded = loadState(window.localStorage);
  const table = $("watch-rows");
  const kwTable = $("watch-kw-rows");
  if (loaded.unavailable) return say("Your browser is blocking local storage, so the watchlist is unavailable.");
  if (loaded.damaged) say("The stored watchlist could not be read and was ignored. Import a backup to restore it.");
  if (loaded.upgradeFailed) say(UPGRADE_FAILED);
  let entries = loaded.entries;
  let keywords = loaded.keywords;
  let summaries = new Map();
  let kwSummaries = new Map();
  let threshold = 0.1;

  const save = () => saveState(window.localStorage, { entries, keywords }) || say("Could not save: browser storage is blocked or full.");
  const newIdsOf = (k) => newKeywordIds(k, kwSummaries.get(k.keyword));

  function render() {
    table.replaceChildren();
    $("watch-empty").hidden = entries.length > 0;
    $("watch-table").hidden = entries.length === 0;
    $("watch-seen-all").hidden = entries.length === 0 && keywords.length === 0;
    renderKeywords();
    for (const e of entries) {
      const s = summaries.get(e.cve_id);
      const changes = detectChanges(e.last_seen_snapshot, s, threshold);
      const tr = document.createElement("tr");
      if (changes.length) tr.className = "changed";
      const idCell = document.createElement("th");
      idCell.scope = "row";
      const a = document.createElement("a");
      a.href = `/cve/${e.cve_id}`;
      a.textContent = e.cve_id;
      idCell.append(a);
      tr.append(idCell);
      for (const t of describe(s)) cell(tr, t);
      const changeCell = cell(tr, "");
      if (changes.length) {
        const tag = document.createElement("span");
        tag.className = "tag";
        tag.textContent = "Changed";
        const ul = document.createElement("ul");
        for (const c of changes) {
          const li = document.createElement("li");
          li.textContent = c.text;
          ul.append(li);
        }
        changeCell.append(tag, ul);
      } else {
        changeCell.textContent = e.last_seen_snapshot ? "No changes" : "Baseline pending";
      }
      const actions = document.createElement("td");
      actions.append(
        button("Mark seen", () => {
          const at = entries.indexOf(e);
          e.last_seen_snapshot = snapshotOf(summaries.get(e.cve_id)) ?? e.last_seen_snapshot;
          save();
          render();
          say(`${e.cve_id} marked as seen.`);
          refocus(table, at);
        }, e.cve_id),
        button("Remove", () => {
          const at = entries.indexOf(e);
          entries = entries.filter((x) => x !== e);
          save();
          render();
          say(`${e.cve_id} removed.`);
          refocus(table, at);
        }, e.cve_id),
      );
      tr.append(actions);
      table.append(tr);
    }
  }

  // The shared index state, shown above the keyword table: partial while building, out of date when stale.
  function renderIndexNotice() {
    const box = $("watch-kw-index");
    const idx = [...kwSummaries.values()][0]?.index;
    let msg = "";
    if (idx && (idx.state === "building" || idx.state === "never")) {
      const of = idx.total_results ? ` (${idx.records_held.toLocaleString("en-AU")} of ${idx.total_results.toLocaleString("en-AU")} records)` : "";
      msg = `Search index still building${of}. Changes will show when it completes.`;
    } else if (idx && idx.stale) {
      msg = "Search index has not been updated for more than 24 hours: updates have been failing, so new matches may be missing.";
    }
    box.textContent = msg;
    box.hidden = !msg;
  }

  function renderKeywords() {
    kwTable.replaceChildren();
    $("watch-kw-empty").hidden = keywords.length > 0;
    $("watch-kw-table").hidden = keywords.length === 0;
    for (const k of keywords) {
      const s = kwSummaries.get(k.keyword);
      const fresh = newIdsOf(k);
      const tr = document.createElement("tr");
      if (fresh.length) tr.className = "changed";
      const head = document.createElement("th");
      head.scope = "row";
      const a = document.createElement("a");
      a.href = `/search?q=${encodeURIComponent(k.keyword)}`;
      a.textContent = k.keyword;
      head.append(a);
      tr.append(head);
      cell(tr, !s || !s.cached ? "Index empty" : s.index && !indexReady(s) ? `${s.cve_ids.length} so far` : String(s.cve_ids.length));
      const news = cell(tr, "");
      if (fresh.length) {
        const tag = document.createElement("span");
        tag.className = "tag";
        tag.textContent = `${fresh.length} new`;
        const ul = document.createElement("ul");
        for (const id of fresh.slice(0, NEW_SHOWN)) {
          const li = document.createElement("li");
          const link = document.createElement("a");
          link.href = `/cve/${id}`;
          link.textContent = id;
          li.append(link);
          ul.append(li);
        }
        if (fresh.length > NEW_SHOWN) {
          const li = document.createElement("li");
          li.textContent = `and ${fresh.length - NEW_SHOWN} more`;
          ul.append(li);
        }
        news.append(tag, ul);
      } else {
        news.textContent = k.index_baseline_at ? "No new matches" : "Waiting for the search index";
      }
      const actions = document.createElement("td");
      actions.append(
        button("Mark seen", () => {
          const at = keywords.indexOf(k);
          keywords = keywords.map((x) => (x === k ? markKeywordSeen(x, kwSummaries.get(x.keyword)) : x));
          save();
          render();
          say(`"${k.keyword}" marked as seen.`);
          refocus(kwTable, at);
        }, `keyword ${k.keyword}`),
        button("Remove", () => {
          const at = keywords.indexOf(k);
          keywords = keywords.filter((x) => x !== k);
          save();
          render();
          say(`"${k.keyword}" removed.`);
          refocus(kwTable, at);
        }, `keyword ${k.keyword}`),
      );
      tr.append(actions);
      kwTable.append(tr);
    }
  }

  async function refreshSummaries(ids) {
    const r = await fetchSummaries(ids);
    threshold = r.threshold;
    for (const [id, s] of r.summaries) summaries.set(id, s);
  }

  render();
  $("watch-seen-all").addEventListener("click", () => {
    for (const e of entries) e.last_seen_snapshot = snapshotOf(summaries.get(e.cve_id)) ?? e.last_seen_snapshot;
    keywords = keywords.map((k) => markKeywordSeen(k, kwSummaries.get(k.keyword)));
    save();
    render();
    say("All entries marked as seen.");
  });
  $("watch-export").addEventListener("click", () => {
    const blob = new Blob([serialise(entries, keywords)], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "secbrief-watchlist.json";
    link.click();
    URL.revokeObjectURL(link.href);
    say(`Exported ${entries.length} entries and ${keywords.length} keywords.`);
  });
  $("watch-import").addEventListener("change", async (ev) => {
    const file = ev.target.files[0];
    ev.target.value = "";
    if (!file) return;
    if (file.size > 1024 * 1024) return say("Import failed: the file is too large.");
    const parsed = parseImport(await file.text());
    if (parsed.error) return say(`Import failed: ${parsed.error}`);
    const merged = mergeEntries(entries, parsed.entries);
    if (merged.error) return say(`Import failed: ${merged.error}`);
    const mergedKw = mergeKeywords(keywords, parsed.keywords);
    if (mergedKw.error) return say(`Import failed: ${mergedKw.error}`);
    const added = merged.entries.length - entries.length;
    const addedKw = mergedKw.keywords.length - keywords.length;
    entries = merged.entries;
    keywords = mergedKw.keywords;
    save();
    say(`Imported ${parsed.entries.length} entries (${added} new) and ${parsed.keywords.length} keywords (${addedKw} new).`);
    await load();
  });

  $("watch-kw-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const input = $("watch-kw-input");
    let summary = null;
    const checked = addKeyword(keywords, input.value, null);
    if (checked.error) return say(checked.error);
    try {
      summary = (await fetchKeywordSummaries([checked.keyword.keyword])).get(checked.keyword.keyword) ?? null;
    } catch {
      /* the baseline is taken once results are stored */
    }
    const added = addKeyword(keywords, input.value, summary);
    keywords = added.keywords;
    input.value = "";
    save();
    say(`"${added.keyword.keyword}" added.`);
    await load();
  });

  // CVE part of a visit: summaries, a few refreshes, baselines for entries without one.
  async function loadCves() {
    if (!entries.length) return;
    await refreshSummaries(entries.map((e) => e.cve_id));
    // Stored records past their cache time are refreshed through the normal API, a few per visit.
    const stale = entries.filter((e) => summaries.get(e.cve_id)?.refresh_due).slice(0, MAX_REFRESH);
    for (const e of stale) {
      say(`Refreshing ${e.cve_id}…`);
      try {
        await fetchJson(`/api/v1/cve/${e.cve_id}`);
      } catch {
        break; // rate limited or the source is down: show what we have
      }
    }
    if (stale.length) await refreshSummaries(stale.map((e) => e.cve_id));
    let baselined = false;
    for (const e of entries) {
      if (!e.last_seen_snapshot) {
        const snap = snapshotOf(summaries.get(e.cve_id));
        if (snap) {
          e.last_seen_snapshot = snap;
          baselined = true;
        }
      }
    }
    if (baselined) save();
  }

  // Keyword part of a visit: matches in the local index (no refresh calls), baselines once it is complete.
  async function loadKeywords() {
    if (!keywords.length) return;
    kwSummaries = await fetchKeywordSummaries(keywords.map((k) => k.keyword));
    renderIndexNotice();
    const next = keywords.map((k) => baselineKeyword(k, kwSummaries.get(k.keyword)));
    if (next.some((k, i) => k !== keywords[i])) {
      keywords = next;
      save();
    }
  }

  async function load() {
    if (!entries.length && !keywords.length) return render();
    say("Checking for changes…");
    let failed = false;
    try {
      await loadCves();
    } catch {
      failed = true;
    }
    try {
      await loadKeywords();
    } catch {
      failed = true;
    }
    render();
    if (failed) return say("Could not check for changes right now. Showing your saved list.");
    const n =
      entries.filter((e) => detectChanges(e.last_seen_snapshot, summaries.get(e.cve_id), threshold).length).length +
      keywords.filter((k) => newIdsOf(k).length).length;
    say(n ? `${n} of ${entries.length + keywords.length} items changed since you last looked.` : "No changes since you last looked.");
  }
  await load();
}

const star = $("watch-toggle");
if (star) initStar(star);
const kwButton = $("watch-keyword");
if (kwButton) initKeywordButton(kwButton);
const page = $("watch-page");
if (page) initPage(page);
