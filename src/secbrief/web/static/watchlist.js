// Watchlist UI: the star on CVE pages and the /watchlist page. All data stays in this browser.
// Text is always set with textContent (never parsed as markup), and there are no inline handlers.
import {
  CHUNK, MAX_ENTRIES, chunk, detectChanges, loadEntries, mergeEntries, normaliseId, parseImport,
  saveEntries, serialise, snapshotOf,
} from "/static/watchlist-core.js";

const MAX_REFRESH = 3; // stale cached records refreshed per visit to the watchlist page
const $ = (id) => document.getElementById(id);

function say(text) {
  const el = $("watch-status");
  if (el) el.textContent = text;
}

async function fetchJson(url) {
  const resp = await fetch(url, { headers: { Accept: "application/json" } });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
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
  const state = loadEntries(window.localStorage);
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
    const current = loadEntries(window.localStorage).entries;
    if (current.some((e) => e.cve_id === id)) {
      saveEntries(window.localStorage, current.filter((e) => e.cve_id !== id));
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
    if (!saveEntries(window.localStorage, [...current, entry])) return say("Could not save: browser storage is blocked or full.");
    paint(true);
    say(`${id} added to your watchlist (stored only in this browser).`);
  });
}

// ---- the watchlist page ---------------------------------------------------------------------------
function cell(tr, text) {
  const td = document.createElement("td");
  td.textContent = text;
  tr.append(td);
  return td;
}

function button(label, onClick) {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = label;
  b.addEventListener("click", onClick);
  return b;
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
  const loaded = loadEntries(window.localStorage);
  const table = $("watch-rows");
  if (loaded.unavailable) return say("Your browser is blocking local storage, so the watchlist is unavailable.");
  if (loaded.damaged) say("The stored watchlist could not be read and was ignored. Import a backup to restore it.");
  let entries = loaded.entries;
  let summaries = new Map();
  let threshold = 0.1;

  const save = () => saveEntries(window.localStorage, entries) || say("Could not save: browser storage is blocked or full.");

  function render() {
    table.replaceChildren();
    $("watch-empty").hidden = entries.length > 0;
    $("watch-table").hidden = entries.length === 0;
    $("watch-seen-all").hidden = entries.length === 0;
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
          e.last_seen_snapshot = snapshotOf(summaries.get(e.cve_id)) ?? e.last_seen_snapshot;
          save();
          render();
          say(`${e.cve_id} marked as seen.`);
        }),
        button("Remove", () => {
          entries = entries.filter((x) => x !== e);
          save();
          render();
          say(`${e.cve_id} removed.`);
        }),
      );
      tr.append(actions);
      table.append(tr);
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
    save();
    render();
    say("All entries marked as seen.");
  });
  $("watch-export").addEventListener("click", () => {
    const blob = new Blob([serialise(entries)], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "secbrief-watchlist.json";
    link.click();
    URL.revokeObjectURL(link.href);
    say(`Exported ${entries.length} entries.`);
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
    const added = merged.entries.length - entries.length;
    entries = merged.entries;
    save();
    say(`Imported ${parsed.entries.length} entries (${added} new).`);
    await load();
  });

  async function load() {
    if (!entries.length) return render();
    say("Checking for changes…");
    try {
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
      render();
      const n = entries.filter((e) => detectChanges(e.last_seen_snapshot, summaries.get(e.cve_id), threshold).length).length;
      say(n ? `${n} of ${entries.length} entries changed since you last looked.` : "No changes since you last looked.");
    } catch {
      render();
      say("Could not check for changes right now. Showing your saved list.");
    }
  }
  await load();
}

const star = $("watch-toggle");
if (star) initStar(star);
const page = $("watch-page");
if (page) initPage(page);
