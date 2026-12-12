# SecBrief — Design-v2.md

## 1. Document Metadata

| Field | Value |
|---|---|
| Project | SecBrief |
| Repository | https://github.com/BBultitude/SecBrief (default branch `master`) |
| Document path | `Docs/Design-v2.md` |
| Version | v2 |
| Status | Approved — Locked (2026-12-12). Changes require Design-v3.md. |
| Date created | 2026-12-12 |
| Author | Claude (Architect role) |
| Reviewed by | Bryan Bultitude |
| Supersedes | `Docs/Design-v1.md` (Approved — Locked 2026-12-12; retained as a historical reference) |
| Licence | MIT |
| Inputs | `Docs/Pending-Design-Changes.md` (45 items, 2026-12-12), `Docs/Improvements.md` Implementation Notes and section 7 snapshot |
| Related documents | `Docs/Handoff.md`, `/CLAUDE.md` (user-supplied), `Docs/Improvements.md` |

**Reading note.** Design-v2 is a complete, standalone architecture. It ratifies the as-built system (TASK-001 to TASK-019) and adds product/keyword search with keyword watching, the dashboard KEV panel, platform-section presentation rules and two replacement news feeds. Pending-change item numbers are cited as `[PDC-n]`. Release `v1.0.0` implements this document.

---

## 2. Executive Summary

SecBrief is a self-hosted, single-container web application that gives infrastructure engineers two things in one place:

1. **CVE remediation lookup** — an aggregated, source-cited view of severity, exploitation status, affected platforms and **vendor-published** remediation for Windows and six Linux families. No content is generated or inferred; where a vendor has published nothing, the page says so.
2. **Security news** — a consolidated, de-duplicated headline view from trusted RSS feeds with an Australian focus and PKI coverage, plus an **Exploited / Now Critical** view driven by CISA KEV and FIRST EPSS.

The system is open source (MIT), contains no LLM, has no user accounts, sets no cookies, holds no personal data server-side, and connects to no private infrastructure. It runs on a Raspberry Pi (arm64) or any x86-64 Docker host.

**What v2 changes.** v1's architecture held. The build exposed gaps the v1 data model and access patterns could not express (per-source CVE status, CVE-level vendor text, bulk mirrors of distro trackers), upstream behaviour that required different timeouts, budgets and access patterns, and one user need v1 did not meet: finding CVEs for a **product or vendor** (for example Meraki, Nutanix) that no stored record mentions. v2 records the as-built architecture and adds a bounded, cached NVD keyword search with browser-local keyword watching.

---

## 3. Architectural Deltas (What Changed)

### 3.1 Ratified as-built changes

| # | Delta | Rationale | Impact | Risks | Ref |
|---|---|---|---|---|---|
| D-01 | Additive tables `cve_source`, `cve_cwe`, `cve_advisory` (incl. kind `statement`), `affected_vendor_product`; column `cve_source.attempted_at` | v1 §8 could not hold per-source retrieval status, CWE ids, CVE-level vendor text or raw vendor product names | §8; migrations 0002, 0003, 0005, 0007 | None new; v1 tables unaltered | PDC-1, 9, 22, 31 |
| D-02 | Bulk distro data held in **mirror tables** without a foreign key to `cve` (`debian_tracker`, `alpine_secfixes`, `amazon_alas`); a lookup copies a CVE's rows into `affected_platform`/`remediation` | Trackers cover ~88k CVEs that are not cached; v1 tables require a `cve` row | §6.4, §7.1, §8; migrations 0004, 0006 | Mirror and platform tables can differ until the next lookup of that CVE (bounded by CVE TTL) | PDC-12, 25 |
| D-03 | Chunked bulk commits (25,000 rows, 0.1 s pause) after a read-only validation pass, for EPSS and Debian | One transaction held the SQLite write lock ~9 s and failed concurrent lookups | §7.2, §10 | Loads are not atomic; readers may briefly see mixed days. Accepted: idempotent re-run | PDC-2, 13 |
| D-04 | Photon OS read **per CVE** (OpenVEX, ~2 KB) instead of daily bulk (14–41 MB) | Same data, a fraction of the transfer and memory | §6.4, §7.1 | One more per-CVE upstream call | PDC-24 |
| D-05 | Lookup order: CVE.org first, then all other per-CVE sources concurrently within the remainder of the 15 s deadline | CVE.org decides 404 and protects the NVD budget from nonexistent ids | §6.3, §7.1 | CVE.org latency is on the critical path | PDC-47 |
| D-06 | Per-source budgets and timeouts as built (self-imposed where providers publish none); SUSE timeout 14 s | Providers publish no limits; SUSE answers in 4–27 s | §6.2, §4.2, §10 | Ubuntu/SUSE often appear only on a second visit | PDC-11, 14, 26, 40 |
| D-07 | Platform scope rules: base RHEL only (rebuilds carry no status); SLES and openSUSE Leap only (LTSS as own row); Alpine `edge` and Tumbleweed excluded; Alpine/Amazon fixes-only semantics; Windows client edition rule | Readable pages; no false lifecycle or status claims | §6.4, FR-04 | Users on excluded streams see a page note, not data | PDC-10, 15, 23, 27 |
| D-08 | Lifecycle overrides are gap fillers; "security support end" = endoflife.date `eolFrom`; EOL derived at read time | Removes ambiguity; dates take effect between syncs | §6.4, FR-04 | ESM/LTSS extended support not reflected (stated on page) | PDC-3, 43 |
| D-09 | News roundup rule: items citing more than three CVE ids do not group by CVE; `/news` lists one row per group; filters match any group member | Live data chained unrelated stories through KEV roundups | §6.5, §12.1 | Roundups may miss a genuine CVE grouping (title similarity still applies) | PDC-17, 21 |
| D-10 | Search behaviour fixed (quoted FTS tokens, AND, ≤ 200 chars else HTTP 400, 25 CVEs / 10 news, stored id first) | v1 described search loosely | FR-06, §12.1 | None | PDC-41 |
| D-11 | Watchlist freshness: watchlist page refreshes up to 3 stale records per visit via `/api/v1/cve/{id}`; summary response gains `refresh_due`, `epss_threshold`; change list includes last-modified | v1 did not say how watched records stay fresh | §6.9, FR-11 | Uses visitor's uncached-lookup allowance | PDC-29, 30 |
| D-12 | Status definitions (ok / degraded / failing / stale / never / disabled); status page reads stored records only | v1 named no states | FR-13 | None | PDC-32 |
| D-13 | KEV prefetch limited to CVEs added within the KEV window, max 50 per sync; overdue jobs staggered 30 s at start-up | First sync reports the whole catalogue as new | §6.7, §7.3 | Older KEV entries are fetched only on demand | PDC-46 |
| D-14 | Configuration-file rules: `/data` files replace shipped files entirely; invalid file stops start-up; feeds change needs a restart; overrides apply at next lifecycle sync | Outbound allow-list is built at start | §6.5, §13 | Operator must restart after editing feeds | PDC-35 |
| D-15 | Privacy statement corrected: the application does not log client IPs (access logging off); per-IP limiter state is in memory only | v1 said IPs are logged for rate limiting; build logs none | §9 | None — stronger than v1 | PDC-44 |
| D-16 | About page lists providers with links to each provider's own terms; no licence wording is paraphrased | Unverifiable wording is not written | FR-14, Appendix A | None | PDC-39 |
| D-17 | Amazon Linux XML parsed with standard-library `iterparse` behind size, decompression, host and checksum controls; `defusedxml` not added | No runtime dependency added; controls bound the input | §9, §11 | Origin compromise is not caught by a same-origin checksum; size caps are the main control | PDC-37 |
| D-18 | Operations as built: `SECBRIEF_HOST`; Compose passes every operator setting as `${VAR:-}`; restore-as-app-user procedure; CI 3.12/3.13 matrix; Trivy pinned container with `--ignore-unfixed`; repo paths `config/`, `Docs/` | Recorded facts | §10, §13 | None | PDC-5, 6, 7, 19, 34, 36 |
| D-19 | Exploited view as built: EPSS movers = **rise** ≥ threshold against a snapshot ≥ 7 days older; "older CVE, newly exploited" ages cached CVEs only | Not stated in v1 | FR-07, §7.3 | Movers absent for the first ~7 days (page says so) | Improvements TASK-008 notes |
| D-20 | Red Hat extended streams (EUS/AUS/E4S/TUS/SAP) remain omitted with a page note | 30+ rows per CVE; lifecycle model is per major | §6.4 | As D-07 | PDC-23 |

### 3.2 New in v2 (to be built)

| # | Delta | Rationale | Impact | Risks | Task |
|---|---|---|---|---|---|
| N-01 | **Product/keyword search** via NVD `keywordSearch`, cached (6 h TTL), labelled as keyword matches, loaded progressively on `/search` | Products not mentioned by any stored record return nothing today | FR-06, FR-15, §6.10, §7.5, §8, §9, §12 | NVD quota exhaustion; noisy matches; slow cold queries | TASK-022 |
| N-02 | **Keyword watching** in the browser-local watchlist; new storage key `secbrief.watchlist.v2` with one-way migration from v1 | Track products, not only CVE ids | FR-11, §6.9, §12.2 | Migration must not lose v1 data | TASK-022 |
| N-03 | Dashboard **latest KEV additions** panel | Promised by v1 §12.1, never tasked | §12.1 | None | TASK-024 |
| N-04 | **Platform-section presentation**: group by family, appliance note once per family, friendly release names, neutral line for `not_affected` EOL platforms | ~65 rows on a CVE covered by every family; raw names such as `2008-r2-sp1` | FR-04, FR-05, §6.11 | Mapping errors in display names | TASK-025 |
| N-05 | Replacement seed feeds: MSRC Security Update Guide RSS and CSO Online (global) | Two v1 seeds no longer exist | §6.6 | Feed failing validation | TASK-026 |

### 3.3 Considered and declined

| Item | Decision | Reason |
|---|---|---|
| Admin page for editing `feeds.yaml` / `lifecycle-overrides.yaml` (PDC-8) | Declined for v2 | Would add authentication, cookies and an administrative surface to a public, read-only, accountless application. File editing (documented, tested) remains the method. |
| CPE-based product matching | Deferred beyond v2 | Requires resolving products through the NVD CPE dictionary; keyword search meets the immediate need. |
| `defusedxml` runtime dependency (PDC-37) | Not added | See D-17. |

---

## 4. System Overview (Updated)

### 4.1 Purpose
Reduce the research time needed to act on CVE remediation requests by presenting authoritative, vendor-sourced remediation in one view; keep the operator current on security news and newly exploited vulnerabilities; and let engineers find and watch CVEs for the products they run.

### 4.2 Target users
- Primary: infrastructure/system engineers managing Windows and Linux estates.
- Secondary: anyone self-hosting a fork.

### 4.3 In scope (v2)
- CVE lookup and detail page.
- Search over stored CVEs and news (full-text), **plus product/keyword search over NVD** (cached, labelled as keyword matches).
- Remediation aggregation: Windows (MSRC) and Linux families: Debian (incl. Ubuntu, Raspberry Pi OS), Red Hat (incl. rebuild pointers), SUSE, Photon OS, Alpine, Amazon Linux.
- End-of-life detection and upgrade advisory; appliance-base advisory notes.
- Exploited / Now Critical view (KEV + EPSS); dashboard KEV panel.
- RSS news aggregation with de-duplication, "Updated" tagging and cross-source grouping.
- Browser-local watchlist of CVE ids **and keywords**, with JSON export/import.
- Source status page and attribution.

### 4.4 Out of scope (v2)
- Any LLM or AI-generated content.
- Linking to, scanning or inventorying any user infrastructure.
- User accounts, authentication, cookies, server-side personal data, **administrative UI**.
- Ticket/report export.
- macOS, network-device and application-level remediation beyond what MSRC/distro sources publish. Keyword search may **list** CVEs for such products (for example Meraki); it does not add remediation for them. The CVE page shows vendor references only.
- CPE-dictionary product matching; Red Hat extended/layered streams; SUSE products other than SLES and openSUSE Leap; Alpine `edge`; openSUSE Tumbleweed.
- Non-English sources; New Zealand-specific sources.

---

## 5. Requirements Summary

### 5.1 Functional requirements

| ID | Requirement | Inputs → Outputs | Change from v1 |
|---|---|---|---|
| FR-01 | CVE lookup by ID | `CVE-YYYY-NNNN+` (case-insensitive, trimmed) → `/cve/{ID}`; invalid → 400 with guidance; not in CVE List → 404 | Unchanged |
| FR-02 | CVE detail page | Canonical record, CVSS (NVD and CNA), CWE, KEV, EPSS, affected platforms with raw vendor product names, remediation per platform, CVE-level vendor mitigations/workarounds/FAQ/statements, references; per-section source and retrieval time | Adds CWE, CVE-level vendor text, raw product names |
| FR-03 | No-remediation state | "No vendor remediation published (as of <timestamp>)"; Alpine/Amazon: absence means "no entry", not "not affected" | Fixes-only semantics added |
| FR-04 | EOL advisory | Platform past its security support end (endoflife.date `eolFrom`, or override) → upgrade banner with lifecycle source link; platform with status `not_affected` → neutral line "Security support ended <date>; this CVE does not affect it" | `not_affected` rule; date semantics (§6.4) |
| FR-05 | Appliance advisory | Shown **once per platform family** in the platforms section | Was per row |
| FR-06 | Stored search | Free text → stored CVEs (id, description, affected product names) and news (headline, description); words ANDed; best 25 CVEs (with total) and best 10 news (with link to all); a stored CVE id ranks first; no highlighting | Behaviour specified |
| FR-07 | Exploited / Now Critical | (a) KEV additions in `KEV_WINDOW_DAYS`; (b) older CVE newly exploited (published > 365 days before KEV date; cached CVEs only, page says so); (c) EPSS rise ≥ threshold vs snapshot ≥ 7 days older | Clarified |
| FR-08 | News feed | As v1 | Unchanged |
| FR-09 | News filtering | Region, category, source, text; filters match any member of a group; one row per group | Group interaction specified |
| FR-10 | News de-duplication | As v1 | Unchanged |
| FR-11 | Watchlist | Star/unstar CVE; add keyword; watchlist page highlights since last seen: KEV newly listed, EPSS move ≥ threshold (either direction), more remediations, a platform now EOL, a different last-modified time; **new CVE ids matching a watched keyword** | Adds last-modified and keywords |
| FR-12 | Watchlist export/import | JSON, client-side; accepts v1 and v2 files; ≤ 500 CVE entries, ≤ 20 keywords | Adds keywords |
| FR-13 | Source status page | Per source, dataset and feed: status (ok / degraded / failing / stale / never / disabled), last success, last attempt, last error | States defined |
| FR-14 | Attribution | Footer and `/about`: each provider, its use, and a link to its own terms or home page; NVD notice; CVE trademark; disclaimer | Links, not licence wording |
| FR-15 | Product/keyword search | Keyword (§6.10 rules) → CVEs from NVD keyword search, labelled "keyword matches — may include unrelated results", each linking to its CVE page; cached; stale with notice when NVD fails | **New** |
| FR-16 | Dashboard | Lookup box, latest 10 KEV additions (CVE id, vendor/product, date added, link), top news; honest message when KEV is unsynced | KEV panel built |

### 5.2 Non-functional requirements

| Area | Requirement | Change |
|---|---|---|
| Platform | linux/arm64 (Pi 4/5, 64-bit OS) and linux/amd64 | Unchanged |
| Resource budget | Steady-state memory ≤ 512 MB; idle CPU < 5% on Pi 4 | Unchanged; x86 measurements in §11.3; Pi verification P-04 |
| Performance | Cached CVE page ≤ 500 ms server time. Uncached CVE page bounded by a 15 s deadline; per-source timeout 10 s (SUSE 14 s). Sources that miss the deadline show "busy/unavailable" and load on a later visit — expected for Ubuntu and SUSE when cold | Restated |
| Keyword search | Cached keyword ≤ 500 ms server time; uncached bounded by the 15 s deadline; NVD section loads progressively | New |
| Availability | Best-effort single node; stale-while-error | Unchanged |
| Retention | News 360 days; CVE cache indefinite (TTL 24 h); keyword cache pruned after 30 days unused, ≤ 5,000 keywords | Keyword retention added |
| Accuracy | Remediation verbatim or structured vendor data only. Bulk loads may briefly show mixed days during a load (D-03) | Trade-off recorded |
| Security, observability, maintainability | Per §9, §10 | — |
| Accessibility | Server-rendered HTML usable without JavaScript except the watchlist and star; WCAG 2.1 AA (verified in TASK-021) | AA target stated |

---

## 6. Architecture Diagram (Textual)

```
                 ┌──────────────────────────────────────────────────────────┐
  Browser ─TLS──▶│ Edge (operator-provided; reference: Cloudflare)          │
  (localStorage: └───────────────────────────┬──────────────────────────────┘
   watchlist v2)                             │ Cloudflare Tunnel (outbound-only)
                 ┌───────────────────────────▼──────────────────────────────┐
                 │ cloudflared (operator-managed, outside SecBrief)          │
                 └───────────────────────────┬──────────────────────────────┘
                                             │ HTTP :8080 (loopback / private network)
┌────────────────────────────────────────────▼─────────────────────────────────────────┐
│ SecBrief container (single process, uid 10001, read-only root FS, caps dropped)      │
│                                                                                      │
│  ┌──────────────┐   ┌──────────────────┐   ┌────────────────────────────────────┐    │
│  │ Web layer    │──▶│ Rate limiter     │──▶│ Lookup service                     │    │
│  │ HTML + JSON  │   │ per-IP (memory,  │   │ CVE.org first → concurrent fan-out │    │
│  │ HTMX sections│   │ ≤10k clients) +  │   │ → normalise → store; coalescing    │    │
│  └──┬───────┬───┘   │ global budgets   │   └───────────────┬────────────────────┘    │
│     │       │       └────────┬─────────┘                   │                         │
│     │       └───────────────▶│ Keyword search service (NEW)│                         │
│     │                        │ cache → NVD keywordSearch ──┤                         │
│     │                        └─────────────────────────────┤                         │
│     │            ┌─────────────────────────────────────────▼──────────────────────┐  │
│     │            │ Connectors (allow-listed HTTPS only)                           │  │
│     │            │ Per-CVE: CVE.org · NVD · MSRC · Ubuntu · Red Hat · SUSE ·       │  │
│     │            │          Photon · EPSS fallback                                 │  │
│     │            │ Bulk:    KEV · EPSS · endoflife · Debian · Alpine · Amazon      │  │
│     │            └─────────────────────────────────────────┬──────────────────────┘  │
│  ┌──▼────────────────────────────────────────────────────────▼────────────────────┐  │
│  │ Storage: SQLite (WAL) + FTS5 — /data/secbrief.db                               │  │
│  │ cache tables · mirror tables (no FK) · keyword cache (NEW) · news · sync_run   │  │
│  └──▲─────────────────────────────────────────────────────▲───────────────────────┘  │
│  ┌──┴───────────────┐                          ┌──────────┴───────────────┐          │
│  │ Scheduler        │── bulk syncs, prunes ───▶│ News ingester (RSS)      │          │
│  │ (11 jobs)        │── KEV prefetch (≤50) ───▶│ dedupe · update · group  │          │
│  └──────────────────┘                          └──────────────────────────┘          │
└──────────────────────────────────────────────────────────────────────────────────────┘
   Volume: /data (database, optional feeds.yaml and lifecycle-overrides.yaml)
```

---

## 7. Components (Updated)

### 7.1 Web layer
- **Purpose:** Server-rendered HTML and a read-only JSON API.
- **Responsibilities:** Routing, validation (invalid input → 400 naming the parameter, never echoing the value), templates, security headers, vendored static assets.
- **Inputs/outputs:** HTTP → HTML/JSON.
- **Dependencies:** Rate limiter, lookup service, keyword search service, storage.
- **Logic:** Slow sections load through HTMX section endpoints; each has a `?wait=1` server-rendered path for visitors without JavaScript. Section endpoints never query upstream for a CVE that is not already stored.
- **Changes from v1:** Section endpoints; keyword search section; dashboard KEV panel; family-grouped platforms section (§7.11).

### 7.2 Rate limiter
- **Purpose:** Protect the host and upstream quotas.
- **Responsibilities:**
  - Per-client-IP: 60 requests/min (`RATE_LIMIT_PER_MIN`); 10 uncached lookups/min (`LOOKUP_MISS_LIMIT_PER_MIN`). An uncached keyword query counts as an uncached lookup. In memory, bounded to 10,000 tracked clients. `/healthz` and `/static/` exempt.
  - Global per-source budgets (in memory, single worker):

| Source | Budget | Basis |
|---|---|---|
| NVD | 5 / 30 s without key; 50 / 30 s with key | Published by NVD; shared by CVE lookups and keyword queries |
| NVD keyword queries | additionally ≤ `KEYWORD_QUERIES_PER_HOUR` (default 60) | Self-imposed; keeps CVE lookups served when keyword traffic is high |
| MSRC | 60 / min (2 requests per uncached lookup) | Self-imposed (none published) |
| Ubuntu, Red Hat, SUSE, Photon | 30 / min each | Self-imposed |
| News feeds | 60 / min across all feeds | Self-imposed |
| CVE.org, EPSS fallback, bulk downloads | No budget (bulk: one request per dataset per day) | — |

- **Logic:** Empty budget → serve stored data (stale if necessary) with "Source busy — showing data from <time>".
- **Client IP derivation:** Socket peer by default. `CLIENT_IP_HEADER` honoured only when the peer is in `TRUSTED_PROXIES`; for multi-value headers the right-most entry that is not itself a trusted proxy is used; malformed values fall back to the peer. Uvicorn's own proxy-header handling is disabled.
- **Changes from v1:** Budgets recorded; keyword sub-budget added; client-IP and memory bounds recorded.

### 7.3 Lookup service
- **Purpose:** Produce a normalised CVE record.
- **Responsibilities:** Validate → per-source freshness (TTL 24 h each) → CVE.org first (decides 404) → remaining due sources concurrently within the remainder of a 15 s deadline → normalise → persist → copy the CVE's mirror rows (Debian, Alpine, Amazon) into `affected_platform`/`remediation` → render.
- **Logic:** A source that just failed is not retried for 5 minutes. Concurrent requests for one CVE share one upstream call. Partial success is normal; each section shows its own status.
- **Changes from v1:** CVE.org-first ordering, per-source freshness, failure back-off, coalescing, mirror copy.

### 7.4 Source connectors
Common interface: `fetch(cve_id)` (per-CVE) or `sync()` (bulk), returning records tagged with `source_id`, `source_url`, `retrieved_at`.

| Connector | Data | Access pattern | Notes |
|---|---|---|---|
| CVE.org (CVE Services API) | Canonical record, CNA CVSS, references, dates | Per-CVE, first | Decides 404 |
| NVD API 2.0 | NVD CVSS, CWE, CPE; **keyword search** | Per-CVE; per-keyword (§7.10) | Optional key |
| MSRC Security Update Guide API | Windows products/builds, KBs, mitigations, workarounds, FAQ, exploitability | Per-CVE (2 calls) | — |
| Debian Security Tracker | Per-release status/fixed version (bookworm, trixie, forky; sid excluded); Raspberry Pi OS rows copy the Debian base release | Bulk daily → `debian_tracker` | Debian 11 absent from tracker |
| Ubuntu Security | Per-release status, fixes, USNs | Per-CVE | Slow when cold |
| Red Hat Security Data API | RHEL base releases, errata, packages, mitigation, statement | Per-CVE | Base `RHEL N` only |
| SUSE CSAF VEX | SLES, openSUSE Leap, LTSS rows | Per-CVE, 14 s timeout, 10 MB cap | — |
| Photon OS OpenVEX (`packages.broadcom.com`) | Per-release status and fixes | **Per-CVE** | Changed from bulk |
| Alpine secdb | Fixed versions per branch (`edge` excluded) | Bulk daily → `alpine_secfixes` | Fixes only |
| Amazon Linux updateinfo | AL2/AL2023 ALAS, packages (`-debuginfo`/`-debugsource` dropped) | Bulk daily → `amazon_alas` | Checksum, size and host controls |
| CISA KEV | Catalogue | Bulk every 6 h | — |
| FIRST EPSS | Score and percentile | Bulk daily + per-CVE fallback | — |
| endoflife.date | Lifecycle dates | Bulk daily | — |

**Platform family mapping rules:**
- **Debian family:** Debian (tracker), Ubuntu (API), Raspberry Pi OS (copies of Debian base-release rows; note that Pi-specific packages may not be tracked). Codename tables map vendor codenames to endoflife.date release names.
- **Red Hat family:** Base `Red Hat Enterprise Linux N` only; extended/layered streams and layered products omitted with a page note. Rocky, AlmaLinux and Oracle Linux rows are generated for each RHEL major with findings, carry status `unknown`, show Red Hat's status as context only, and link to the distro's own errata.
- **SUSE:** SLES and openSUSE Leap only; LTSS is its own row with no lifecycle claim; other SUSE products and Tumbleweed omitted with a page note.
- **Alpine, Amazon Linux:** fixes only — a missing row means "no entry", not "not affected".
- **Windows:** all products MSRC lists. Client versions (named without edition) take lifecycle from the endoflife.date Enterprise/Education (`-e`) row first, then exact, then Home/Pro (`-w`); the page states which edition's date applies.

**Lifecycle rules:**
- "Security support end" is endoflife.date `eolFrom`: Debian = end of LTS; Ubuntu = end of standard support (Ubuntu Pro/ESM not counted); Windows client = the later Enterprise/Education date. SUSE LTSS rows make no lifecycle claim. The page states these bases.
- EOL is derived at read time from the stored date as well as the stored flag.
- `lifecycle-overrides.yaml` is a **gap filler**: an entry applies only when endoflife.date has no row for that product and release; endoflife.date wins once it publishes the release. Every entry requires a vendor source URL.

**Changes from v1:** Photon per-CVE; mirror tables; scope and lifecycle rules made explicit.

### 7.5 News ingester
- **Responsibilities:** As v1 (conditional polling every `NEWS_POLL_MINUTES`, plain-text sanitisation, ≤ 300-character descriptions, identity by GUID then canonical URL, update detection, CVE extraction, daily purge, per-feed health).
- **Grouping:** Items from different sources group when they share a CVE id or title similarity (Jaccard, words of 3+ characters) ≥ `NEWS_GROUP_SIMILARITY` within 72 hours; earliest item is primary; a bridging item merges groups. **Items citing more than three CVE ids are roundups and do not group by CVE** (title similarity still applies).
- **Safety:** https only; outbound allow-list = hosts of enabled feeds; redirects to unlisted hosts refused; per-feed caps 5 MB and 300 entries; future dates clamped; a non-feed response is a failure.
- **Configuration:** Shipped `config/feeds.yaml`; `/data/feeds.yaml` replaces it entirely; validated at start-up (invalid file stops the app); a feed removed from the file is disabled, never deleted. Editing the feed file requires a **restart** (allow-list built at start).
- **Changes from v1:** Roundup rule; safety controls; restart rule.

### 7.6 Seed news sources

| Source | Region | Category | Feed URL | State |
|---|---|---|---|---|
| ACSC Alerts | AU | Government advisory | `https://www.cyber.gov.au/rss/alerts` | Enabled |
| ACSC Advisories | AU | Government advisory | `https://www.cyber.gov.au/rss/advisories` | Enabled |
| ACSC News | AU | Government advisory | `https://www.cyber.gov.au/rss/news` | Enabled |
| iTnews Security | AU | News | iTnews RSS endpoint, `rss.ashx?type=Category&ID=32` | Enabled |
| Cyber Daily | AU | News | `https://www.cyberdaily.au/news?format=feed&type=rss` | Enabled |
| CISA Cybersecurity Advisories | Global | Government advisory | `https://www.cisa.gov/cybersecurity-advisories/all.xml` | Enabled |
| BleepingComputer | Global | News | `https://www.bleepingcomputer.com/feed/` | Enabled |
| The Hacker News | Global | News | `https://feeds.feedburner.com/TheHackersNews` | Enabled |
| Krebs on Security | Global | News | `https://krebsonsecurity.com/feed/` | Enabled |
| CA/Browser Forum | Global | PKI/Certificates | `https://cabforum.org/posts/feed/index.xml` | Enabled |
| Let's Encrypt | Global | PKI/Certificates | `https://letsencrypt.org/feed.xml` | Enabled |
| Feisty Duck Newsletter | Global | PKI/Certificates | `https://www.feistyduck.com/newsletter/feed` | Enabled |
| Mozilla Security Blog | Global | PKI/Certificates | `https://blog.mozilla.org/security/feed/` | Enabled |
| Google Online Security Blog | Global | PKI/Certificates | `https://feeds.feedburner.com/GoogleOnlineSecurityBlog` | Enabled |
| **MSRC Security Update Guide** (replaces MSRC Blog) | Global | Vendor | `https://api.msrc.microsoft.com/update-guide/rss` | New — TASK-026 |
| **CSO Online** (replaces CSO Online Australia) | Global | News | `https://www.csoonline.com/feed/` | New — TASK-026 |

**Rule for new feeds:** each is validated live during TASK-026; a feed that fails validation ships `enabled: false` with a comment and is reported to the user. The MSRC feed (~3 MB) is within the 5 MB cap.

### 7.7 Scheduler
- **Jobs (11):** `kev_sync` (6 h), then daily: `epss_sync`, `lifecycle_sync`, `debian_sync`, `alpine_sync`, `amazon_sync`, `epss_prune`, `news_purge`, `sync_run_prune` (30 days), **`keyword_prune` (new)**; `news_poll` every `NEWS_POLL_MINUTES`.
- **KEV prefetch:** after each KEV sync, CVEs added within the KEV window are fetched through the normal lookup path, capped at 50 per sync, best-effort.
- **Start-up:** overdue jobs run once, staggered 30 s apart; first full fill takes about 5 minutes.
- **Changes from v1:** Photon sync removed; mirror syncs, prunes and prefetch cap recorded; `keyword_prune` added.

### 7.8 Storage
SQLite (WAL, FTS5), `/data/secbrief.db`; Alembic migrations applied at start-up. See §9.

### 7.9 Watchlist (client-side module)
- **Purpose:** Track CVE ids and product keywords without accounts.
- **Storage:** single `localStorage` key **`secbrief.watchlist.v2`**:

```
{ "version": 2,
  "entries":  [ { "cve_id", "added_at", "last_seen_snapshot" } ],      // ≤ 500
  "keywords": [ { "keyword", "added_at", "seen_ids": [CVE ids], "last_checked_at" } ] }  // ≤ 20; seen_ids ≤ 500
```

- **Migration:** on load, if `v2` is absent and `secbrief.watchlist.v1` is present, convert entries, write `v2`, verify the write, then delete `v1`. If the write fails (blocked or full storage), `v1` is left untouched and the page reports that the watchlist could not be upgraded. Only one key exists after a successful migration.
- **CVE change detection:** `GET /api/v1/cve/summary?ids=` (≤ 50 per request, read-only). Changes: KEV newly listed; EPSS move ≥ `epss_threshold` either direction; more remediations; a platform now EOL; different last-modified time. Up to 3 records with `refresh_due` are refreshed per visit through `/api/v1/cve/{id}`.
- **Keyword change detection:** `GET /api/v1/keyword/summary?k=` (≤ 20 keywords, read-only, stored data only) returns each keyword's cached CVE ids. Ids not in `seen_ids` are highlighted until marked seen; marking seen adds them (oldest dropped beyond 500). Up to 3 stale keywords are refreshed per visit through `GET /api/v1/keyword?q=` (may call NVD; budgets apply).
- **Export/import:** client-side JSON; import accepts v1 and v2 schemas, validates CVE id format and keyword rules (§7.10), ≤ 500 entries and ≤ 20 keywords.
- **Code:** `static/watchlist-core.js` (pure logic, unit-tested with Node 20+) and `static/watchlist.js`.
- **Changes from v1:** v2 key and migration; keywords; refresh behaviour; corrected summary path.

### 7.10 Keyword search service (new)
- **Purpose:** Find CVEs by product or vendor name when no stored record mentions it.
- **Inputs:** keyword from `/search?q=` or the watchlist.
- **Eligibility rules:** after trimming and collapsing spaces, 2–64 characters, at most 4 words, characters limited to letters, digits, space, `.`, `-`, `_`. Case-insensitive; the lower-cased form is the cache key. A query that is a CVE id, or that fails these rules, skips the NVD section with a short explanation. The keyword is URL-encoded as a single query parameter; it is never interpolated into a URL path.
- **Upstream:** NVD API 2.0 `keywordSearch`. All words must appear in the CVE description (NVD semantics); results are word matches, not product matches.
- **Result bound:** at most the newest 200 CVEs per keyword are stored and shown, with NVD's total count ("Showing the newest 200 of N — refine the keyword"). Retrieval of the newest 200 follows P-05.
- **Cache:** TTL `KEYWORD_CACHE_TTL_HOURS` (default 6); stale-while-error; per-keyword coalescing; failure back-off 5 minutes (as §7.3).
- **Budgets:** NVD global budget, keyword sub-budget (§7.2), per-IP uncached-lookup limit, 15 s deadline.
- **Output:** CVE id, published date, NVD description (plain text, escaped), link to `/cve/{id}`. The CVE page itself uses the normal lookup path.
- **Retention:** `keyword_prune` removes keywords not requested for 30 days and keeps at most 5,000 keywords (least recently requested removed first).
- **Disclosure:** every result list states "Keyword matches from NVD descriptions — may include unrelated CVEs and miss CVEs that do not name the product."

### 7.11 Platform-section presentation (new)
- Platforms are grouped by family (Windows, Debian family, Red Hat family, SUSE, Photon OS, Alpine, Amazon Linux), each with its own source line and empty state.
- The appliance note (FR-05) appears once per Linux family.
- Releases show a friendly display name from a code mapping table (for example `2008-r2-sp1` → "Windows Server 2008 R2 SP1", `11-24h2` → "Windows 11 24H2"); unmapped names fall back to the raw name. The raw vendor product name remains visible.
- The EOL banner and the neutral `not_affected` line follow FR-04. Visual styling is set in TASK-021.

---

## 8. Data Flow (Updated)

### 8.1 CVE lookup (on demand)
1. Validate and normalise the id (`^CVE-\d{4}-\d{4,}$`); `/lookup?cve=` redirects (303) to `/cve/{ID}`.
2. Per-IP limits.
3. All sources fresh → render from storage.
4. CVE.org (if due) → 404 page if not in the CVE List; no other source is queried.
5. Other due per-CVE sources (NVD, MSRC, Ubuntu, Red Hat, SUSE, Photon, EPSS fallback) concurrently, within budgets and the remaining deadline.
6. Normalise → persist with source metadata → copy mirror rows (Debian, Alpine, Amazon) for this CVE into platform tables.
7. Lifecycle join (read-time EOL) → family grouping, appliance note, banners.
8. CVE.org data renders immediately; NVD and platform sections load via `/cve/{id}/section/nvd` and `/section/platforms` (`?wait=1` without JavaScript). Failed sources show stored data marked stale, or "Source unavailable".

### 8.2 Bulk syncs
Scheduler → `sync()` → conditional download → streaming parse → **validation pass (writes nothing; refuses implausible data)** → upsert. KEV: one transaction. EPSS and Debian: 25,000-row commits with 0.1 s pauses, writing only changed rows; Debian prunes per package. Alpine and Amazon: each branch/release replaced only after its validation pass; a failing release does not block others. Every run writes `sync_run`.

### 8.3 Exploited / Now Critical
KEV sync → new entries → prefetch (≤ 50, within window) → "older CVE, newly exploited" for cached CVEs where `kev_date_added − published > 365 days`. EPSS daily snapshot → movers where score **rise** over ≥ 7 days ≥ threshold. EPSS snapshot storage bound as v1 (30 days; percentile ≥ 0.90, KEV or cached CVEs).

### 8.4 News
Poll → parse → sanitise → identity → insert / update / ignore → CVE extraction → grouping (roundup rule) → FTS → daily purge.

### 8.5 Keyword search (new)
1. `/search?q=` renders stored results immediately; if the query is keyword-eligible, the NVD section loads via `/search/section/nvd?q=` (`?wait=1` without JavaScript).
2. Cache fresh → render stored hits.
3. Otherwise → per-IP uncached limit → keyword sub-budget → NVD budget → coalesced NVD request(s) within 15 s → store hits and fetch record → render.
4. Failure or busy → stored hits marked stale with time, or "NVD keyword search unavailable — try again later".

---

## 9. Data Model (Updated)

### 9.1 Entities

| Entity | Key attributes | Relationships | Status |
|---|---|---|---|
| `cve` | `cve_id` PK, description, cna, published_at, last_modified_at, state, cached_at | 1–N metric, reference, remediation, affected_platform, source, cwe, advisory, vendor product | v1 |
| `cve_metric` | cve_id, source (cna/nvd), version, base_score, severity, vector | N–1 cve | v1 |
| `cve_reference` | cve_id, url, tags, source | N–1 cve | v1 |
| `cve_source` | cve_id, source_id, source_url, retrieved_at (last success), attempted_at (latest attempt, nullable), status, error | N–1 cve | Ratified (0002, 0007) |
| `cve_cwe` | cve_id, cwe_id, source | N–1 cve | Ratified (0002) |
| `cve_advisory` | cve_id, source_id, kind (mitigation / workaround / faq / exploitability / statement), ordinal, text | N–1 cve | Ratified (0003, 0005) |
| `affected_vendor_product` | cve_id, platform_id, source_id, vendor_product | N–1 cve, N–1 platform | Ratified (0003) |
| `platform` | platform_id, family, product, release, is_appliance_base | 1–N affected_platform; N–1 lifecycle | v1 |
| `affected_platform` | cve_id, platform_id, status | joins cve↔platform | v1 |
| `remediation` | remediation_id, cve_id, platform_id, type, kb_number, fixed_version, text, source_id, source_url, retrieved_at | N–1 cve, N–1 platform | v1 |
| `lifecycle` | product, release, support_end, security_end, is_eol, source_url, origin | 1–N platform | v1 (EOL also derived at read time) |
| `debian_tracker` | cve_id, package, release, status, fixed_version, urgency, note | **No FK** (mirror) | Ratified (0004) |
| `alpine_secfixes` | mirror of Alpine secfixes per branch/repository/package | **No FK** | Ratified (0006) |
| `amazon_alas` | mirror of AL2/AL2023 advisories and packages | **No FK** | Ratified (0006) |
| `kev`, `epss_latest`, `epss_snapshot` | As v1 | — | v1 |
| `news_source`, `news_item`, `news_group`, `news_item_cve` | As v1 | As v1 | v1 |
| `sync_run` | run_id, job, started_at, finished_at, status, records_changed, error | — | v1 |
| `keyword_query` | keyword PK (normalised), total_results, retrieved_at, attempted_at, status, error, last_requested_at | 1–N keyword_hit | **New (0008)** |
| `keyword_hit` | keyword, cve_id, published_at, description; PK (keyword, cve_id) | N–1 keyword_query; **no FK to cve** | **New (0008)** |
| `cve_fts`, `news_fts` | FTS5 over CVE id/description/product names and news title/description | — | v1 |

### 9.2 Storage model and rules
- Mirror tables hold bulk data for CVEs that are not cached; a lookup copies one CVE's rows into `affected_platform`/`remediation`.
- `keyword_hit` has no FK to `cve`: hits list CVEs that may never be looked up. Keyword hits are not added to `cve_fts`, so stored search (FR-06) is unchanged.
- All timestamps UTC; displayed in `DISPLAY_TZ`.

### 9.3 Indexes (additions to v1)
`cve_source(cve_id, source_id)` unique; `debian_tracker(cve_id)`; `alpine_secfixes(cve_id)`; `amazon_alas(cve_id)`; `keyword_hit(keyword)`; `keyword_query(last_requested_at)`.

### 9.4 Changes from v1
Seven additive tables and one column (migrations 0002–0007, as built); two new tables (migration 0008). No v1 table altered.

---

## 10. Security Architecture (Updated)

| Control | Design | Change |
|---|---|---|
| Authentication / authorisation | None — public, read-only. No administrative UI; configuration via environment variables and files in `/data` only. | Admin UI explicitly declined |
| Transport and edge | As v1: TLS, HSTS, WAF and DDoS at the operator's edge (reference: Cloudflare Tunnel); app listens on plain HTTP on loopback/private network only. | Unchanged |
| Input validation | CVE id regex; search text ≤ 200 characters (else 400); FTS terms become double-quoted tokens (≤ 10, ANDed) bound as parameters; keyword rules per §7.10; enumerated filter values; page 1–10,000; `kev?days=` 1–365; summary ≤ 50 ids, keyword summary ≤ 20. | Specified; keyword rules added |
| Output encoding | Upstream content untrusted; RSS to plain text; Red Hat text escaped; MSRC HTML through the `nh3` allow-list; template auto-escaping; NVD keyword descriptions escaped plain text. | Keyword output added |
| Browser headers | `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, minimal `Permissions-Policy`. HTMX `allowEval:false`, `allowScriptTags:false`, no injected styles. HSTS at the edge. | As built |
| SSRF prevention | Users never supply URLs; keywords are a query parameter value only. Outbound hosts limited to connector hosts and enabled feeds; redirects within the allow-list; https only. | Keyword case recorded |
| Abuse protection | §7.2 limits; per-IP state bounded (10,000 clients); keyword sub-budget; keyword cache bounded (5,000 keywords). | Keyword controls added |
| Bulk input safety | Amazon: host must be `cdn.amazonlinux.com`, sha256 from `repomd.xml`, 100 MB compressed / 400 MB decompressed caps, standard-library `iterparse` with justified Bandit suppressions; SUSE 10 MB cap; feeds 5 MB / 300 entries; validation passes refuse implausible datasets. | Recorded (D-17) |
| Secrets | Optional NVD key via environment only; redacted from logs and tracebacks. | Redaction recorded |
| Container hardening | uid 10001; read-only root FS; writable `/data` only; all capabilities dropped; `no-new-privileges`; healthcheck. | uid recorded |
| Supply chain | Hash-pinned dependencies (`uv.lock`); Dependabot; `pip-audit`; Bandit; Trivy (fixable CRITICAL fails); vendored front-end assets with verified hashes. | Clarified |
| Privacy | No cookies, analytics or tracking. **Client IPs are not logged** (access logging off); per-IP limiter state is held in memory only and lost on restart. Watchlist data never leaves the browser except as read-only summary requests listing CVE ids or keywords. | Corrected |
| Data integrity | Every displayed fact carries source and retrieval time; no content generation. | Unchanged |

**Threat model (additions to v1):**
- *Upstream quota exhaustion via keyword search:* a public endpoint could drive arbitrary NVD queries. Mitigated by cache, coalescing, per-IP uncached limit, keyword sub-budget below the NVD budget, and stale-while-error. CVE lookups keep priority.
- *Cache flooding:* unique keywords inflate storage. Mitigated by the 5,000-keyword bound and 30-day prune.
- *Injection through keywords:* allow-listed characters, length/word limits, parameter encoding.
- *Watchlist privacy:* summary requests reveal watched ids/keywords to the operator's server for that request only; nothing is logged or stored per visitor.
- *Same-origin checksum (Amazon):* protects transit integrity, not a compromised origin; size caps and host allow-list are the primary controls.

---

## 11. Non-Functional Architecture (Updated)

### 11.1 Design

| Area | Design | Change |
|---|---|---|
| Performance | Cache-first; CVE.org then concurrent fan-out; per-source timeout 10 s (SUSE 14 s); 15 s deadline; HTMX progressive sections. | Restated |
| Scalability | Single node, single worker (SQLite writer, scheduler and in-memory budgets are single-instance). | Unchanged |
| Reliability | Stale-while-error; idempotent jobs; validation before bulk writes; chunked commits (non-atomic, D-03); automatic migrations. | Updated |
| Backup and restore | Backup: copy `/data` while stopped, or SQLite online backup. **Restore must create the database as the app user**: a one-off container running as uid 10001 with the backup bind-mounted read-only copies it into the volume. `docker compose cp` is not used (wrong owner; `chown` refused). Procedure in README, tested. | Updated |
| Storage endurance | WAL; batched writes; USB SSD recommended on Pi. | Unchanged |
| Observability | JSON logs to stdout (no client IPs, secrets redacted); `/healthz`; `/sources`; `sync_run` 30 days. | Updated |
| Resource budget | ≤ 512 MB; streaming parsers (Debian streamed per CVE entry). | Unchanged |

### 11.2 Configuration file behaviour
`/data/feeds.yaml` and `/data/lifecycle-overrides.yaml` each replace the shipped file entirely. Both are validated at start-up; an invalid file stops the application. Feed changes require a restart. Lifecycle overrides apply at the next daily lifecycle sync.

### 11.3 Measured (x86-64 container, 2026-12-12)

| Measure | Value |
|---|---|
| Idle memory | ~70–100 MiB |
| Peak memory, largest sync (Debian first load, 224,081 rows, 25 s) | 197.5 MiB |
| Alpine first sync (24 branches, 123,579 rows) | ~20 s, peak ~120 MiB |
| Amazon Linux first sync (~284,000 rows) | ~5 s |
| News poll (14 feeds, 388 items) | ~5 s, peak ~99 MiB |
| Database after full sync | ~160 MB |
| First full fill after cold start | ~5 minutes |
| Upstream latency | Ubuntu cold 17–50 s; SUSE 4–27 s (~8 s typical); NVD cold keyword query up to 20 s; Photon ~1 s |

Raspberry Pi figures: P-04.

---

## 12. Technology Stack (Updated)

| Layer | Choice | Change |
|---|---|---|
| Language | Python 3.12 minimum; shipped image 3.13 | Image version recorded |
| Web | FastAPI + Uvicorn (single worker; proxy headers disabled) | — |
| UI | Jinja2 + vendored HTMX 2.x + first-party JavaScript (watchlist only) | — |
| HTTP client | httpx (async) | — |
| RSS | feedparser | — |
| Sanitisation | nh3 | — |
| XML (Amazon) | Python standard library `xml.etree.ElementTree.iterparse` with input controls (§10) | Recorded; `defusedxml` remains dev-only |
| Scheduling | APScheduler (in-process) | — |
| Database | SQLite (WAL, FTS5), SQLAlchemy Core, Alembic | — |
| Dependency management | `uv` with `uv.lock` and hash-pinned exported requirements | Recorded |
| Test tooling | pytest; Node 20+ built-in test runner for watchlist JavaScript (skip locally if absent, fail in CI) | Recorded |
| Container, registry, CI | Buildx multi-arch; GHCR `ghcr.io/bbultitude/secbrief`; GitHub Actions | — |

No new runtime dependency is introduced by v2 features.

---

## 13. API Design (Updated)

### 13.1 HTML routes

| Route | Purpose | Change |
|---|---|---|
| `GET /` | Lookup box, latest 10 KEV additions, top news | KEV panel (TASK-024) |
| `GET /lookup?cve=` | Normalise and 303 to `/cve/{ID}`; 400 with guidance | Recorded |
| `GET /cve/{cve_id}` | CVE detail page | — |
| `GET /cve/{cve_id}/section/nvd`, `/section/platforms` | HTMX sections; `?wait=1` full render | Recorded |
| `GET /search?q=` | Stored CVEs (25) and news (10); NVD keyword section when eligible | NVD section new |
| `GET /search/section/nvd?q=` | HTMX section for keyword matches; `?wait=1` full render | **New** |
| `GET /exploited` | Exploited / Now Critical | — |
| `GET /news?region=&category=&source=&q=&page=` | One row per group, 20 per page | Recorded |
| `GET /watchlist` | Watchlist (CVE ids and keywords) | Keywords |
| `GET /sources` | Source, dataset and feed health | — |
| `GET /about` | Providers with links to terms, NVD notice, CVE trademark, disclaimer | Wording rule |

### 13.2 JSON API (read-only, versioned)

| Endpoint | Response | Change |
|---|---|---|
| `GET /api/v1/cve/{cve_id}` | Normalised record, `stale`, per-source `source_status` (ok / stale / busy / unavailable, URL, time) | Recorded |
| `GET /api/v1/cve/summary?ids=` | ≤ 50 ids; per id: `cached`, `state`, `kev`, `kev_date_added`, `epss`, `remediation_count`, `eol`, `last_modified_at`, `refresh_due`; plus `epss_threshold`. Stored data only | Fields recorded |
| `GET /api/v1/keyword?q=` | `keyword`, `total_results`, `retrieved_at`, `stale`, `status`, `hits[]` (`cve_id`, `published_at`, `description`). May call NVD within budgets | **New** |
| `GET /api/v1/keyword/summary?k=…&k=…` | ≤ 20 keywords; per keyword: `cached`, `retrieved_at`, `refresh_due`, `cve_ids[]`. Stored data only | **New** |
| `GET /api/v1/kev?days=` | 1–365 | Range recorded |
| `GET /api/v1/news?…` | Paginated news | — |
| `GET /api/v1/sources/status` | Health | — |
| `GET /healthz` | `200 {"status":"ok"}` or `503` | — |

### 13.3 Error handling
As v1 (400 `invalid_request` naming only the parameter, 404, 429 with `Retry-After`, 200 + `stale`, 503 `upstream_unavailable`, generic 500 without traces). Keyword endpoints return 400 for ineligible keywords, 429 when the per-IP or keyword budget is exhausted and nothing is stored, and 200 + `stale` when stored hits are served after a failure.

---

## 14. Deployment Architecture (Updated)

### 14.1 Runtime
Docker Compose, one `secbrief` service; volume `secbrief-data` → `/data`; published only on `127.0.0.1:8080`. The image sets `SECBRIEF_HOST=0.0.0.0` so Docker can reach the app; Compose still publishes on loopback only. No proxy, TLS or tunnel components in the codebase.

### 14.2 Reference edge deployment
As v1 §13.1.1 (documentation only).

### 14.3 Configuration (environment variables)

| Variable | Default | Purpose | Change |
|---|---|---|---|
| `SECBRIEF_HOST` | `127.0.0.1` in code; `0.0.0.0` in image (fixed) | Bind address | Added |
| `SECBRIEF_PORT` | `8080` (fixed by image) | Listen port | — |
| `SECBRIEF_DATA_DIR` | `/data` (fixed by image) | Data directory | — |
| `SECBRIEF_NEWS_RETENTION_DAYS` | `360` | News retention | — |
| `SECBRIEF_NEWS_POLL_MINUTES` | `30` | Feed polling | — |
| `SECBRIEF_NEWS_GROUP_SIMILARITY` | `0.6` | Grouping threshold | — |
| `SECBRIEF_CVE_CACHE_TTL_HOURS` | `24` | Per-source CVE freshness | — |
| `SECBRIEF_KEV_WINDOW_DAYS` | `30` | Exploited window and prefetch window | — |
| `SECBRIEF_EPSS_MOVER_THRESHOLD` | `0.1` | EPSS movers and watchlist change | — |
| `SECBRIEF_RATE_LIMIT_PER_MIN` | `60` | Per-IP requests | — |
| `SECBRIEF_LOOKUP_MISS_LIMIT_PER_MIN` | `10` | Per-IP uncached lookups and keyword queries | Scope widened |
| `SECBRIEF_KEYWORD_CACHE_TTL_HOURS` | `6` | Keyword cache freshness | **New** |
| `SECBRIEF_KEYWORD_QUERIES_PER_HOUR` | `60` | Global uncached keyword query cap | **New** |
| `SECBRIEF_CLIENT_IP_HEADER` | empty | Real client IP header | — |
| `SECBRIEF_TRUSTED_PROXIES` | empty | Proxies allowed to set it | — |
| `SECBRIEF_DISPLAY_TZ` | `UTC` | Display time zone | — |
| `SECBRIEF_LOG_LEVEL` | `INFO` | Logging | — |
| `SECBRIEF_NVD_API_KEY` | empty | Optional NVD key | — |

Compose passes every operator-facing setting as `${VAR:-}` (empty = code default; defaults live only in code). `tests/test_docs.py` fails if the README table, code and Compose disagree.

### 14.4 API keys
As v1: NVD key optional and free; no other keys. A key raises the NVD budget for both CVE lookups and keyword queries.

### 14.5 CI/CD (GitHub Actions)
1. Pull request: ruff, mypy (strict), pytest on Python 3.12 and 3.13, Node watchlist tests, Bandit, `pip-audit`, hashed-requirements drift check.
2. Push to `master`: above + amd64 build + Trivy (container pinned by digest, `--ignore-unfixed`, any fixable CRITICAL fails) + multi-arch Buildx push `:edge` to GHCR.
3. Tag `vX.Y.Z`: release build, push `:X.Y.Z` and `:latest`.
4. Weekly and manual: live contract tests (`pytest -m contract`).
5. Dependabot: Python, GitHub Actions, base image.

### 14.6 Repository layout and ownership
`src/secbrief/{web,services,connectors,storage,scheduler,news}`; seed configuration in `config/feeds.yaml` and `config/lifecycle-overrides.yaml`; design and planning documents in `Docs/`. README, Compose, Dockerfile and CI are maintained by Claude Code; `/CLAUDE.md` and `Docs/Handoff.md` are supplied by the user. `Docs/Pending-Design-Changes.md` is closed by this document; new gaps found after approval start a new section in that file for Design-v3.

---

## 15. Testing Strategy (Updated)

| Level | Approach | Change |
|---|---|---|
| Unit | Parsers per connector against recorded fixtures; dedupe, grouping (incl. roundups), retention; validation; EOL derivation and edition rule; display-name mapping; keyword rules and normalisation; watchlist JS (Node runner) incl. v1→v2 migration and keyword change detection | Expanded |
| Contract | Recorded fixtures; weekly live tests (31 today) **plus NVD keyword query** and the two new feeds | Expanded |
| Integration | Temporary SQLite; mocked upstreams incl. timeout, 429, 5xx, oversize, checksum mismatch; concurrent lookups during chunked loads; keyword cache, coalescing, budgets and stale paths | Expanded |
| End-to-end | Container in CI; smoke test every HTML route and JSON endpoint; real-browser checks at desktop and 375 px | Recorded |
| Documentation | `tests/test_docs.py` (README ↔ code ↔ Compose) | Recorded |
| Security | Bandit, `pip-audit`, Trivy, header and sanitisation tests, hostile search and keyword inputs, **OWASP ZAP baseline against the running container including `/search` and keyword endpoints** (TASK-020) | Keyword coverage |
| Performance | Pi verification against §5.2 before `v1.0.0` (P-04) | — |

Current baseline: 659 tests plus 31 live contract tests; ruff, mypy strict, Bandit and `pip-audit` clean.

---

## 16. Migration Plan

### 16.1 Phases

| Phase | Content | Exit criterion |
|---|---|---|
| 0 — Ratify | Approve Design-v2; as-built items (D-01 to D-20) need no code change | User approval |
| 1 — Features | TASK-026 (feeds), TASK-024 (KEV panel), TASK-025 (platform presentation), TASK-022 (keyword search and watching; migration 0008) | Each task's acceptance criteria met |
| 2 — Visual | TASK-021 | Criteria met; no behaviour change |
| 3 — Release | TASK-020: Pi verification (resolves P-04), ZAP incl. keyword endpoints, tag `v1.0.0` | Criteria met |

### 16.2 Data migration
- **Server:** Alembic `0008` creates `keyword_query` and `keyword_hit` (additive; no existing data touched). Applied automatically at start-up.
- **Browser:** watchlist v1 → v2 on first load of the new watchlist script (§7.9). Non-destructive until the v2 write is verified.

### 16.3 Rollout
Single release `v1.0.0` built from Design-v2 scope; `:edge` carries each task as it merges. No public `v1.x` release precedes v2 scope, so there is no installed base to migrate other than development/test instances.

### 16.4 Backward compatibility
- JSON API: additive only (new endpoints, new fields); no field removed or renamed.
- Watchlist: v1 data migrated automatically; v1 export files remain importable.
- Configuration: new variables are optional with defaults; existing `/data` files remain valid.

### 16.5 Rollback
- Application: redeploy the previous image tag.
- Database: Alembic downgrade of `0008` drops the two keyword tables only; no other data affected. Alternatively restore the `/data` backup (§11.1).
- Browser: a rolled-back image reads only `secbrief.watchlist.v1`, which no longer exists after migration. Mitigation: the v2 watchlist page offers export; the v1 import accepts exported files after the keywords are removed. Rollback before `v1.0.0` affects test instances only.

---

## 17. Risks & Mitigations (Updated)

| Risk | Impact | Likelihood | Mitigation |
|---|---|---|---|
| Upstream format changes | Broken sections | Medium | Connector isolation; weekly contract tests; status page; stale-while-error |
| NVD quota exhaustion from public keyword traffic | Degraded CVE lookups | Medium | Cache, coalescing, per-IP limit, keyword sub-budget, optional key |
| Noisy or incomplete keyword matches | Misleading results | High | Labelled as keyword matches with disclosure; link to authoritative CVE page; CPE matching deferred |
| Slow upstreams (Ubuntu, SUSE, NVD cold) | Sections missing on first visit | High | Progressive sections; stale data; later visit succeeds; stated on page |
| Non-atomic bulk loads | Brief mixed-day reads | Low | Validation pass first; idempotent re-run; short load windows |
| Mirror/platform tables diverge | Stale platform rows on a cached CVE | Low | Copy on lookup; 24 h TTL |
| Platform/name mapping errors | Wrong EOL or label | Medium | Mapping tables with tests; raw vendor name always shown |
| Extended support not modelled (ESM, LTSS, EUS) | EOL banner shown to supported customers | Medium | Page states the basis; LTSS separate row; streams omitted with note |
| Watchlist migration fails in a browser | Visitor loses watchlist | Low | Non-destructive migration; failure message; export available |
| Pi resource budgets exceeded | Unusable on target | Low | x86 peak 197.5 MiB vs 512 MB; P-04 in TASK-020 |
| Abuse of public instance | Resource exhaustion | Medium | Edge WAF/limits; app limits; bounded state and caches |
| Origin exposed directly | Edge bypass, IP spoofing | Low | Loopback publish; trusted-proxy gate; README warning |
| Data-source terms | Non-compliance | Low | Providers' own terms linked; NVD notice; budgets |
| Operator treats SecBrief as authoritative | Wrong decisions | Low | Disclaimer; every item links to vendor source |

---

## 18. Placeholders

| ID | What | Why | When | Interim assumption |
|---|---|---|---|---|
| P-01 | Connector endpoint contracts | — | **Resolved** TASK-007 to TASK-013 (fixtures and live contract tests; access-pattern changes D-02 to D-04) | — |
| P-02 | Seed feed URLs | — | **Resolved** TASK-014 (14 verified; 2 corrected; 2 replaced by N-05) | — |
| P-03 | Photon lifecycle source | — | **Resolved** TASK-009 (endoflife.date covers Photon) | — |
| P-04 | Memory, idle CPU and page timings on Raspberry Pi arm64 | Requires real Pi hardware; only x86 measurements exist | TASK-020, before tagging `v1.0.0` | §5.2 budgets hold (x86 peak 197.5 MiB); a shortfall is reported to the user before release |
| P-05 | NVD `keywordSearch` result ordering and maximum page size, and therefore how the newest 200 hits are retrieved | Must be confirmed against live NVD responses during the connector build; the design phase verified result counts and latency only | TASK-022, before recording the keyword fixtures | Results are ordered oldest first and a page holds ≥ 200 results: one request (`resultsPerPage=200`) returns the total; if the total exceeds 200, a second request at `startIndex = total − 200` returns the newest 200. Both requests count against the budgets. If NVD behaves differently, Claude Code reports it before proceeding |

---

## Appendix A. Data Source Attribution

- Every page footer: "Data from CVE.org, NVD, Microsoft MSRC, CISA KEV, FIRST EPSS, endoflife.date and Linux distribution security trackers. See About for sources and terms."
- `/about` lists the 13 providers, what each is used for, and a link to each provider's own terms or home page (each link verified reachable). No provider's licence is paraphrased.
- NVD notice: "This product uses the NVD API but is not endorsed or certified by the NVD."
- CVE® is a registered trademark of The MITRE Corporation; attribution on `/about`.
- News items link to the original article; only the feed-supplied headline and description are stored.
- Disclaimer on `/about` and CVE pages: "SecBrief aggregates vendor-published information. Always confirm against the linked vendor source before acting."
- Keyword results carry the disclosure in §7.10.
