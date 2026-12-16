# SecBrief — Design-v3.md

## 1. Document Metadata

| Field | Value |
|---|---|
| Project | SecBrief |
| Repository | https://github.com/BBultitude/SecBrief (default branch `master`) |
| Document path | `Docs/Design-v3.md` |
| Version | v3 |
| Status | Approved — Locked (2026-12-16). Changes require Design-v4.md. |
| Date created | 2026-12-16 |
| Author | Claude (Architect role) |
| Reviewed by | Bryan Bultitude (approved 2026-12-16) |
| Supersedes | `Docs/Design-v2.md` (Approved — Locked 2026-12-12; retained as a historical reference). `Docs/Design-v1.md` remains a historical reference. |
| Licence | MIT |
| Inputs | `Docs/Pending-Design-Changes-v3.md` (DC3-01 to DC3-32, owner decisions 2026-12-16); owner clarifications in Claude Projects 2026-12-16 (NVD budget split, memory ceiling, alias rules, staleness threshold, phone header, theme, TASK-029 ratification); `Docs/Improvements.md` TASK-027 to TASK-038 Implementation Notes |
| Related documents | `Docs/Handoff.md`, `/CLAUDE.md` (user-supplied), `Docs/Improvements.md` |

**Reading note.** Design-v3 is a complete, standalone architecture. It ratifies work built after Design-v2 was locked (TASK-027 to TASK-038), replaces the live NVD keyword search with a **local NVD mirror** searched on the device, and adds a search group for KEV, product aliases, CNA-stated affected products, mirror health reporting and a set of smaller refinements. Pending-change items are cited as `[DC3-n]`. **Release `v1.0.0` implements this document** [DC3-18].

---

## 2. Executive Summary

SecBrief is a self-hosted, single-container web application. It is a **personal, standalone system** [DC3-16]: built and run by one owner for their own use, published openly so others can self-host it, and connected to no other platform. It provides:

1. **CVE remediation lookup** — an aggregated, source-cited view of severity, exploitation status, affected platforms and **vendor-published** remediation for Windows and six Linux families, plus the affected products and versions **as stated by the CVE Numbering Authority (CNA)**. No content is generated or inferred; where a vendor has published nothing, the page says so.
2. **Search across all published CVEs** — a local, regularly synchronised copy of the NVD CVE list, searched on the device with no per-query upstream call, plus stored CVEs, KEV entries and news, with product aliases.
3. **Security news and exploitation** — a de-duplicated headline view from trusted RSS feeds with an Australian focus, an **Exploited / Now Critical** view driven by CISA KEV and FIRST EPSS (with filters, due-date cues and a trending panel), and a printable **Weekly summary**.

The system is open source (MIT), contains no LLM, has no user accounts, sets no cookies, holds no personal data server-side, makes no outbound connections to other platforms, and connects to no private infrastructure. It runs on a Raspberry Pi (arm64) or any x86-64 Docker host.

**What v3 changes.** v2's architecture held. Its one weak point was product search: the live NVD keyword call shared a 5-request-per-30-second allowance, so six searches in a row exhausted it and results read as "busy" or empty. v3 mirrors the NVD CVE list into the local database with a paced, resumable background sync and searches it locally; the live keyword path, its cache, budget and settings are retired. v3 also ratifies twelve built changes (landing page, theme, SEO, collapsible search groups, redirect hardening, Today flag, KEV due cues, filters, contract-test policy, platform filter, trending, weekly summary, and the TASK-029 review follow-ups) and adds the items listed in §3.2.

---

## 3. Architectural Deltas (What Changed)

### 3.1 Ratified as-built changes

| # | Delta | Rationale | Impact | Risks | Ref |
|---|---|---|---|---|---|
| R3-01 | **Landing page "Briefing"**: heading, "Data synced" line, two equal panels (8 latest KEV additions; up to 12 headlines sent, first 8 shown without JavaScript, `/static/balance.js` hides headlines from the end until the news panel is no taller than the KEV panel, never below 3; stacked layouts show 8). Lookup and search share **one header box** (`/search`; a query that is wholly a valid CVE id redirects to its page; `/lookup` still works). Navigation label "Briefing". Shared page heads (eyebrow, title with accent word) | Landing spent most of a laptop screen on non-actionable content | FR-16, §7.1, §13.1 | Script-dependent balancing; without JavaScript the panels may differ in height | DC3-01, TASK-027 |
| R3-02 | **Theme**: dark by default for every visitor; header control switches theme; choice kept in `localStorage["secbrief-theme"]`, never sent to the server; external `/static/theme.js` applies it before first paint. Extended in v3 by N3-12 (follow system) | Owner preference; replaces TASK-021's OS-only behaviour | §7.1, §9.5 | Flash of wrong theme if the script is blocked; site remains usable dark | DC3-02, TASK-028 |
| R3-03 | **Search-engine configuration**: `SECBRIEF_PUBLIC_URL`. Unset: every page `noindex`; `/robots.txt` disallows all. Set: canonical link, description, Open Graph and Twitter tags; `/robots.txt` (disallows `/search`, `/lookup`, `/api/`, `/watchlist`, `?wait=`) naming `/sitemap.xml` (main pages plus the 500 newest KEV CVE pages, built from stored data with the standard library). Search, watchlist, sources and error pages `noindex`; filtered `/news`, `/exploited` and `/cve?platform=` `noindex,follow` | Owner wants the public site findable; the origin cannot know its address behind a tunnel | §10, §13.1, §14.3 | Crawlers trigger uncached lookups; existing limits and robots rules apply | DC3-03, TASK-030 |
| R3-04 | **Search results as collapsible groups**: one column of native `<details>` groups, open by default, working without JavaScript; each shows its first rows with "Show N more" for the rest; a group heading sits outside any swapped region so open/closed state survives loading. Group contents revised in v3 (§7.10) | Long single page of mixed results | FR-06, §13.1 | Screen-reader behaviour of a heading inside `<summary>` not yet checked (manual check in TASK-020) | DC3-04, TASK-031 |
| R3-05 | **Redirect hardening and static analysis**: `/lookup` and `/search` build the `Location` path from the parsed id (`cve_path()`); no request text reaches the header. A malformed id with extra leading zeros is normalised (`CVE-2026-00123` → `CVE-2026-0123`). Bandit and CodeQL findings fixed at source; CI fails on Bandit findings | Open-redirect and header-injection class removed by construction | §10, §15 | None | DC3-05, TASK-032 |
| R3-06 | **"Today" tag on news**: a story published on today's calendar date in the **display time zone** (`SECBRIEF_DISPLAY_TZ`) shows "Today" on the home page, `/news` and search results | Quick recency cue | FR-08, §14.3 | None | DC3-06, TASK-033 |
| R3-07 | **KEV recommended-date cues**: chip beside a KEV entry's CISA date: "N days overdue" (red, "!"), "Due today" / "Due in N days" within 7 days (orange, "!"), later (blue); colour is never the only cue. CVE page label "Recommended remediation date (CISA)"; footnotes state CISA sets the date for US federal agencies and it is a guide only. `/exploited` KEV table adds EPSS (percentage) and CVSS (highest cached base score across CNA and NVD records, or "n/a"). `/api/v1/cve/summary` gains `kev_due_date` | Prioritisation cue; personal-system wording | FR-02, FR-07, §4.5, §13.2 | None | DC3-07, TASK-034 |
| R3-08 | **`/exploited` filters and `/api/v1/kev` parameters** (`vendor`, `ransomware`, `due`, `since`; rules in §13.4). A vendor, ransomware or due filter without `since` searches the whole catalogue (newest 500, cap stated); with `since` the page shows both windowed tables. Response gains a `filters` object. Plain GET form; filtered pages `noindex` | Shareable, stateless "what changed since" views | FR-07, §13.1, §13.2, §13.4 | None | DC3-08, TASK-035 |
| R3-09 | **Live contract tests skip on unreachable hosts**: a plain response-header timeout is a visible **skip**; a bad status, empty feed, parse failure, allow-list or budget error is a **failure** | ACSC hosts stall GitHub runner address ranges but answer elsewhere | §15 | A feed dead by timeout shows as skipped; `/sources` in production is the health signal | DC3-09 |
| R3-10 | **CVE page platform filter**: `/cve/{id}?platform=windows,redhat` (or the parameter repeated); values are the seven family ids plus `other`, case-insensitive; **unknown value → 400**. Families not chosen are omitted with a "Hidden by your choice: …" line and a "Show all platforms" link; vendor text follows its family. Honoured by the HTMX section and `?wait=1`. No browser storage | Pages covered by every family are long | FR-04, FR-05, §7.11, §13.1 | None | DC3-10, TASK-036 |
| R3-11 | **Trending CVEs panel** on `/exploited`: CVEs cited by **≥ 2 distinct news sources in the last 7 days**, ignoring roundups (> 3 CVEs, D-09) and the **Vendor** category (MSRC lists every Microsoft CVE); KEV flag and EPSS; top 10. No new index | Surfaces CVEs the press is covering | FR-07, §8.3 | Vendor feeds added locally would need the same exclusion (they use category Vendor) | DC3-11, TASK-037 |
| R3-12 | **Weekly summary** at `/weekly` (navigation "Weekly"): last 7 days of KEV additions, known-ransomware and due-status counts over this week's additions, top 5 vendors, EPSS movers, trending CVEs, newest 5 ACSC alerts; stored data only; 5-minute in-memory cache; `@media print` stylesheet (applies to every page). An on-screen printable page with **no file output** is within the §4.4 report-export boundary. Extended by N3-10 | One page to read or print | FR-20, §13.1 | Close to the export non-goal; no file is ever produced | DC3-12, TASK-038 |
| R3-13 | **CVE page review follow-ups**: verdict strip (CVSS, KEV, EPSS, platform status) with numbered sections and jump list; muted per-release EOL notices (only the KEV notice is loud); colour meaning (red = KEV or critical, blue = news or info, green = ok, orange = changed or stale; the `tag-failing` source chip **stays red** as an error state); HTMX section status announcements (`/static/sections.js`); scroll regions focusable only while overflowing (`/static/regions.js`); per-row watchlist labels and focus handling; abbreviations defined once; `th scope="row"` for CVE ids | Design review of the live site | FR-02, §7.1, §7.11 | None | DC3-19, TASK-029 |

### 3.2 New in v3 (to be built)

| # | Delta | Rationale | Impact | Risks | Ref |
|---|---|---|---|---|---|
| N3-01 | **Local NVD mirror**: additive tables `nvd_cve`, `nvd_fts`, `nvd_sync_state`; `nvd_sync` job (resumable backfill, then changes every 6 h in windows of ≤ 120 days); NVD budget reserve for lookups | Product search must not depend on a live, rate-limited call | §7.2, §7.7, §7.12, §8.6, §9 | Pi memory and write-lock contention; NVD terms; freshness lag | DC3-13 |
| N3-02 | **Search switch-over**: `/search`, `/api/v1/keyword` and watchlist keyword summaries read the mirror; "index still building (N of M)" until the first backfill completes; rejected CVEs excluded; live keyword path, cache, sub-budget, back-off, per-IP keyword limit, `keyword_prune`, `/search/section/nvd` and two settings **retired** | Removes the "busy" state and the quota attack surface | FR-06, FR-11, FR-15, §7.9, §7.10, §13 | Watched keywords re-baseline once on switch-over | DC3-13, DC3-15, DC3-30 |
| N3-03 | **Known exploited (KEV) group** in search (vendor, product, name, notes) | KEV (~1,800 rows) is always loaded but never searched | FR-06, §7.10 | None | DC3-14 |
| N3-04 | **CNA affected products and versions** on the CVE page and in the JSON API, from the CVE.org record already fetched per CVE; additive table `cve_cna_affected` | Application-level CVEs show no affected product today | FR-17, §7.3, §9 | CNAs fill these fields unevenly; fallback text | DC3-24 |
| N3-05 | **Product aliases**: shipped `config/aliases.yaml`, extended by **merge** from `/data/aliases.yaml`; applied before matching; "Also searched: …" shown | Naming mismatches (ConnectWise/ScreenConnect, Nutanix/AHV) defeat any text match | FR-18, §7.13, §11.2 | Over-broad aliases add noise; inclusion criteria (Appendix B) | DC3-25 |
| N3-06 | **Mirror health**: `nvd_sync` on `/sources` with progress; "Search index last updated" on `/search`; stale notice after 24 h without a successful sync on `/search`, watchlist keyword results and `/sources`; new status `building` | Search depends on the mirror; incompleteness must be visible | FR-13, FR-19, §7.14 | None | DC3-26 |
| N3-07 | **Backup and rebuild rule**: everything in `/data` except the operator's own config files is rebuildable from public sources; watchlist lives in the browser; copy-the-volume backup documented | Mirror grows the volume; design was silent | §11.1, §16.6 | None | DC3-27 |
| N3-08 | **CVE summary wording**: "No OS packages recorded" (linked to the platforms section) replaces "Platforms: None listed"; affected-products count linked to its section | "None listed" read as "safe" | FR-02 | None | DC3-28 |
| N3-09 | **Watchlist keyword summaries read local data**; no NVD call, no per-keyword refresh, no keyword-specific limit | Follows N3-02 | FR-11, §7.9 | None | DC3-30 |
| N3-10 | **Weekly summary deltas**: additions and known-ransomware counts shown beside the previous 7 days | Week-on-week context | FR-20 | None | DC3-29 |
| N3-11 | **Phone header navigation**: below 600 px the navigation collapses into a native `<details>` menu | Header wraps to 211 px at 375 px | §7.1, §5.2 | None | DC3-31 |
| N3-12 | **Theme "System" option**: three-way choice Dark (default) / Light / System | Deferred from TASK-028 | §7.1, §9.5 | None | DC3-19 |
| N3-13 | **CSP `form-action 'self'`** | ZAP/CodeQL medium finding; CSP string is fixed by design | §10 | None | DC3-19 |
| N3-14 | **Search match highlighting** (server-side `<mark>`) and **`GET /api/v1/search`** JSON endpoint | Natural once search is local | FR-06, §13.2 | Highlighting must not weaken output encoding | DC3-19 |
| N3-15 | **Extended-support lines in EOL banners** (Ubuntu Pro ESM, SUSE LTSS) from endoflife.date; informational only, EOL verdict unchanged; additive column `lifecycle.extended_end` | Supported customers saw only "end of life" | FR-04, §7.4, §9 | Field availability (P-09) | DC3-19 |

### 3.3 Considered and declined

| Item | Decision | Reason |
|---|---|---|
| Admin page for editing configuration files | Declined (v2, restated) | Adds authentication, cookies and an administrative surface |
| `defusedxml` runtime dependency | Not added (v2, restated) | See D-17 (Design-v2) |
| Clearer NVD busy/unavailable messages [DC3-15] | Not needed | The mirror retires the busy state |
| KEV Atom/RSS feed, webhooks, email digest, any outbound feed [DC3-17] | Declined | Standalone container; an email digest also needs subscriber addresses (server-side personal data) |
| Essential Eight or other compliance wording and links [DC3-17] | Declined | Wording without retrieved source data adds no value |
| CSV or other file export of KEV data [DC3-17] | Not included | §4.4 report/file export stays out of scope |
| Showing 20 KEV rows and 20 headlines on the home page [DC3-17] | Dropped | Counts are 8 and 8 (R3-01) |
| Shipping vendor advisory RSS feeds (Cisco, Palo Alto, Fortinet, Ivanti, SonicWall) [DC3-22] | Declined for now | Owner decision; owners may add feeds locally through `/data/feeds.yaml` (which replaces the shipped list, so copy it first) |
| Nutanix or other vendor-portal connector [DC3-21] | Declined | No documented feed; undocumented internal APIs are fragile and their terms unchecked. Coverage comes from the mirror and aliases |
| Debian `NOT-FOR-US` / ITP notes and Alpine CPE range notes [DC3-23] | Declined | New datasets for marginal gain; the folded "no affected or fixed releases" line and source links remain |
| New Zealand sources [DC3-17] | Out of scope (restated) | §4.4 |

### 3.4 Later phases (recorded, not in v3 scope)

| Item | Precondition | Notes |
|---|---|---|
| Product matching from CVE List vendor/product fields across **all** CVEs | v3 mirror in production | Needs the CVE Program bulk download (size unmeasured) to fill `cve_cna_affected` beyond looked-up CVEs. v3 designs the table so a bulk source can populate it without schema change [DC3-21, item 17] |
| CPE product matching | v3 mirror in production | Mirror stores search fields only (item 2) |
| CSAF ingestion | After the mirror | New connector family; uneven vendor adoption [DC3-22, item 19] |
| Separate recording of the KEV sync and its prefetch (D-13) | None | Optional |

---

## 4. System Overview (Updated)

### 4.1 Purpose
Reduce the research time needed to act on CVE remediation by presenting authoritative, vendor-sourced remediation in one view; keep the owner current on security news and newly exploited vulnerabilities; and let the owner find and watch CVEs for the products they run, including products no stored record mentions.

### 4.2 Users and nature of the system [DC3-16]
- **Primary:** the owner, an infrastructure engineer managing Windows and Linux estates. SecBrief is a **personal system**: it does not represent any organisation, does not imply an organisational mandate or compliance status, and is not a service offered to others.
- **Secondary:** anyone who self-hosts a fork of the open-source code, under the same terms.
- **Standalone:** the application makes outbound requests only to the allow-listed public data sources in §7.4 and the enabled feeds in §7.6. It pushes nothing to other platforms (no feeds, webhooks, email or integrations).

### 4.3 In scope (v3)
- CVE lookup and detail page, including CNA-stated affected products and versions.
- Search over stored CVEs, KEV entries, news and a **local mirror of the NVD CVE list**, with product aliases and match highlighting; JSON search endpoint.
- Remediation aggregation: Windows (MSRC) and Linux families: Debian (incl. Ubuntu, Raspberry Pi OS), Red Hat (incl. rebuild pointers), SUSE, Photon OS, Alpine, Amazon Linux.
- End-of-life detection and upgrade advisory with extended-support information; appliance-base advisory notes.
- Exploited / Now Critical view (KEV + EPSS) with filters, due-date cues and trending CVEs; home page "Briefing"; printable Weekly summary (no file output).
- RSS news aggregation with de-duplication, "Updated" and "Today" tagging and cross-source grouping.
- Browser-local watchlist of CVE ids and keywords, with JSON export/import.
- Source and dataset status page, including search-index health; attribution.
- Theme choice (Dark default, Light, System); search-engine configuration.

### 4.4 Out of scope (v3)
- Any LLM or AI-generated content.
- Linking to, scanning or inventorying any user infrastructure.
- User accounts, authentication, cookies, server-side personal data, administrative UI.
- Ticket, report or file export of any kind (CSV, PDF, downloads). The Weekly summary is an on-screen, printable HTML page only.
- Outbound feeds, webhooks, email digests or any push to another platform.
- macOS, network-device and application-level **remediation** beyond what MSRC and distribution sources publish. Search may **list** CVEs for such products, and the CVE page shows the CNA's stated affected versions and vendor references; neither is remediation advice.
- Vendor advisory connectors and shipped vendor advisory feeds; CSAF ingestion.
- CPE-dictionary product matching and bulk CVE List product matching (later phases, §3.4).
- Red Hat extended/layered streams; SUSE products other than SLES and openSUSE Leap; Alpine `edge`; openSUSE Tumbleweed.
- Non-English sources; New Zealand-specific sources; compliance-framework mapping (for example Essential Eight).

### 4.5 Copy rules (new)
- **CISA dates are advisory.** The KEV due date is labelled "Recommended remediation date (CISA)" and footnoted as a date CISA sets for US federal agencies, to be treated as a guide only. Chip words "overdue" and "due" are retained (owner decision).
- **No compliance or mandate language.** No text implies an organisational policy, obligation or compliance status.
- **CNA data is attributed.** Affected products are headed "Affected products (from the CNA)" and state that they are the CNA's statement, not remediation advice.
- **Absence is not safety.** Empty states never read as "not affected" unless a source says so (FR-03, N3-08).

---

## 5. Requirements Summary

### 5.1 Functional requirements

| ID | Requirement | Inputs → Outputs | Change from v2 |
|---|---|---|---|
| FR-01 | CVE lookup by ID | `CVE-YYYY-NNNN+` (case-insensitive, trimmed, extra leading zeros normalised) → `/cve/{ID}`; invalid → 400 with guidance; not in CVE List → 404. Entry points: header box (`/search`) and `/lookup` | Header box; normalisation recorded |
| FR-02 | CVE detail page | Verdict strip (CVSS, KEV, EPSS, platform status, affected-products count); numbered sections with jump list; canonical record, CVSS (NVD and CNA), CWE, KEV with "Recommended remediation date (CISA)" and due chip, EPSS, affected platforms with raw vendor product names, remediation per platform, **affected products (from the CNA)**, CVE-level vendor text, references; per-section source and retrieval time. When no OS platform rows exist the strip says "No OS packages recorded" linked to the platforms section | Strip, CNA products, wording (N3-08) |
| FR-03 | No-remediation state | "No vendor remediation published (as of <timestamp>)"; Alpine/Amazon: absence means "no entry", not "not affected"; a family whose sources all answered with no rows folds into one "No affected or fixed releases are recorded for: …" line with "Sources checked" | Fold recorded (TASK-038 notes) |
| FR-04 | EOL advisory | Platform past its security support end (endoflife.date `eolFrom`, or override) → muted upgrade notice with lifecycle source link; **where endoflife.date publishes an extended-support end (Ubuntu Pro ESM, SUSE LTSS), the notice adds "Extended security support (<programme>) available to subscribers until <date>"**; EOL verdict unchanged. `not_affected` platform → neutral line. Platform filter per R3-10 | Extended-support line (N3-15); filter |
| FR-05 | Appliance advisory | Once per platform family | Unchanged |
| FR-06 | Search | One query (≤ 200 characters) → collapsible groups in this order: **Stored CVEs** (cached CVEs: id, description, affected product names; contains 25, shows 5), **Known exploited (KEV)** (vendor, product, name, notes; contains 25, shows 5), **News** (headline, description; contains 10, shows 5, link to `/news`), **All CVEs (NVD index)** (mirror: id, description; newest first; contains 100, shows 10; total count stated; excludes rejected CVEs and ids already listed under Stored CVEs). Words ANDed within each alternative; aliases add alternatives (FR-18); a stored CVE id ranks first; **matched words highlighted**. A query wholly a valid CVE id redirects (303) to its page | KEV group, NVD index group, highlighting, counts |
| FR-07 | Exploited / Now Critical | (a) KEV additions in `KEV_WINDOW_DAYS` with EPSS, CVSS and due chip; (b) older CVE newly exploited; (c) EPSS risers; (d) **Trending in the news** (R3-11); filters `vendor`, `ransomware`, `due`, `since` (R3-08) | Columns, filters, trending |
| FR-08 | News feed | As v2, plus "Today" tag (display time zone) | Today tag |
| FR-09 | News filtering | As v2 | Unchanged |
| FR-10 | News de-duplication | As v2 | Unchanged |
| FR-11 | Watchlist | Star/unstar CVE; add keyword; highlights since last seen: KEV newly listed, EPSS move ≥ threshold, more remediations, platform now EOL, different last-modified time; **new CVE ids matching a watched keyword, read from the local mirror**. While the index is building, keyword changes are not highlighted and the page says why | Local data; building rule |
| FR-12 | Watchlist export/import | As v2 | Unchanged |
| FR-13 | Source status page | Per source, dataset and feed: status (ok / degraded / failing / stale / never / disabled / **building**), last success, last attempt, last error; `nvd_sync` row adds records held, mode and progress | `building` state; mirror row |
| FR-14 | Attribution | As v2; NVD notice retained on footer and `/about`; `/about` describes the local NVD copy | Mirror wording |
| FR-15 | Product/keyword search | Retired as a separate live path. Product and keyword search is served by FR-06's NVD index group and `GET /api/v1/keyword` (local) | **Superseded** |
| FR-16 | Briefing (home) | Heading, "Data synced" line, latest **8** KEV additions (id, vendor/product, date added, due chip), latest headlines (as many as fit beside the KEV panel: up to 12 sent, 8 without JavaScript, never fewer than 3); honest message when KEV is unsynced | Counts and balancing (R3-01) |
| FR-17 | CNA affected products | From the CVE.org record: vendor, product (or package name and collection URL), version or range (`version`, `lessThan`, `lessThanOrEqual`, `versionType`), status and default status, shown as "Affected products (from the CNA)" with source and retrieval time. None listed → "The CNA did not list affected products." | **New** |
| FR-18 | Product aliases | A query containing an alias term also searches the other terms of its alias group; "Also searched: …" lists them | **New** |
| FR-19 | Search index health | `/search` shows "Search index last updated <time>"; during the first backfill the NVD index group shows "Index still building (N of M records)" with any partial matches; after 24 h without a successful sync a stale notice appears on `/search`, the watchlist keyword section and `/sources` | **New** |
| FR-20 | Weekly summary | `/weekly`: R3-12 content; KEV additions and known-ransomware counts shown beside the previous 7 days ("13 added, 9 the week before"); due/overdue counts are current-status counts and carry no comparison; "No KEV data for the previous week" when KEV has never synced | **New** (ratified page + deltas) |

### 5.2 Non-functional requirements

| Area | Requirement | Change |
|---|---|---|
| Platform | linux/arm64 (Pi 4/5, 64-bit OS) and linux/amd64 | Unchanged |
| Resource budget | Steady-state memory ≤ 512 MB; idle CPU < 5% on Pi 4. **During `nvd_sync`, process peak memory (`VmHWM`) ≤ 256 MiB** | Sync ceiling added |
| Performance | Cached CVE page ≤ 500 ms server time; uncached bounded by a 15 s deadline (per-source timeout 10 s, SUSE 14 s). **Search (all groups, index complete) ≤ 500 ms server time on a Pi 4** | Keyword NFR replaced |
| Backfill | First full NVD backfill ≤ 60 minutes without an API key (expected ~40 minutes); resumable; visitors served throughout | **New** |
| Freshness | Mirror lags NVD by at most one sync interval (default 6 h) plus run time | **New** |
| Availability | Best-effort single node; stale-while-error | Unchanged |
| Retention | News 360 days; CVE cache indefinite (TTL 24 h); mirror holds every NVD record including rejected ones (rejected are not searchable) | Keyword cache removed |
| Accuracy | Remediation verbatim or structured vendor data only; CNA affected data shown as stated | CNA data |
| Accessibility | WCAG 2.1 AA; usable without JavaScript except watchlist, star, theme control and headline balancing; phone header and menu keyboard- and screen-reader-operable with current-page marker | Phone menu |
| Header (phone) | At 375 px the header is no taller than 171 px (its height before the Weekly link was added) | **New** |

---

## 6. Architecture Diagram (Textual)

```
                 ┌──────────────────────────────────────────────────────────┐
  Browser ─TLS──▶│ Edge (operator-provided; reference: Cloudflare)          │
  (localStorage: └───────────────────────────┬──────────────────────────────┘
   watchlist v2,                             │ Cloudflare Tunnel (outbound-only)
   theme)        ┌───────────────────────────▼──────────────────────────────┐
                 │ cloudflared (operator-managed, outside SecBrief)          │
                 └───────────────────────────┬──────────────────────────────┘
                                             │ HTTP :8080 (loopback / private network)
┌────────────────────────────────────────────▼─────────────────────────────────────────┐
│ SecBrief container (single process, uid 10001, read-only root FS, caps dropped)      │
│                                                                                      │
│  ┌──────────────┐   ┌──────────────────┐   ┌────────────────────────────────────┐    │
│  │ Web layer    │──▶│ Rate limiter     │──▶│ Lookup service                     │    │
│  │ HTML + JSON  │   │ per-IP + global  │   │ CVE.org first → fan-out → store    │    │
│  │ HTMX sections│   │ budgets; NVD     │   │ (+ CNA affected entries)           │    │
│  └──┬───────┬───┘   │ reserve for      │   └───────────────┬────────────────────┘    │
│     │       │       │ lookups          │                   │                         │
│     │       ▼       └────────┬─────────┘                   │                         │
│     │  ┌───────────────────┐ │                             │                         │
│     │  │ Search service    │ │ (local only: stored CVEs,   │                         │
│     │  │ aliases → FTS5    │ │  KEV, news, NVD index)      │                         │
│     │  └─────────┬─────────┘ │                             │                         │
│     │            │   ┌───────▼─────────────────────────────▼──────────────────────┐  │
│     │            │   │ Connectors (allow-listed HTTPS only)                       │  │
│     │            │   │ Per-CVE: CVE.org · NVD · MSRC · Ubuntu · Red Hat · SUSE ·   │  │
│     │            │   │          Photon · EPSS fallback                             │  │
│     │            │   │ Bulk:    KEV · EPSS · endoflife · Debian · Alpine · Amazon ·│  │
│     │            │   │          NVD CVE list (nvd_sync, paced, resumable)          │  │
│     │            │   └─────────────────────────────────────┬──────────────────────┘  │
│  ┌──▼────────────▼─────────────────────────────────────────▼──────────────────────┐  │
│  │ Storage: SQLite (WAL) + FTS5 — /data/secbrief.db                               │  │
│  │ cache tables · mirror tables (no FK) · NVD mirror + nvd_fts · news · sync_run  │  │
│  └──▲─────────────────────────────────────────────────────▲───────────────────────┘  │
│  ┌──┴───────────────┐                          ┌──────────┴───────────────┐          │
│  │ Scheduler        │── bulk syncs, prunes ───▶│ News ingester (RSS)      │          │
│  │ (11 jobs; heavy- │── KEV prefetch (≤50) ───▶│ dedupe · update · group  │          │
│  │  job lock)       │                          └──────────────────────────┘          │
│  └──────────────────┘                                                                │
└──────────────────────────────────────────────────────────────────────────────────────┘
   Volume: /data (database, optional feeds.yaml, lifecycle-overrides.yaml, aliases.yaml)
```

---

## 7. Components (Updated)

### 7.1 Web layer
- **Purpose:** Server-rendered HTML and a read-only JSON API.
- **Responsibilities:** Routing, validation (invalid input → 400 naming the parameter, never echoing the value), templates, security headers, vendored static assets, SEO head tags (R3-03).
- **Logic:** Slow CVE sections load through HTMX section endpoints, each with a `?wait=1` server-rendered path for visitors without JavaScript. Section endpoints never query upstream for a CVE that is not already stored. **Search is rendered in one response** (all groups are local); the v2 HTMX keyword section is removed.
- **Header (every page):** brand, navigation (Briefing, Exploited, News, Weekly, Watchlist, Sources, About), one search box (CVE id → redirect; anything else → `/search`), theme control.
- **Phone header (N3-11):** below **600 px** viewport width the navigation links move into a native `<details class="nav-menu">` whose `<summary>` reads "Menu" and names the current page (for example "Menu — Weekly"). It opens and closes without JavaScript, is reachable by keyboard, and the open list keeps `aria-current="page"` on the current link. The search box and theme control remain visible outside the menu. At 600 px and wider the navigation renders as today and the `<details>` wrapper is presented open with its summary hidden. No inline script or style (CSP unchanged apart from N3-13).
- **Theme control (N3-12):** one native `<button>` cycling **Dark → Light → System**, its accessible name stating the current choice ("Theme: Dark"). Stored values `dark` | `light` | `system` in `secbrief-theme`; absent or invalid = `dark`. `system` follows `prefers-color-scheme` and reacts to OS changes while the page is open. `/static/theme.js` (external, in `<head>`, before first paint) applies the choice; without JavaScript the site is dark. Contrast tests cover both palettes; nothing new is sent to the server.
- **Match highlighting (N3-14):** search result text is escaped first, then words matching any searched term (after alias expansion, case-insensitive, whole-token prefix match consistent with FTS tokenisation) are wrapped in `<mark>`. Highlighting operates on the escaped string only and never introduces any other markup. `<mark>` colours meet AA in both themes.
- **Headline balancing (R3-01):** `/static/balance.js` hides headlines from the end until the news panel is no taller than the KEV panel (minimum 3).
- **Changes from v2:** header search, Briefing, theme, SEO, phone menu, highlighting, one-response search.

### 7.2 Rate limiter
- **Per-client-IP:** 60 requests/min (`RATE_LIMIT_PER_MIN`); 10 uncached CVE lookups/min (`LOOKUP_MISS_LIMIT_PER_MIN`). Search requests are local and count only against the 60/min limit. In memory, bounded to 10,000 clients. `/healthz` and `/static/` exempt.
- **Global per-source budgets** (in memory, single worker):

| Source | Budget | Basis |
|---|---|---|
| NVD | 5 / 30 s without key; 50 / 30 s with key (rolling window) | Published by NVD; shared by per-CVE lookups and `nvd_sync` |
| NVD — `nvd_sync` reserve rule | The sync may take a slot only if, after taking it, at least **2** slots (no key) or **25** slots (with key) remain in the current window. Effective sync ceiling: **3 / 30 s** without key, **25 / 30 s** with key | Lookups always have headroom and never wait for the sync |
| MSRC | 60 / min | Self-imposed |
| Ubuntu, Red Hat, SUSE, Photon | 30 / min each | Self-imposed |
| News feeds | 60 / min across all feeds | Self-imposed |
| CVE.org, EPSS fallback, bulk downloads | No budget (bulk: one request per dataset per day) | — |

- **Logic:** Lookups take NVD slots first-come within the window; the sync checks the reserve before every request and, if it cannot proceed, waits until the window frees a slot. Empty budget for a lookup → stored data with "Source busy — showing data from <time>".
- **Client IP derivation:** as v2 (socket peer; `CLIENT_IP_HEADER` honoured only from `TRUSTED_PROXIES`; right-most untrusted entry; malformed → peer).
- **Changes from v2:** keyword sub-budget and per-IP keyword counting removed; sync reserve rule added.

### 7.3 Lookup service
- **Responsibilities:** Validate → per-source freshness (TTL 24 h) → CVE.org first (decides 404) → remaining due sources concurrently within the 15 s deadline → normalise → persist → copy mirror rows (Debian, Alpine, Amazon) → render.
- **CNA affected entries (N3-04):** when the CVE.org record is fetched, the CNA container's `affected[]` array is parsed and **replaces** that CVE's rows in `cve_cna_affected` in the same transaction as the record. Each `versions[]` element becomes one row; an `affected[]` entry with no `versions[]` becomes one row carrying only its `defaultStatus`. Vendor and product strings are stored as plain text (trimmed, ≤ 200 characters each, control characters removed). At most **500 rows per CVE**; beyond that the page states "The CNA listed more entries than are shown; see the CVE record". Existing cached CVEs gain rows at their next CVE.org refresh (≤ 24 h after next view); there is no bulk back-fill. ADP containers (for example CISA-ADP) are **not** read in v3.
- **Logic:** as v2 (5-minute failure back-off, coalescing, partial success normal).
- **Changes from v2:** CNA affected parsing.

### 7.4 Source connectors
Common interface: `fetch(cve_id)` (per-CVE) or `sync()` (bulk), returning records tagged with `source_id`, `source_url`, `retrieved_at`.

| Connector | Data | Access pattern | Notes |
|---|---|---|---|
| CVE.org (CVE Services API) | Canonical record, CNA CVSS, references, dates, **CNA `affected[]`** | Per-CVE, first | Decides 404 |
| NVD API 2.0 — per-CVE | NVD CVSS, CWE, CPE | Per-CVE | Optional key |
| **NVD API 2.0 — CVE list (`nvd_sync`)** | id, English description, published, last modified, vulnStatus, primary CVSS | **Bulk paged** (§7.12) | Replaces `keywordSearch` |
| MSRC Security Update Guide API | Windows products/builds, KBs, mitigations, workarounds, FAQ, exploitability | Per-CVE (2 calls) | — |
| Debian Security Tracker | Per-release status/fixed version | Bulk daily → `debian_tracker` | — |
| Ubuntu Security | Per-release status, fixes, USNs | Per-CVE | Slow when cold |
| Red Hat Security Data API | RHEL base releases, errata, packages, mitigation, statement | Per-CVE | Base `RHEL N` only |
| SUSE CSAF VEX | SLES, openSUSE Leap, LTSS rows | Per-CVE, 14 s, 10 MB cap | — |
| Photon OS OpenVEX | Per-release status and fixes | Per-CVE | — |
| Alpine secdb | Fixed versions per branch | Bulk daily → `alpine_secfixes` | Fixes only |
| Amazon Linux updateinfo | AL2/AL2023 ALAS | Bulk daily → `amazon_alas` | Checksum, size, host controls |
| CISA KEV | Catalogue | Bulk every 6 h | — |
| FIRST EPSS | Score and percentile | Bulk daily + per-CVE fallback | — |
| endoflife.date | Lifecycle dates **incl. extended-support end** | Bulk daily | N3-15 |

**Platform family mapping rules and lifecycle rules:** as Design-v2 §7.4 (Debian family, Red Hat family incl. rebuild pointers, SUSE SLES/Leap/LTSS, Alpine and Amazon fixes-only, Windows edition rule; "security support end" = endoflife.date `eolFrom`; EOL derived at read time; `lifecycle-overrides.yaml` is a gap filler requiring a vendor source URL).

**Extended support (N3-15):** the lifecycle sync also stores endoflife.date's extended-support end date per release where published (`lifecycle.extended_end`; field per P-09). Rendering: Ubuntu → "Ubuntu Pro (ESM)"; SLES → "SUSE LTSS"; other products → no line in v3. The EOL verdict, banner state and lifecycle source link are unchanged; the line is informational and states the programme requires a subscription. Overrides do not set `extended_end`.

### 7.5 News ingester
As Design-v2 §7.5 (conditional polling, sanitisation, ≤ 300-character descriptions, identity, update detection, CVE extraction, grouping with roundup rule, https only, allow-list from enabled feeds, 5 MB / 300-entry caps, `/data/feeds.yaml` replaces the shipped file, restart to apply), plus the "Today" tag (R3-06).

### 7.6 Seed news sources
Unchanged from Design-v2 §7.6 (16 seeds, all enabled). **Rule for owner-added feeds:** vendor advisory feeds may be added locally through `/data/feeds.yaml` with category `Vendor`; such items are excluded from trending (R3-11) and appear in home-page headlines like any other feed.

### 7.7 Scheduler
- **Jobs (11):** `kev_sync` (6 h); **`nvd_sync` (every `NVD_SYNC_HOURS`, default 6)**; daily: `epss_sync`, `lifecycle_sync`, `debian_sync`, `alpine_sync`, `amazon_sync`, `epss_prune`, `news_purge`, `sync_run_prune` (30 days); `news_poll` every `NEWS_POLL_MINUTES`. **`keyword_prune` removed.**
- **Heavy-job lock (new):** `nvd_sync`, `epss_sync`, `debian_sync`, `alpine_sync` and `amazon_sync` never run concurrently; a job finding the lock held waits and runs when it is released. This keeps peak memory and SQLite write-lock time from stacking. `nvd_sync` releases and re-acquires the lock **between pages**, so a daily bulk job is delayed by at most one page.
- **KEV prefetch:** as v2 (≤ 50 per sync, within window).
- **Start-up:** overdue jobs run once, staggered 30 s apart. If `nvd_sync_state.mode = backfill`, the backfill resumes from its saved position.

### 7.8 Storage
SQLite (WAL, FTS5), `/data/secbrief.db`; Alembic migrations applied at start-up. See §9.

### 7.9 Watchlist (client-side module)
- **Storage:** unchanged single key `secbrief.watchlist.v2` (schema as Design-v2 §7.9).
- **CVE change detection:** unchanged (`/api/v1/cve/summary`, ≤ 50 ids; up to 3 `refresh_due` records refreshed per visit).
- **Keyword change detection (N3-09):** `GET /api/v1/keyword/summary?k=` (≤ 20 keywords) returns, per keyword, the **newest 200** matching CVE ids from the local mirror (aliases applied, rejected excluded), plus `index` state. **No per-keyword refresh calls**; `refresh_due` is always `false` (field kept for compatibility).
- **Building rule:** while `index.state` is `building`, new-id highlighting is suspended and the keyword section says "Search index still building (N of M); changes will show when it completes". `seen_ids` are not modified.
- **Re-baseline on switch-over:** the first time a keyword summary is read from a **complete** index, any `seen_ids` value is treated as stale if the stored keyword has no `index_baseline_at`; the client sets `seen_ids` to the current ids and `index_baseline_at` to now, without highlighting. This prevents a flood of "new" ids caused by the change of data source. `index_baseline_at` is an additive optional field in each keyword object; v2 files without it remain valid.
- **Export/import:** unchanged; keyword rules per §7.10.
- **Code:** `static/watchlist-core.js` (pure logic, Node-tested) and `static/watchlist.js`.

### 7.10 Search service (rewritten)
- **Purpose:** Answer one free-text query from local data only. No upstream call on any search path.
- **Input rules:** query trimmed, ≤ 200 characters (else 400); split into ≤ 10 words; each FTS term double-quoted and bound as a parameter. **Keyword eligibility** (for the NVD index group, `/api/v1/keyword` and watched keywords): 2–64 characters after trimming and collapsing spaces, ≤ 4 words, letters, digits, space, `.`, `-`, `_`. An ineligible query still searches Stored CVEs, KEV and News, and the NVD index group says why it was skipped.
- **Alias expansion (§7.13):** produces up to **8 alternatives** (the query as typed first). Each alternative's words are ANDed; alternatives are ORed. Applies to all four groups.
- **Groups and sources:**

| Group | Source | Matching | Contains / shows | Order |
|---|---|---|---|---|
| Stored CVEs | `cve_fts` | id, description, affected product names | 25 / 5 (total stated) | Exact id first, then FTS rank |
| Known exploited (KEV) | `kev` | case-insensitive contains on `vendorProject`, `product`, `vulnerabilityName`, `notes`; all words of an alternative must match within the row's combined fields; `%` and `_` literal | 25 / 5 (total stated) | Date added, newest first |
| News | `news_fts` | headline, description | 10 / 5, link to `/news?q=` | FTS rank |
| All CVEs (NVD index) | `nvd_fts` joined to `nvd_cve` | id, description; `is_rejected = 0` | 100 / 10 (total stated; "showing newest 100 of N — refine the query") | Published, newest first |

- **De-duplication:** ids shown under Stored CVEs are excluded from the NVD index group.
- **Disclosure (NVD index group):** "Matches from NVD descriptions — may include unrelated CVEs and miss CVEs that do not name the product."
- **Index state (FR-19):** the group header shows "Search index last updated <time>"; `building` shows "Index still building (N of M records)" above any partial results; `stale` shows the stale notice (§7.14).
- **Output:** each row: CVE id link, published date, severity (NVD index group: NVD primary severity), description text escaped then highlighted (§7.1). KEV rows also show vendor, product and due chip.
- **Retired:** NVD `keywordSearch`, `keyword_query`/`keyword_hit` cache, 6 h TTL, coalescing, keyword sub-budget, 5-minute keyword back-off, `/search/section/nvd`, `keyword_prune`.

### 7.11 Platform-section presentation
As Design-v2 §7.11, plus the platform filter (R3-10), the fold line (FR-03) and muted EOL notices (R3-13).

### 7.12 NVD mirror and `nvd_sync` (new) [DC3-13]
- **Endpoint:** NVD API 2.0 CVE endpoint, `resultsPerPage` = `NVD_PAGE_SIZE` (default **2,000**, the API maximum; reducible per P-06), `startIndex` paging, `noRejected` **not** used (rejected records are stored and flagged so an exact lookup state is consistent).
- **Fields stored:** `cve_id`, English description (first `lang = en` entry; empty if none), `published_at`, `last_modified_at`, `vuln_status`, `is_rejected` (`vuln_status = Rejected`), primary CVSS (first available of v4.0, v3.1, v3.0, v2 from metrics of type `Primary`; else first `Secondary`): `cvss_version`, `cvss_score`, `cvss_severity`; `synced_at`. Nothing else is kept (no CPE, configurations, references).
- **Backfill (mode `backfill`):**
  1. On first run, record `backfill_started_at` = now (UTC) and request page 0 to learn `totalResults` (M).
  2. Request pages by `startIndex` in order, honouring the reserve rule (§7.2). Each page: parse, validate (count and id format), upsert into `nvd_cve`, maintain `nvd_fts` for the page's rows, update `next_start_index` and `records_held` — **one transaction per page**, then pause 0.1 s.
  3. A failed page is retried up to **3** times at 30 s, 60 s and 120 s; then the run ends `failed`, keeping `next_start_index`. The next run (or start-up) resumes from it.
  4. When `startIndex ≥ totalResults` the mode becomes `incremental` and `last_window_end = backfill_started_at` (**backfill-start rule**: records published or changed during the crawl are picked up by the first incremental run).
- **Incremental (mode `incremental`):**
  1. `window_start = last_window_end − 1 hour` (overlap absorbs clock skew; upserts are idempotent); `window_end = run start time`.
  2. The span is split into consecutive windows of **≤ 120 days** (NVD's maximum for `lastModStartDate`/`lastModEndDate`), processed oldest first, each paged at `NVD_PAGE_SIZE`.
  3. After each window succeeds, `last_window_end` advances to that window's end; a failure keeps progress and the next run continues from it.
- **Memory (NFR):** each page is processed and released before the next is requested; no page data is retained across pages. Target process peak ≤ 256 MiB during the sync (P-06).
- **FTS maintenance:** `nvd_fts` is an external-content FTS5 table over `nvd_cve` (`cve_id`, `description`) using the same tokeniser configuration as `cve_fts`. Rows are written in the page transaction; rejected records are removed from (or never inserted into) `nvd_fts`.
- **Validation pass:** a page whose `vulnerabilities` count does not match the expected count for its position, or that contains a malformed id, is refused (counts as a failure).
- **Records and status:** every run writes `sync_run`; `nvd_sync_state` holds the resumable position and is read by `/sources` and the search page.
- **Allow-list:** `services.nvd.nist.gov` (already allow-listed).

### 7.13 Product aliases (new) [DC3-25]
- **Files:** shipped `config/aliases.yaml`; optional `/data/aliases.yaml`.
- **Format:**

```yaml
version: 1
groups:
  - id: connectwise-screenconnect          # unique, [a-z0-9-], ≤ 64
    terms: ["screenconnect", "connectwise control"]
    source: "https://…"                    # https URL evidencing the relationship
    note: "ConnectWise renamed Control to ScreenConnect"   # optional, ≤ 200
  - id: example-disabled
    disable: true                          # /data only: removes a shipped group by id
```

- **Term rules:** 2–8 terms per group; each term meets the keyword eligibility rules (§7.10); terms are compared lower-cased; a term that is a single common English word is not allowed on its own (for example `exchange`, `control`, `gateway`) — use a qualified form (`exchange server`).
- **Merge rule (exception to D-14):** groups from `/data/aliases.yaml` are added to the shipped groups. A `/data` group with the **same `id`** as a shipped group replaces it; `disable: true` removes it. Shipped groups are otherwise kept. (`feeds.yaml` and `lifecycle-overrides.yaml` keep the replace rule.)
- **Validation:** at start-up; an invalid file stops the application (as D-14); a term may appear in only one group after merging (conflict = invalid). Limits: ≤ 2,000 groups, ≤ 64 KB per file. Changes apply after a **restart**.
- **Expansion:** a query word sequence equal to any term of a group (whole words, case-insensitive) produces alternatives with that sequence replaced by each other term in the group. Multiple groups may apply; alternatives are capped at 8 (query as typed first, then by group order). An unknown term causes no expansion. The page and the JSON response list the extra terms ("Also searched: screenconnect").
- **Content:** inclusion criteria and coverage in Appendix B; the initial set is compiled and verified as a build task and reviewed by the owner before shipping.

### 7.14 Mirror health (new) [DC3-26]
- **States for `nvd_sync` on `/sources`:** `never` (no run), `building` (backfill not complete; shows "N of M records"), `ok` (last run succeeded and last success ≤ 24 h ago), `failing` (latest run failed, last success ≤ 24 h ago), `stale` (no successful run for > **24 h**). The row also shows records held, mode, last success, last attempt, last error.
- **Stale notice:** "Search index last updated <time> — updates have been failing; results may be missing recent CVEs." Shown on `/search` (NVD index group header), on the watchlist keyword section and on `/sources`. The `index` object in JSON responses carries `stale: true`.
- **Threshold:** 24 h (four missed runs at the default interval); fixed in code, not a setting.

---

## 8. Data Flow (Updated)

### 8.1 CVE lookup (on demand)
1. Validate and normalise the id (`^CVE-\d{4}-\d{4,}$`, extra leading zeros removed); `/lookup?cve=` and a `/search` query that is wholly an id redirect (303) to `/cve/{ID}` built by `cve_path()`.
2. Per-IP limits.
3. All sources fresh → render from storage.
4. CVE.org (if due) → 404 if not in the CVE List; otherwise parse record **and CNA `affected[]`**.
5. Other due per-CVE sources concurrently within budgets (NVD slots taken first-come; the sync reserve guarantees headroom) and the remaining deadline.
6. Normalise → persist with source metadata (CNA affected rows replaced in the same transaction) → copy mirror rows (Debian, Alpine, Amazon).
7. Lifecycle join (read-time EOL; extended-support line) → family grouping, appliance note, banners, platform filter.
8. CVE.org data (incl. CNA affected products) renders immediately; NVD and platform sections load via HTMX (`?wait=1` without JavaScript).

### 8.2 Bulk syncs
As v2: scheduler → `sync()` → conditional download → streaming parse → validation pass → upsert; EPSS and Debian chunked commits (25,000 rows, 0.1 s); Alpine and Amazon per branch/release; every run writes `sync_run`. **All bulk jobs take the heavy-job lock (§7.7).**

### 8.3 Exploited / Now Critical
As v2, plus filters (R3-08), due chips (R3-07) and trending (R3-11: `news_item` last 7 days → `news_item_cve` → exclude roundups and category Vendor → `HAVING count(distinct source) ≥ 2` → join `kev`, `epss_latest` → top 10).

### 8.4 News
As v2, plus "Today" evaluated at render time in the display time zone.

### 8.5 Search (rewritten)
1. `/search?q=` (or `/api/v1/search?q=`) → length check (≤ 200) → wholly a CVE id → 303 (HTML only; JSON returns the id in the stored group if cached and in the NVD index group otherwise).
2. Alias expansion → up to 8 alternatives.
3. Four local queries (Stored CVEs, KEV, News, NVD index if eligible) → de-duplicate NVD index against Stored CVEs.
4. Read `nvd_sync_state` → index state (`building` / `ok` / `stale`) and "last updated".
5. Render groups; escape then highlight; no upstream call.

### 8.6 NVD mirror sync (new)
Scheduler (interval or start-up resume) → heavy-job lock → read `nvd_sync_state` → backfill page loop **or** incremental windows (≤ 120 days each) → per page: NVD reserve check → request → validate → one transaction (upsert `nvd_cve`, maintain `nvd_fts`, advance state) → release lock between pages → `sync_run` record.

### 8.7 Weekly summary
`/weekly` → in-memory cache (5 min) → stored queries: this week's KEV additions (display time zone, last 7 days), **previous 7 days' additions and known-ransomware counts**, due-status counts over this week's additions, top vendors, EPSS movers, trending, ACSC alerts → render (screen and print).

---

## 9. Data Model (Updated)

### 9.1 Entities

| Entity | Key attributes | Relationships | Status |
|---|---|---|---|
| `cve` | `cve_id` PK, description, cna, published_at, last_modified_at, state, cached_at | 1–N metric, reference, remediation, affected_platform, source, cwe, advisory, vendor product, **cna affected** | v1 |
| `cve_metric`, `cve_reference` | As v2 | N–1 cve | v1 |
| `cve_source`, `cve_cwe`, `cve_advisory`, `affected_vendor_product` | As v2 | N–1 cve | v2 |
| `platform`, `affected_platform`, `remediation` | As v2 | As v2 | v1 |
| `lifecycle` | product, release, support_end, security_end, is_eol, source_url, origin, **`extended_end` (date, nullable)** | 1–N platform | **Column added (N3-15)** |
| `debian_tracker`, `alpine_secfixes`, `amazon_alas` | As v2 | No FK (mirror) | v2 |
| `kev`, `epss_latest`, `epss_snapshot` | As v1 | — | v1 |
| `news_source`, `news_item`, `news_group`, `news_item_cve` | As v1 | As v1 | v1 |
| `sync_run` | As v1 | — | v1 |
| **`cve_cna_affected`** | id PK, `cve_id` FK → cve (cascade delete), `ordinal`, `vendor`, `product`, `package_name`, `collection_url`, `version`, `less_than`, `less_than_or_equal`, `version_type`, `status` (affected / unaffected / unknown), `default_status`, `source` (`cna`) | N–1 cve | **New (N3-04)** |
| **`nvd_cve`** | `cve_id` PK, description, published_at, last_modified_at, vuln_status, is_rejected, cvss_version, cvss_score, cvss_severity, synced_at | **No FK** (mirror) | **New (N3-01)** |
| **`nvd_fts`** | FTS5 external content over `nvd_cve` (`cve_id`, `description`) | — | **New** |
| **`nvd_sync_state`** | single row: mode (`backfill`/`incremental`), backfill_started_at, next_start_index, total_results, records_held, last_window_end, last_success_at, last_attempt_at, last_error | — | **New** |
| `keyword_query`, `keyword_hit` | — | — | **Dropped (N3-02)** |
| `cve_fts`, `news_fts` | As v1 | — | v1 |

### 9.2 Storage model and rules
- Mirror tables (including `nvd_cve`) hold bulk data with no FK to `cve`; a lookup does not copy NVD mirror rows into `cve` (the per-CVE NVD connector remains the source for the CVE page's NVD section).
- `nvd_cve` rows are never added to `cve_fts`; Stored search and NVD index search stay separate and are de-duplicated at query time.
- `cve_cna_affected` is replaced per CVE on each CVE.org fetch; its schema does not depend on the per-CVE source, so a later bulk CVE List load (§3.4) can fill it.
- All timestamps UTC; displayed in `DISPLAY_TZ` ("Today", due status and weekly windows use the display time zone).

### 9.3 Indexes (additions)
`cve_cna_affected(cve_id)`; `cve_cna_affected(lower(vendor), lower(product))` (prepares later product matching); `nvd_cve(published_at)`; `nvd_cve(last_modified_at)`. `news_item_cve` primary key already serves trending (R3-11). Indexes on `keyword_hit` and `keyword_query` are dropped with their tables.

### 9.4 Changes from v2
Three migrations, applied automatically at start-up:
1. **Mirror (N3-01):** create `nvd_cve`, `nvd_fts`, `nvd_sync_state` (additive).
2. **CNA and lifecycle (N3-04, N3-15):** create `cve_cna_affected`; add `lifecycle.extended_end` (additive).
3. **Retire keyword cache (N3-02):** drop `keyword_query` and `keyword_hit`. Applied only in the search switch-over task, after the mirror is verified (§16). Downgrade recreates both tables empty.

### 9.5 Browser storage inventory (new)

| Key | Contents | Written by | Sent to server |
|---|---|---|---|
| `secbrief.watchlist.v2` | Watched CVE ids and keywords (§7.9) | `watchlist.js` | Only as read-only summary requests listing ids or keywords |
| `secbrief-theme` | `dark` / `light` / `system` | `theme.js` | Never |

No other browser storage is used. No cookies.

---

## 10. Security Architecture (Updated)

| Control | Design | Change |
|---|---|---|
| Authentication / authorisation | None — public, read-only. No administrative UI; configuration via environment variables and files in `/data` only | Unchanged |
| Transport and edge | TLS, HSTS, WAF and DDoS at the operator's edge (reference: Cloudflare Tunnel); app on plain HTTP on loopback/private network only | Unchanged |
| Input validation | CVE id regex; search ≤ 200 characters (else 400); FTS terms double-quoted (≤ 10, ANDed per alternative) and bound as parameters; keyword eligibility per §7.10; KEV search uses bound `LIKE` parameters with `%`/`_` escaped; filter values enumerated or bounded (§13.4); page 1–10,000; summary ≤ 50 ids, keyword summary ≤ 20 | KEV and alias rules |
| Output encoding | Upstream content untrusted; RSS to plain text; Red Hat text escaped; MSRC HTML through `nh3`; template auto-escaping; NVD and CNA strings stored as plain text and escaped; **highlighting wraps `<mark>` around substrings of already-escaped text and emits no other markup** | Highlighting, CNA |
| Redirects | `/lookup` and `/search` build `Location` from the parsed id via `cve_path()`; no request text is reflected | **Recorded (R3-05)** |
| Browser headers | `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, minimal `Permissions-Policy`. HTMX `allowEval:false`, `allowScriptTags:false`; no inline scripts or styles. HSTS at the edge | **`form-action 'self'` (N3-13)** |
| Indexing | `noindex` everywhere when `SECBRIEF_PUBLIC_URL` is unset; otherwise per R3-03 | Recorded |
| SSRF prevention | Users never supply URLs; outbound hosts limited to connector hosts and enabled feeds; redirects within the allow-list; https only. Alias `source` URLs are data only and are never fetched | Alias note |
| Abuse protection | §7.2 limits; per-IP state bounded (10,000 clients). **Search causes no upstream traffic**, so the v2 keyword-quota threat is removed | Simplified |
| Bulk input safety | As v2, plus NVD pages: https to `services.nvd.nist.gov` only, response size cap **50 MB per page**, count and id validation before write | NVD page cap |
| Configuration files | `aliases.yaml` parsed with a safe YAML loader, size and count limits, validated at start-up | New |
| Secrets | Optional NVD key via environment only; redacted from logs and tracebacks | Unchanged |
| Container hardening | uid 10001; read-only root FS; writable `/data` only; all capabilities dropped; `no-new-privileges`; healthcheck | Unchanged |
| Supply chain | Hash-pinned dependencies (`uv.lock`); Dependabot; `pip-audit`; **Bandit (CI fails on findings) and CodeQL**; Trivy (fixable CRITICAL fails); vendored front-end assets with verified hashes | Static analysis recorded |
| Privacy | No cookies, analytics or tracking. Client IPs not logged; per-IP limiter state in memory only. Watchlist and theme never leave the browser except read-only summary requests. No outbound push to any platform | Theme, standalone |
| Data integrity | Every displayed fact carries source and retrieval time; no content generation | Unchanged |

**Threat model (changes from v2):**
- *Upstream quota exhaustion via search:* **removed** — search is local.
- *Sync starving lookups:* mitigated by the reserve rule (§7.2).
- *Large or hostile NVD page:* size cap, validation before write, plain-text storage and escaping.
- *Highlighting as an injection vector:* escape-then-mark on the server; tests with hostile descriptions and queries.
- *Alias file abuse (local operator only):* size and count limits; invalid file stops start-up.
- *Watchlist privacy:* unchanged.

---

## 11. Non-Functional Architecture (Updated)

### 11.1 Design

| Area | Design | Change |
|---|---|---|
| Performance | Cache-first lookups; local search over FTS5 with bounded result sets; HTMX progressive CVE sections | Search local |
| Scalability | Single node, single worker | Unchanged |
| Reliability | Stale-while-error; idempotent jobs; validation before bulk writes; chunked commits (non-atomic); resumable NVD sync; heavy-job lock; automatic migrations | Updated |
| Backup and restore | **Rule (N3-07):** every table in `/data/secbrief.db` is rebuildable from public sources. A full rebuild costs one NVD backfill (≤ 60 minutes without a key) plus the first fill of the other datasets (~5 minutes); cached CVE pages refill on demand. The only owner-authored content in `/data` is `feeds.yaml`, `lifecycle-overrides.yaml` and `aliases.yaml`. The watchlist and theme live in the browser, not the volume (use watchlist export). **Backup:** stop the container and copy the volume (or the three config files only, accepting a rebuild), or use SQLite online backup. **Restore:** as v2 — create the database as the app user via a one-off container running as uid 10001 with the backup bind-mounted read-only. **Rebuild:** stop, delete `secbrief.db*` (keep the config files), start; `/sources` and `/search` show `building` until complete. Procedure in README, tested | Rewritten |
| Storage endurance | WAL; batched writes; USB SSD or external drive recommended on Pi (disk size is not a constraint; P-07) | Restated |
| Observability | JSON logs to stdout (no client IPs, secrets redacted); `/healthz`; `/sources` incl. `nvd_sync`; `sync_run` 30 days | Mirror health |
| Resource budget | ≤ 512 MB steady state; `nvd_sync` peak ≤ 256 MiB (§7.12, P-06); streaming parsers elsewhere | Sync ceiling |

### 11.2 Configuration file behaviour

| File | `/data` behaviour | Validation | Applies |
|---|---|---|---|
| `feeds.yaml` | Replaces the shipped file entirely | Start-up; invalid stops the app | After restart |
| `lifecycle-overrides.yaml` | Replaces the shipped file entirely | Start-up; invalid stops the app | Next daily lifecycle sync |
| `aliases.yaml` | **Merges** with the shipped file by group `id` (§7.13) | Start-up; invalid stops the app | After restart |

### 11.3 Measured (from Design-v2; x86-64 container, 2026-12-12; Pi 4 from TASK-020)

| Measure | Value |
|---|---|
| Idle memory | ~70–100 MiB (x86); 149–153 MiB resident (Pi) |
| Peak memory, largest v2 sync (Debian first load) | 197.5 MiB (x86); 197.6 MiB (Pi) |
| Database after full sync (v2) | ~160 MB |
| First full fill after cold start (v2) | ~5 minutes |
| Cached CVE page (Pi) | 80–91 ms |
| NVD mirror disk, backfill time and peak memory | **To be measured — P-06, P-07, P-08** |

---

## 12. Technology Stack (Updated)

| Layer | Choice | Change |
|---|---|---|
| Language | Python 3.12 minimum; shipped image 3.13 | — |
| Web | FastAPI + Uvicorn (single worker; proxy headers disabled) | — |
| UI | Jinja2 + vendored HTMX 2.x + first-party JavaScript (`watchlist*.js`, `theme.js`, `balance.js`, `sections.js`, `regions.js`) | Scripts recorded |
| HTTP client | httpx (async) | — |
| RSS | feedparser | — |
| Sanitisation | nh3 | — |
| XML (Amazon) | Standard-library `iterparse` with input controls | — |
| YAML | Existing safe loader used for `feeds.yaml` (also for `aliases.yaml`) | — |
| Scheduling | APScheduler (in-process) | — |
| Database | SQLite (WAL, FTS5), SQLAlchemy Core, Alembic | — |
| Dependency management | `uv` with `uv.lock`, hash-pinned exported requirements | — |
| Test tooling | pytest; Node 20+ test runner for first-party JavaScript | — |
| Static analysis | ruff, mypy strict, Bandit (CI-blocking), CodeQL | CodeQL recorded |
| Container, registry, CI | Buildx multi-arch; GHCR `ghcr.io/bbultitude/secbrief`; GitHub Actions | — |

**No new runtime dependency is introduced by v3.** The NVD page is parsed with the standard-library JSON parser one page at a time; if P-06 shows a 2,000-record page cannot meet the memory ceiling, the page size is reduced (§7.12), not a streaming parser added. Any proposal to add a dependency goes back to the owner.

---

## 13. API Design (Updated)

### 13.1 HTML routes

| Route | Purpose | Change |
|---|---|---|
| `GET /` | Briefing: 8 KEV additions, balanced headlines (FR-16) | R3-01 |
| `GET /lookup?cve=` | Normalise; 303 to `/cve/{ID}`; 400 with guidance | — |
| `GET /cve/{cve_id}?platform=` | CVE detail page incl. CNA affected products; optional family filter (400 on unknown) | R3-10, N3-04 |
| `GET /cve/{cve_id}/section/nvd`, `/section/platforms` | HTMX sections; `?wait=1`; honour `platform` | — |
| `GET /search?q=` | Four local groups (FR-06); CVE id → 303 | Rewritten |
| ~~`GET /search/section/nvd?q=`~~ | **Removed** (returns 404) | N3-02 |
| `GET /exploited?vendor=&ransomware=&due=&since=` | Exploited / Now Critical with filters and trending | R3-08, R3-11 |
| `GET /news?region=&category=&source=&q=&page=` | One row per group, 20 per page; Today tag | R3-06 |
| `GET /weekly` | Weekly summary (screen and print) with week-on-week counts | R3-12, N3-10 |
| `GET /watchlist` | Watchlist (CVE ids and keywords) | Local keyword data |
| `GET /sources` | Source, dataset, feed and search-index health | `nvd_sync` row |
| `GET /about` | Providers, NVD notice and local-copy statement, CVE trademark, disclaimer | Wording |
| `GET /robots.txt`, `GET /sitemap.xml` | Per R3-03 | R3-03 |

### 13.2 JSON API (read-only, versioned)

| Endpoint | Response | Change |
|---|---|---|
| `GET /api/v1/cve/{cve_id}` | Normalised record, `stale`, per-source `source_status`; **`cna_affected[]`** (`vendor`, `product`, `package_name`, `collection_url`, `version`, `less_than`, `less_than_or_equal`, `version_type`, `status`, `default_status`) and `cna_affected_truncated` | Additive |
| `GET /api/v1/cve/summary?ids=` | As v2 plus `kev_due_date` | Additive (R3-07) |
| **`GET /api/v1/search?q=`** | See below | **New (N3-14)** |
| `GET /api/v1/keyword?q=` | `keyword`, `also_searched[]`, `total_results`, `retrieved_at` (index last success), `stale`, `status` (`ok` / `building` / `stale`), `index{}`, `hits[]` (newest 200: `cve_id`, `published_at`, `description`, `cvss_severity`). Local data only | Source changed; fields added |
| `GET /api/v1/keyword/summary?k=…` | ≤ 20 keywords; per keyword: `cached` (true once the index holds records), `retrieved_at`, `refresh_due` (always `false`), `cve_ids[]` (newest 200); top-level `index{}`. Local data only | Source changed; `index` added |
| `GET /api/v1/kev?days=&vendor=&ransomware=&due=&since=` | Items as v2; `filters{}` echoing accepted filters | R3-08 |
| `GET /api/v1/news?…` | Paginated news | — |
| `GET /api/v1/sources/status` | Health incl. `nvd_sync` (state, records_held, total_results, mode, last success/attempt/error) | Additive |
| `GET /healthz` | `200 {"status":"ok"}` or `503` (the mirror state never makes health fail) | Rule stated |

**`/api/v1/search` response** (plain text values only, no markup; same limits as the HTML page):

```json
{
  "query": "screenconnect",
  "also_searched": ["connectwise control"],
  "index": {"state": "ok", "records_held": 447814, "total_results": 447814,
            "last_success_at": "2026-12-16T06:00:00Z", "stale": false},
  "groups": {
    "stored_cves": {"total": 3,  "items": [{"cve_id": "", "published_at": "", "description": ""}]},
    "kev":         {"total": 4,  "items": [{"cve_id": "", "vendor": "", "product": "", "name": "",
                                            "date_added": "", "due_date": ""}]},
    "news":        {"total": 7,  "items": [{"title": "", "url": "", "source": "", "published_at": ""}]},
    "nvd_index":   {"eligible": true, "reason": null, "total": 61,
                    "items": [{"cve_id": "", "published_at": "", "cvss_severity": "", "cvss_score": 0.0,
                               "description": ""}]}
  }
}
```

`index` object (shared by search, keyword and summary responses): `state` = `building` | `ok` | `failing` | `stale` | `never`, `records_held`, `total_results`, `last_success_at`, `stale` (boolean).

### 13.3 Error handling
As v2 (400 `invalid_request` naming only the parameter, 404, 429 with `Retry-After` for the per-IP limits, 200 + `stale`, 503 `upstream_unavailable`, generic 500). Search and keyword endpoints: 400 for a query over 200 characters; keyword endpoints 400 for an ineligible keyword; **no keyword-specific 429**; 200 with `status: building` or `stale: true` as applicable. `/exploited` and `/api/v1/kev`: 400 naming the parameter for any invalid filter; `days` with `since` → 400. `/cve/{id}?platform=` unknown family → 400.

### 13.4 Filter parameters (`/exploited`, `/api/v1/kev`)

| Parameter | Rule |
|---|---|
| `vendor` | One value; comma-separated names (≤ 10, each ≤ 60 characters); case-insensitive "contains" on vendor; `%` and `_` literal |
| `ransomware` | `1` or empty: known ransomware use |
| `due` | `overdue` or `soon` (within 7 days of today in the display time zone); entries without a due date match neither |
| `since` | `YYYY-MM-DD`, not in the future, ≤ 365 days back; replaces the default window |
| `days` (API only) | 1–365; not combinable with `since` |

Filters combine with AND. On `/exploited`, a vendor, ransomware or due filter without `since` searches the whole catalogue (newest 500, cap stated). Filtered pages are `noindex,follow`.

---

## 14. Deployment Architecture (Updated)

### 14.1 Runtime
Docker Compose, one `secbrief` service; volume `secbrief-data` → `/data`; published only on `127.0.0.1:8080`. Image sets `SECBRIEF_HOST=0.0.0.0`. No proxy, TLS or tunnel components in the codebase. External drive or USB SSD recommended for the volume on a Pi.

### 14.2 Reference edge deployment
As v1 §13.1.1 (documentation only).

### 14.3 Configuration (environment variables)

| Variable | Default | Purpose | Change |
|---|---|---|---|
| `SECBRIEF_HOST` | `127.0.0.1` in code; `0.0.0.0` in image | Bind address | — |
| `SECBRIEF_PORT` | `8080` (fixed by image) | Listen port | — |
| `SECBRIEF_DATA_DIR` | `/data` (fixed by image) | Data directory | — |
| `SECBRIEF_PUBLIC_URL` | empty | Site's own origin (no path); empty = `noindex` everywhere | **Recorded (R3-03)** |
| `SECBRIEF_NEWS_RETENTION_DAYS` | `360` | News retention | — |
| `SECBRIEF_NEWS_POLL_MINUTES` | `30` | Feed polling | — |
| `SECBRIEF_NEWS_GROUP_SIMILARITY` | `0.6` | Grouping threshold | — |
| `SECBRIEF_CVE_CACHE_TTL_HOURS` | `24` | Per-source CVE freshness | — |
| `SECBRIEF_KEV_WINDOW_DAYS` | `30` | Exploited and prefetch window | — |
| `SECBRIEF_EPSS_MOVER_THRESHOLD` | `0.1` | EPSS movers and watchlist change | — |
| `SECBRIEF_RATE_LIMIT_PER_MIN` | `60` | Per-IP requests | — |
| `SECBRIEF_LOOKUP_MISS_LIMIT_PER_MIN` | `10` | Per-IP uncached CVE lookups | Scope narrowed (no keyword queries) |
| **`SECBRIEF_NVD_SYNC_HOURS`** | `6` | Interval between incremental NVD syncs; integer 1–24 | **New** |
| `SECBRIEF_CLIENT_IP_HEADER` | empty | Real client IP header | — |
| `SECBRIEF_TRUSTED_PROXIES` | empty | Proxies allowed to set it | — |
| `SECBRIEF_DISPLAY_TZ` | `UTC` | Display time zone; also defines "today", due status and weekly windows | Role widened |
| `SECBRIEF_LOG_LEVEL` | `INFO` | Logging | — |
| `SECBRIEF_NVD_API_KEY` | empty | Optional NVD key (raises lookup and sync budgets) | — |

**Retired:** `SECBRIEF_KEYWORD_CACHE_TTL_HOURS`, `SECBRIEF_KEYWORD_QUERIES_PER_HOUR`. If set, they are ignored and one `WARNING` log line per variable is written at start-up naming it as retired. They are removed from Compose and listed under "Retired settings" in the README.

Compose passes every operator-facing setting as `${VAR:-}`; `tests/test_docs.py` fails if the README table, code and Compose disagree. Page size and the memory ceiling are code constants, not settings.

### 14.4 API keys
NVD key optional and free; no other keys. Never pasted into chat or committed.

### 14.5 CI/CD (GitHub Actions)
1. Pull request: ruff, mypy (strict), pytest on 3.12 and 3.13, Node tests, Bandit (blocking), CodeQL, `pip-audit`, hashed-requirements drift check.
2. Push to `master`: above + amd64 build + Trivy (fixable CRITICAL fails) + multi-arch push `:edge`.
3. Tag `vX.Y.Z`: release build, push `:X.Y.Z` and `:latest`.
4. Weekly and manual: live contract tests (`pytest -m contract`) with the skip-on-unreachable policy (R3-09).
5. Dependabot: Python, GitHub Actions, base image.

### 14.6 Repository layout and ownership
`src/secbrief/{web,services,connectors,storage,scheduler,news}`; seed configuration in `config/feeds.yaml`, `config/lifecycle-overrides.yaml` and **`config/aliases.yaml`**; design and planning documents in `Docs/`. README, Compose, Dockerfile and CI are maintained by Claude Code; `/CLAUDE.md` and `Docs/Handoff.md` are supplied by the user. `Docs/Pending-Design-Changes-v3.md` is **closed** by this document; new gaps found after approval go in `Docs/Pending-Design-Changes-v4.md`.

---

## 15. Testing Strategy (Updated)

| Level | Approach | Change |
|---|---|---|
| Unit | As v2, plus: NVD page parsing (primary-metric choice, English description, rejected flag); sync state machine (backfill resume, backfill-start rule, 120-day window splitting incl. a > 120-day gap, 1 h overlap, retry schedule); NVD reserve rule (sync never leaves < 2 / < 25 slots); CNA `affected[]` parsing (versions, ranges, `versionType`, missing versions, package-name form, > 500 rows); alias validation, merge, disable, conflict and expansion (≤ 8 alternatives); escape-then-mark highlighting; KEV search matching; extended-support line; weekly deltas; JavaScript (Node): theme three-way state, watchlist building rule and re-baseline | Expanded |
| Contract | Recorded fixtures; weekly live tests with skip-on-unreachable; **NVD CVE list page (small `resultsPerPage`)** and **NVD `lastMod` window** added; NVD keyword contract test removed | Updated |
| Integration | Temporary SQLite; mocked upstreams; **lookups served while a backfill runs** (no lookup waits for the sync); heavy-job lock (no two bulk jobs overlap); search on a partly built index; migration up/down incl. keyword-table drop | Expanded |
| End-to-end | Container in CI; smoke test every HTML route and JSON endpoint; real-browser checks at desktop and 375 px (phone menu, header height ≤ 171 px, theme states, highlighting contrast) | Expanded |
| Pi verification | Full backfill on a Pi 4 with no API key: duration, process peak (`VmHWM`), database size, cached CVE page time and search time during and after the backfill (resolves P-06 to P-08) | **New** |
| Documentation | `tests/test_docs.py` (README ↔ code ↔ Compose, incl. retired settings list) | Updated |
| Security | Bandit, CodeQL, `pip-audit`, Trivy, header tests (CSP incl. `form-action`), sanitisation and highlighting tests with hostile input, OWASP ZAP baseline incl. `/search`, `/api/v1/search`, `/api/v1/keyword`, `/api/v1/keyword/summary` | Updated |
| Accessibility | Automated checks plus a manual screen-reader pass (NVDA or VoiceOver) of the search groups and phone menu before `v1.0.0` | New |
| Test hygiene | A shared test clock fixture replaces fixed "now" dates in test files (no test may mix a fixed date with the real clock) | **New** |

---

## 16. Migration Plan

### 16.1 Phases

| Phase | Content | Exit criterion |
|---|---|---|
| 0 — Ratify | Approve Design-v3; R3-01 to R3-13 need no code change | Owner approval |
| 1 — Mirror | Shared test clock; NVD mirror (migration 1) running beside the v2 keyword path | Backfill complete on the Pi; P-06 to P-08 recorded; lookups unaffected |
| 2 — Switch-over | Search, keyword API and watchlist on the mirror; KEV group; health notices; drop keyword tables (migration 3); retire settings | Criteria met; no NVD call on any search path |
| 3 — Data | CNA affected products and summary wording (migration 2); alias mechanism; alias data set (owner-reviewed) | Criteria met |
| 4 — Refinements | Highlighting and JSON search; CSP `form-action`; theme System; extended-support lines; weekly deltas; phone menu; backup and rebuild documentation | Criteria met |
| 5 — Release | TASK-020: Debian fixes and Trivy re-run, clean contract run, ZAP, screen-reader check, version 1.0.0, tag | Criteria met; `v1.0.0` = Design-v3 |

### 16.2 Data migration
- **Server:** three Alembic revisions (§9.4), applied at start-up. The mirror backfill starts automatically after migration 1; nothing is copied from the keyword cache.
- **Browser:** watchlist keyword re-baseline on first complete-index read (§7.9); `secbrief-theme` values `dark` and `light` remain valid; `system` is new.

### 16.3 Rollout
`:edge` carries each task as it merges. `v1.0.0` is tagged only after Phase 5. **Owner operations (not design):** redeploy the Pi with `SECBRIEF_PUBLIC_URL`; Cloudflare cache purge; sitemap submission; re-run `contract.yml`; optionally set `SECBRIEF_NVD_API_KEY`.

### 16.4 Backward compatibility
- JSON API: additive except that `/api/v1/keyword*` now report local data (`status` may be `building`; `refresh_due` is always `false`). No field removed or renamed.
- HTML: `/search/section/nvd` removed (never in a release).
- Watchlist: v1 and v2 files remain importable; `index_baseline_at` optional.
- Configuration: retired variables ignored with a warning; existing `/data` files remain valid; `aliases.yaml` optional.

### 16.5 Rollback
- **Application:** an older image cannot start against a database at a newer Alembic revision. Before redeploying an older image, run the downgrade with the current image (`alembic downgrade` to the target revision; migration 3's downgrade recreates the keyword tables empty; migrations 1 and 2 drop only their own tables and column), or restore the `/data` backup.
- **Mirror only:** stop, delete `secbrief.db*`, start — the database rebuilds (§11.1).
- **Browser:** theme value `system` is read as invalid by older code and falls back to dark; watchlist unaffected.

### 16.6 Backup and rebuild (operations)
Per §11.1. Documented in README with the copy-the-volume backup, the uid-10001 restore and the rebuild procedure, each tested.

---

## 17. Risks & Mitigations (Updated)

| Risk | Impact | Likelihood | Mitigation |
|---|---|---|---|
| Upstream format changes | Broken sections or sync | Medium | Connector isolation; weekly contract tests; status page; stale-while-error |
| **Pi load during backfill** (memory, CPU, write lock) | Slow pages or failed lookups during the first hour | Medium | Reserve rule; one transaction per page with pause; heavy-job lock; ceiling 256 MiB; Pi test (P-06, P-08); page size reducible |
| **Mirror disk growth** | Volume fills on small cards | Low | Disk not a constraint (owner); external drive recommended; measured (P-07) |
| **NVD terms of use for bulk local copy** | Non-compliance | Low | Paced within published limits; NVD notice retained; `/about` describes the local copy and links NVD terms; owner to review NVD's terms before `v1.0.0` (TASK-020) |
| **Freshness lag** | New CVEs missing from search for up to 6 h | Medium | Stated on `/search`; stored CVEs and exact lookups unaffected; interval configurable |
| **Sync failure unnoticed** | Stale search | Low | `stale` after 24 h shown on `/search`, watchlist and `/sources` |
| Noisy or incomplete description matches | Misleading results | High | Disclosure text; aliases; CNA products on CVE page; product matching and CPE as later phases |
| **Over-broad aliases** | Irrelevant results | Medium | Inclusion criteria with source evidence; no single common words; owner review; "Also searched" shown |
| **CNA affected data uneven** | Missing or odd ranges | Medium | Shown verbatim as the CNA's statement; fallback text; raw version type shown |
| Watched keywords flood on switch-over | Misleading watchlist | Low | One-time silent re-baseline (§7.9) |
| Slow upstreams (Ubuntu, SUSE, NVD per-CVE) | Sections missing on first visit | High | Progressive sections; stale data; later visit succeeds |
| Non-atomic bulk loads | Brief mixed reads | Low | Validation first; idempotent re-run |
| Extended support not fully modelled | EOL notice for supported customers | Medium | Ubuntu Pro and SUSE LTSS lines (N3-15); basis stated |
| Pi resource budgets exceeded | Unusable on target | Low | Measured v2 peak 197.6 MiB; v3 measured in Phase 1 |
| Abuse of public instance | Resource exhaustion | Low | Search local; edge WAF; app limits; bounded state |
| Origin exposed directly | Edge bypass | Low | Loopback publish; trusted-proxy gate |
| Operator treats SecBrief as authoritative or mandatory | Wrong decisions | Low | Disclaimer; advisory CISA wording; personal-system copy rules |

---

## 18. Placeholders

| ID | What | Why | When | Interim assumption |
|---|---|---|---|---|
| P-01 to P-03 | (v1) | — | **Resolved** (Design-v2) | — |
| P-04 | Pi memory, CPU and page timings (v2 scope) | — | **Resolved** TASK-020 (2026-12-12) | — |
| P-05 | NVD `keywordSearch` ordering | — | **Retired** — keyword path removed (N3-02) | — |
| P-06 | NVD page size that keeps `nvd_sync` process peak ≤ 256 MiB on a Pi 4 | Peak depends on real NVD page size and Python object overhead on arm64; only measurable against live data on the Pi | Mirror task (Phase 1), during the Pi backfill test | 2,000 records per page fits. If not: 1,000, then 500. A size that pushes the no-key backfill beyond 60 minutes is reported to the owner before Phase 2 |
| P-07 | Mirror disk size (`nvd_cve` + `nvd_fts`) | Description lengths across 447,814 records not yet measured; FTS overhead depends on tokenisation | Mirror task (Phase 1), after the first full backfill | 0.4–0.6 GB added to the volume |
| P-08 | Backfill duration on a Pi 4 without a key | Depends on NVD response times and Pi write speed | Mirror task (Phase 1) | ~40 minutes at 3 requests per 30 s; ≤ 60 minutes accepted |
| P-09 | endoflife.date field carrying the extended-support end date for Ubuntu and SLES, and its coverage | The current API version and per-product data must be confirmed against live responses | Extended-support task (Phase 4), before recording fixtures | A per-release extended-support end date (`eoes`/`extendedSupport` style field) exists for Ubuntu and SLES; where absent, no line is shown. A different shape is reported to the owner before proceeding |

---

## Appendix A. Data Source Attribution

- Every page footer: "Data from CVE.org, NVD, Microsoft MSRC, CISA KEV, FIRST EPSS, endoflife.date and Linux distribution security trackers. See About for sources and terms."
- `/about` lists the providers, what each is used for, and a link to each provider's own terms or home page; no licence wording paraphrased. It states: "SecBrief keeps a local copy of the NVD CVE list (identifiers, descriptions, dates, status and scores), refreshed every few hours, to search it on this device."
- NVD notice: "This product uses the NVD API but is not endorsed or certified by the NVD."
- CVE® is a registered trademark of The MITRE Corporation; attribution on `/about`.
- CNA affected products are attributed to the CNA named in the CVE record, retrieved from CVE.org.
- News items link to the original article; only the feed-supplied headline and description are stored.
- Disclaimer on `/about` and CVE pages: "SecBrief aggregates vendor-published information. Always confirm against the linked vendor source before acting."
- NVD index results carry the disclosure in §7.10.

## Appendix B. Alias Inclusion Criteria and Coverage

**Inclusion criteria.** A group is shipped only when its terms name the same product, product line or vendor and the link is one of:
1. a former or alternate product name (rename or rebrand);
2. a vendor acquisition or rebrand where CVE records use both names;
3. a common abbreviation or short form of a product name;
4. an operating system and the hardware family it runs on, where CVE descriptions commonly use either.

Each group carries a public `source` URL evidencing the link (vendor notice, product documentation, or CVE records showing both names). A single common English word may not be a term on its own. Groups are symmetric (searching any term searches all).

**Coverage.** Every vendor in the CISA KEV catalogue (at compile time), plus these categories: operating systems; hypervisors and virtualisation; firewalls and VPN gateways; switching, routing and wireless; storage, backup and hyperconverged platforms; identity and access platforms; remote-access and IT-management tools; collaboration and email servers; web and application servers.

**Verification.** Each group is checked against the local KEV and NVD mirror data: at least one term must match at least one CVE, and the expansion must not more than double the NVD index result count for any term without the owner's agreement.

**Illustrative examples (format only; the shipped list is compiled in the build task):**

| id | terms | criterion |
|---|---|---|
| `connectwise-screenconnect` | `screenconnect`, `connectwise control` | 1 |
| `entra-id` | `entra id`, `azure active directory`, `azure ad` | 1 |
| `ivanti-connect-secure` | `ivanti connect secure`, `pulse connect secure` | 2 |
| `nutanix-ahv` | `ahv`, `acropolis hypervisor`, `nutanix ahv` | 3 |