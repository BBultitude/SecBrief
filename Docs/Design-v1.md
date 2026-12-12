# SecBrief — Design-v1.md

## 1. Document Metadata

| Field | Value |
|---|---|
| Project | SecBrief |
| Repository | https://github.com/BBultitude/SecBrief (default branch `master`) |
| Document path | `/docs/Design-v1.md` |
| Version | v1 |
| Status | Approved — Locked (2026-12-12). Changes require Design-v2.md. |
| Date created | 2026-12-12 |
| Author | Claude (Architect role) |
| Reviewed by | Bryan Bultitude |
| Licence | MIT |
| Related documents | `/docs/Handoff.md` (user-supplied), `/CLAUDE.md` (user-supplied), `Improvements.md` (to follow approval) |

---

## 2. Executive Summary

SecBrief is a self-hosted, single-container web application that gives infrastructure engineers two things in one place:

1. **CVE remediation lookup** — enter a CVE ID and receive an aggregated, source-cited view of severity, exploitation status, affected platforms and **vendor-published** remediation (updates/KBs, fixed package versions, mitigations, workarounds) for Windows and six Linux families. No content is generated or inferred; where a vendor has published nothing, the page says so.
2. **Security news** — a consolidated, de-duplicated headline view from trusted RSS feeds, with an Australian focus and dedicated PKI/certificate coverage, plus an **Exploited / Now Critical** view driven by CISA KEV and FIRST EPSS.

The system is open source (MIT), contains no LLM, has no user accounts, holds no personal data server-side, and connects to no private infrastructure. It is designed to run on a Raspberry Pi (arm64) or any x86-64 Docker host, and to be forked and modified by others.

---

## 3. System Overview

### 3.1 Purpose
Reduce the research time required to act on CVE remediation requests by presenting authoritative, vendor-sourced remediation in a single view, and to keep the operator current on security news and newly exploited vulnerabilities.

### 3.2 Target users
- Primary: infrastructure/system engineers managing Windows and Linux estates.
- Secondary: anyone self-hosting a fork.

### 3.3 In scope (v1)
- CVE lookup, detail page and keyword search (over cached data).
- Remediation aggregation: Windows (MSRC) and Linux families: Debian, Red Hat, SUSE, Photon OS, Alpine, Amazon Linux.
- End-of-life (EOL) detection and upgrade advisory.
- Appliance-base advisory notes.
- Exploited / Now Critical view (KEV + EPSS).
- RSS news aggregation with de-duplication, "Updated" tagging and cross-source grouping.
- Browser-local watchlist with JSON export/import.
- Source health/status page and attribution.

### 3.4 Out of scope (v1)
- Any LLM or AI-generated content.
- Linking to, scanning or inventorying any user infrastructure.
- User accounts, authentication, server-side personal data.
- Ticket/report export.
- macOS, network-device and application-level (non-OS) remediation beyond what MSRC/distro sources publish.
- Non-English sources; New Zealand-specific sources.

---

## 4. Requirements Summary

### 4.1 Functional requirements

| ID | Requirement | Inputs → Outputs | Preconditions | Postconditions |
|---|---|---|---|---|
| FR-01 | CVE lookup by ID | CVE ID (`CVE-YYYY-NNNN+`, case-insensitive) → CVE detail page | Valid format | Result cached; source retrieval timestamps recorded |
| FR-02 | CVE detail page | Cached/fetched CVE data → page showing: canonical record, CVSS (NVD and CNA), KEV status (date added, due date, ransomware use, required action), EPSS score/percentile, affected platforms, remediation per platform, references | FR-01 succeeded | Every displayed fact links to its source |
| FR-03 | No-remediation state | Platform with no vendor remediation → explicit "No vendor remediation published (as of <timestamp>)" | — | No inferred guidance displayed |
| FR-04 | EOL advisory | Affected platform/release flagged EOL → banner: "This OS no longer receives security updates. Upgrading is recommended over remediating individual CVEs." with lifecycle source link | EOL data synced | — |
| FR-05 | Appliance advisory | Platform family is a known appliance base → note: "If this OS underpins a vendor appliance, apply the vendor's appliance update; do not patch base OS packages directly." | — | — |
| FR-06 | Keyword search | Free text → matching cached CVEs and news items (full-text) | Index populated | — |
| FR-07 | Exploited / Now Critical view | — → (a) KEV additions in last `KEV_WINDOW_DAYS`; (b) "Older CVE, newly exploited": KEV additions whose CVE was published > 365 days before KEV date; (c) EPSS movers above threshold | KEV/EPSS synced | Each item links to CVE detail page |
| FR-08 | News feed | RSS items → headline, brief description (plain text, ≤ 300 chars), source, published date, region (AU/Global), category, "Updated" tag, "Also covered by" group, auto-linked CVE IDs | Feeds polled | — |
| FR-09 | News filtering | Region, category, source, text → filtered list | — | — |
| FR-10 | News de-duplication | Same article (same source GUID or canonical URL) stored once; later changes set "Updated" tag | — | No duplicate rows |
| FR-11 | Watchlist | Star/unstar on CVE page → stored in browser; watchlist page highlights changes since last view (KEV added, EPSS change ≥ threshold, new remediation, platform became EOL) | JavaScript enabled | No server-side storage |
| FR-12 | Watchlist export/import | JSON file download/upload (client-side only) | — | Schema-validated on import |
| FR-13 | Source status page | — → last sync time, status and last error per source and per feed | — | — |
| FR-14 | Attribution | Footer and `/about` page list all sources, licences/terms and the NVD notice | — | — |

### 4.2 Non-functional requirements

| Area | Requirement |
|---|---|
| Platform | Runs on Raspberry Pi 4/5 with a 64-bit OS (linux/arm64) and on linux/amd64 |
| Resource budget | Container steady-state memory ≤ 512 MB; idle CPU < 5% on Pi 4 |
| Performance | Cached CVE page ≤ 500 ms server time; uncached CVE page ≤ 15 s worst case (parallel upstream fetch, per-source timeout 10 s) |
| Availability | Best-effort single node; upstream failure degrades to cached/stale data with visible "stale" indicator |
| Retention | News: 360 days (configurable); CVE cache: indefinite, refreshed when older than TTL |
| Accuracy | Displayed remediation is verbatim or structured vendor data only; never inferred |
| Security | Public-facing hardening per Section 9 |
| Observability | Structured JSON logs to stdout; `/healthz`; source status page |
| Maintainability | Pluggable connector and feed configuration; seed feed list overridable without code changes |
| Accessibility | Server-rendered HTML usable without JavaScript, except the watchlist |

---

## 5. Architecture Diagram (Textual)

```
                 ┌──────────────────────────────────────────────────────────┐
  Browser ─TLS──▶│ Edge (operator-provided; reference: Cloudflare —         │
                 │ TLS 1.3, WAF, DDoS, optional edge rate limiting)         │
                 └───────────────────────────┬──────────────────────────────┘
                                             │ Cloudflare Tunnel (outbound-only
                                             │ from host; no inbound ports)
                 ┌───────────────────────────▼──────────────────────────────┐
                 │ cloudflared (operator-managed, outside SecBrief codebase)│
                 └───────────────────────────┬──────────────────────────────┘
                                             │ HTTP :8080 (private Docker network / localhost only)
┌────────────────────────────────────────────────▼─────────────────────────────────────┐
│ SecBrief container (single process, non-root, read-only root FS)                     │
│                                                                                      │
│  ┌──────────────┐   ┌──────────────────┐   ┌────────────────────────────────────┐    │
│  │ Web layer    │──▶│ Rate limiter     │──▶│ Lookup service                     │    │
│  │ (HTML + JSON │   │ (per-IP + global │   │ (cache check → parallel connector  │    │
│  │  routes)     │   │  upstream budget)│   │  fan-out → normalise → store)      │    │
│  └──────┬───────┘   └──────────────────┘   └───────────────┬────────────────────┘    │
│         │                                                  │                         │
│         │            ┌─────────────────────────────────────▼──────────────────────┐  │
│         │            │ Source connectors (outbound allow-listed HTTPS only)       │  │
│         │            │  CVE.org · NVD · MSRC · Debian · Ubuntu · Red Hat · SUSE · │  │
│         │            │  Photon · Alpine · Amazon Linux · KEV · EPSS · endoflife   │  │
│         │            └─────────────────────────────────────┬──────────────────────┘  │
│         │                                                  │                         │
│  ┌──────▼──────────────────────────────────────────────────▼──────────────────────┐  │
│  │ Storage: SQLite (WAL) + FTS5 indexes  — /data/secbrief.db                      │  │
│  └──────▲──────────────────────────────────────────────────▲──────────────────────┘  │
│         │                                                  │                         │
│  ┌──────┴───────────┐                          ┌───────────┴──────────────┐          │
│  │ Scheduler        │── triggers ─────────────▶│ News ingester (RSS)      │          │
│  │ (in-process)     │── triggers bulk syncs ──▶│ dedupe · update · group  │          │
│  └──────────────────┘                          └──────────────────────────┘          │
└──────────────────────────────────────────────────────────────────────────────────────┘
          Volume: /data  (database, feeds.yaml override, lifecycle overrides)
```

---

## 6. Components

### 6.1 Web layer
- **Purpose:** Serve server-rendered HTML pages and a read-only JSON API.
- **Responsibilities:** Routing, input validation, template rendering, security headers, static assets (vendored, no CDN).
- **Inputs/outputs:** HTTP requests → HTML/JSON responses.
- **Dependencies:** Rate limiter, lookup service, storage.
- **Logic:** Pages use HTMX for partial updates (e.g. progressive loading of slow upstream sections). Watchlist page uses a small first-party JavaScript module with browser `localStorage`.

### 6.2 Rate limiter
- **Purpose:** Protect the host and upstream quotas from abuse of a public site.
- **Responsibilities:**
  - Per-client-IP request limit (`RATE_LIMIT_PER_MIN`, default 60).
  - Per-client-IP cache-miss lookup limit (`LOOKUP_MISS_LIMIT_PER_MIN`, default 10) — only lookups that trigger upstream calls count.
  - Global per-source token bucket honouring each upstream's published limit (e.g. NVD without key: 5 requests/30 s; with key: 50 requests/30 s).
- **Logic:** When a global bucket is empty, the request is served from cache (stale if necessary) and the affected section shows "Source busy — showing cached data from <timestamp>".
- **Client IP derivation:** By default the socket peer address is used. When `CLIENT_IP_HEADER` is set (e.g. `CF-Connecting-IP` behind Cloudflare, `X-Forwarded-For` behind other proxies), the client IP is read from that header **only** if the request arrives from an address in `TRUSTED_PROXIES` (e.g. the cloudflared container network). Otherwise the header is ignored. This prevents header spoofing if the origin is ever reached directly.
- **Layering:** Application rate limiting is retained as defence in depth even when edge (Cloudflare) rate limiting is configured, because it also protects upstream API quotas, which the edge cannot see.

### 6.3 Lookup service
- **Purpose:** Produce a complete, normalised CVE record.
- **Responsibilities:** Validate ID → check cache freshness (`CVE_CACHE_TTL_HOURS`, default 24) → fan out to connectors concurrently → merge → persist → return. Partial success is allowed; each section records its own source status.
- **Dependencies:** Connectors, storage, rate limiter.

### 6.4 Source connectors
Each connector implements a common interface: `fetch(cve_id)` (per-CVE sources) or `sync()` (bulk sources), returning normalised records tagged with `source_id`, `source_url` and `retrieved_at`.

| Connector | Data provided | Access pattern | Key required |
|---|---|---|---|
| CVE.org (CVE Services API) | Canonical record: description, CNA, CNA-provided CVSS, affected products, references, dates | Per-CVE | No |
| NVD API 2.0 | NVD CVSS, CWE, CPE configurations | Per-CVE | Optional (`NVD_API_KEY`) |
| MSRC (Security Update Guide / CVRF) | Affected Windows products/builds, KBs, remediation type, mitigations, workarounds, FAQ, exploitation assessment | Per-CVE | No |
| Debian Security Tracker | Per-release status and fixed versions (also used for Raspberry Pi OS) | Bulk daily | No |
| Ubuntu Security (CVE JSON) | Per-release status, fixed versions, USN references | Per-CVE | No |
| Red Hat Security Data API | RHEL per-release status, errata, fixed packages, mitigations/statements | Per-CVE | No |
| SUSE (CVE/CSAF data) | SLES/openSUSE per-product status and fixes | Per-CVE | No |
| Photon OS advisories | Photon release advisories and fixed versions | Bulk daily | No |
| Alpine secdb | Per-branch fixed versions | Bulk daily | No |
| Amazon Linux (ALAS) | AL2/AL2023 advisories and fixed packages | Bulk daily | No |
| CISA KEV | KEV catalogue (date added, due date, ransomware use, required action) | Bulk every 6 h | No |
| FIRST EPSS | Score and percentile | Bulk daily + per-CVE fallback | No |
| endoflife.date | OS lifecycle dates with vendor source links | Bulk daily | No |

**Platform family mapping rules:**
- **Debian family:** Debian (tracker), Ubuntu (Ubuntu API), Raspberry Pi OS (mapped to its Debian base release; note displayed that Raspberry Pi-specific packages may not be tracked).
- **Red Hat family:** RHEL data is authoritative; Rocky Linux, AlmaLinux and Oracle Linux are displayed as "rebuilds of RHEL <release>" with a link to each distro's own errata page. Rebuild-specific errata are not ingested in v1.
- **SUSE, Photon OS, Alpine, Amazon Linux:** each from its own source.
- **Appliance-base flag:** applied to all six families (FR-05).

**Windows scope:** All Windows client and server products MSRC lists against a CVE are shown. Supported products (Windows 11, Windows Server 2019 and later at time of writing) display normally; products marked EOL by lifecycle data (e.g. Windows Server 2016 once past end of support) display the FR-04 banner. EOL status is data-driven, never hard-coded.

**Lifecycle overrides:** A repo-shipped file `lifecycle-overrides.yaml` (overridable at `/data/lifecycle-overrides.yaml`) supplies lifecycle dates for products not covered by endoflife.date. Every entry must include a vendor source URL.

### 6.5 News ingester
- **Purpose:** Poll, normalise, de-duplicate and group RSS/Atom items.
- **Responsibilities:**
  - Poll each enabled feed every `NEWS_POLL_MINUTES` (default 30) using conditional requests (ETag/Last-Modified).
  - Sanitise: strip all HTML to plain text; truncate description to 300 characters at a word boundary.
  - **Identity (de-duplication):** `source_id + GUID`; fallback `source_id + canonical URL` (scheme/host lower-cased, tracking parameters such as `utm_*` removed).
  - **Update detection:** If an existing item's feed `updated` timestamp is later than stored, or the hash of title + description changes, store the latest title/description, keep the original published date, set `is_updated = true` and record `updated_at`. The UI shows an **Updated** tag.
  - **Cross-source grouping ("Also covered by"):** Items from different sources are grouped when they reference the same CVE ID, or when normalised title token similarity (Jaccard) ≥ `NEWS_GROUP_SIMILARITY` (default 0.6) within a 72-hour window. The earliest item is the primary; others appear beneath it.
  - Extract CVE IDs from title/description and link them.
  - Purge items older than `NEWS_RETENTION_DAYS` (default 360) daily.
  - Record per-feed health (last success, consecutive failures, last error). A feed failing for 24 h is flagged on the status page; ingestion continues for other feeds.
- **Configuration:** Seed feed list shipped as `feeds.yaml` in the repo; a file at `/data/feeds.yaml` fully replaces it if present.

### 6.6 Seed news sources

| Source | Region | Category | Feed URL | Verification |
|---|---|---|---|---|
| ACSC Alerts | AU | Government advisory | `https://www.cyber.gov.au/rss/alerts` | Verified (design phase) |
| ACSC Advisories | AU | Government advisory | `https://www.cyber.gov.au/rss/advisories` | Verified |
| ACSC News | AU | Government advisory | `https://www.cyber.gov.au/rss/news` | Verified |
| iTnews Security | AU | News | Security feed listed at `https://www.itnews.com.au/rss` | See Placeholder P-02 |
| Cyber Daily | AU | News | `https://www.cyberdaily.au/news?format=feed&type=rss` | Verified |
| CSO Online Australia | AU | News | Australian edition feed | See Placeholder P-02 |
| CISA Cybersecurity Advisories | Global | Government advisory | `https://www.cisa.gov/cybersecurity-advisories/all.xml` | See P-02 |
| MSRC Blog | Global | Vendor | `https://msrc.microsoft.com/blog/feed` | See P-02 |
| BleepingComputer | Global | News | `https://www.bleepingcomputer.com/feed/` | See P-02 |
| The Hacker News | Global | News | `https://feeds.feedburner.com/TheHackersNews` | See P-02 |
| Krebs on Security | Global | News | `https://krebsonsecurity.com/feed/` | See P-02 |
| CA/Browser Forum | Global | PKI/Certificates | `https://cabforum.org/posts/feed/index.xml` | Verified |
| Let's Encrypt | Global | PKI/Certificates | `https://letsencrypt.org/feed.xml` | Verified |
| Feisty Duck Cryptography & Security Newsletter | Global | PKI/Certificates | `https://www.feistyduck.com/newsletter/feed` | Verified |
| Mozilla Security Blog | Global | PKI/Certificates | `https://blog.mozilla.org/security/feed/` | See P-02 |
| Google Online Security Blog (incl. Chrome Root Program announcements) | Global | PKI/Certificates | `https://security.googleblog.com/feeds/posts/default` | See P-02 |

### 6.7 Scheduler
- **Purpose:** Run periodic jobs in-process.
- **Jobs:** KEV sync (6 h), EPSS sync (daily), lifecycle sync (daily), bulk distro syncs (daily), news polling (`NEWS_POLL_MINUTES`), news retention purge (daily), EPSS snapshot pruning (daily), KEV-new CVE prefetch (after each KEV sync: fetch full records for newly added KEV CVEs, respecting rate budgets).
- **Logic:** Jobs are staggered to avoid concurrent heavy writes; each job writes a `sync_run` record. Missed jobs run once on start-up if overdue.

### 6.8 Storage
- **Purpose:** Persist cache, synced datasets and news; provide full-text search.
- **Technology:** SQLite in WAL mode with FTS5; single file `/data/secbrief.db`. Schema migrations versioned and applied automatically on start-up.

### 6.9 Watchlist (client-side module)
- **Purpose:** Let visitors track CVEs without accounts.
- **Storage:** Browser `localStorage` key `secbrief.watchlist.v1` holding `{cve_id, added_at, last_seen_snapshot}` entries.
- **Change detection:** Watchlist page calls `GET /api/v1/cve/{id}/summary` per entry (batched, max 50 per request via `?ids=`) and compares with the stored snapshot: KEV status, EPSS (change ≥ `EPSS_MOVER_THRESHOLD`), remediation count, EOL status of any affected platform, last-modified date. Changes are highlighted until the visitor marks them seen.
- **Export/import:** JSON download/upload performed entirely in the browser; import validates schema and CVE ID format, maximum 500 entries.

---

## 7. Data Flow

### 7.1 CVE lookup (on demand)
1. Visitor submits CVE ID → format validated (regex `^CVE-\d{4}-\d{4,}$`, normalised to upper case).
2. Rate limiter checks per-IP limits.
3. Cache fresh (< TTL)? → render from storage.
4. Otherwise → concurrent fetch from per-CVE connectors (CVE.org, NVD, MSRC, Ubuntu, Red Hat, SUSE, EPSS fallback) subject to global budgets; bulk-sourced data (Debian, Photon, Alpine, Amazon Linux, KEV, EPSS, lifecycle) read from storage.
5. CVE.org returns not found → 404 page "CVE not found in the CVE List" (MSRC/others not queried further).
6. Results normalised → persisted with `source_id`, `source_url`, `retrieved_at` → page rendered. Sections whose source failed show the last cached data marked stale, or "Source unavailable".
7. Lifecycle join marks EOL platforms; appliance-base note added per family.

### 7.2 Bulk syncs
Scheduler → connector `sync()` → download (conditional requests where supported) → parse → upsert in a single transaction per dataset → `sync_run` recorded.

### 7.3 Exploited / Now Critical
KEV sync → compare with previous catalogue → new entries recorded with `kev_date_added` → "Older CVE, newly exploited" computed where `kev_date_added − cve_published > 365 days`. EPSS daily snapshot → movers where score increase over 7 days ≥ `EPSS_MOVER_THRESHOLD`.

**EPSS storage bound:** daily snapshots retained for 30 days only for CVEs with percentile ≥ 0.90, CVEs in the KEV catalogue, or CVEs in the local cache. Latest score is retained for all CVEs in the bulk file.

### 7.4 News
Poll → parse → sanitise → identity check → insert / update (with Updated tag) / ignore → CVE extraction → grouping → FTS index update → daily purge.

---

## 8. Data Model

| Entity | Key attributes | Relationships |
|---|---|---|
| `cve` | `cve_id` (PK), description, cna, published_at, last_modified_at, state (published/rejected), cached_at | 1–N `cve_metric`, `cve_reference`, `remediation`, `affected_platform` |
| `cve_metric` | cve_id, source (cna/nvd), version (3.1/4.0), base_score, severity, vector | N–1 `cve` |
| `cve_reference` | cve_id, url, tags, source | N–1 `cve` |
| `platform` | platform_id, family (windows/debian/redhat/suse/photon/alpine/amazon), product, release, is_appliance_base | 1–N `affected_platform`, N–1 `lifecycle` |
| `affected_platform` | cve_id, platform_id, status (affected / fixed / not_affected / under_investigation / will_not_fix / unknown) | joins `cve`↔`platform` |
| `remediation` | remediation_id, cve_id, platform_id, type (update / kb / package_fix / mitigation / workaround / config_change), kb_number, fixed_version, text (verbatim vendor text), source_id, source_url, retrieved_at | N–1 `cve`, N–1 `platform` |
| `lifecycle` | product, release, support_end, security_end, is_eol (derived), source_url, origin (endoflife.date / override) | 1–N `platform` |
| `kev` | cve_id (PK), vendor, product, date_added, due_date, known_ransomware_use, required_action, notes | 0..1 per `cve` |
| `epss_latest` | cve_id (PK), score, percentile, score_date | — |
| `epss_snapshot` | cve_id, score_date, score, percentile (bounded per 7.3) | — |
| `news_source` | source_id, name, feed_url, region, category, enabled, etag, last_modified, last_success_at, consecutive_failures, last_error | 1–N `news_item` |
| `news_item` | item_id, source_id, guid, canonical_url, title, description, published_at, first_seen_at, updated_at, is_updated, content_hash, group_id | N–1 `news_source`, N–N `cve` via `news_item_cve` |
| `news_group` | group_id, primary_item_id, created_at | 1–N `news_item` |
| `sync_run` | run_id, job, started_at, finished_at, status, records_changed, error | — |
| `cve_fts`, `news_fts` | FTS5 virtual tables over CVE description/IDs/product names and news title/description | — |

**Indexes:** `news_item(source_id, guid)` unique; `news_item(source_id, canonical_url)` unique; `news_item(published_at)`; `remediation(cve_id)`; `affected_platform(cve_id)`; `kev(date_added)`; `epss_snapshot(cve_id, score_date)`.

All timestamps stored in UTC; displayed in `DISPLAY_TZ`.

---

## 9. Security Architecture

| Control | Design |
|---|---|
| Authentication / authorisation | None — public, read-only application. No administrative UI; configuration is via environment variables and mounted files only. |
| Transport and edge | Internet-facing concerns are delegated to an operator-provided edge and are **not implemented in SecBrief code**. Reference deployment: Cloudflare Tunnel (no inbound ports on the host), Cloudflare-enforced TLS 1.3 minimum, HSTS, WAF managed rules, DDoS protection and optional edge rate-limiting rules. Alternative for forks (documentation only, no code): any reverse proxy (e.g. Caddy, Nginx, Traefik) terminating TLS. SecBrief listens on plain HTTP bound to a private Docker network or localhost and must never be published directly to the internet. |
| Input validation | Strict allow-list: CVE ID regex; search text length ≤ 200 characters, parameterised FTS queries; enumerated filter values only. |
| Output encoding | All upstream content (vendor text, RSS) treated as untrusted. RSS reduced to plain text. Vendor text rendered as escaped text; limited Markdown/HTML rendering only through an allow-list sanitiser (links, lists, code, emphasis). Template auto-escaping enforced. |
| Browser security headers | `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'` (no inline scripts), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy` minimal. HSTS is set at the edge (Cloudflare or reverse proxy), not by the application. |
| SSRF prevention | Users can never supply URLs. Outbound requests restricted to hosts declared in connector config and the active feed list. Redirects limited to the same allow-list. |
| Abuse protection | Rate limiting per Section 6.2; request body limit (watchlist summary request ≤ 50 IDs). |
| Secrets | Optional API keys via environment variables only. `.env` excluded via `.gitignore`. Keys never logged or rendered. |
| Container hardening | Non-root user; read-only root filesystem; writable `/data` volume only; all Linux capabilities dropped; `no-new-privileges`; healthcheck defined. |
| Supply chain | Pinned dependencies with hashes; Dependabot; `pip-audit` and image scanning (Trivy) in CI; static analysis (Bandit); front-end assets vendored (no CDN). |
| Privacy | No cookies, analytics or tracking. Server logs record IP for rate limiting only; log retention left to the operator's Docker logging configuration. |
| Data integrity | Every displayed fact carries source and retrieval time. No content generation. |

**Threat considerations:** XSS via feed/vendor content (mitigated by sanitisation + CSP); upstream quota exhaustion (rate limits + cache); SSRF (no user URLs + allow-list); denial of service on Pi (rate limits, bounded queries, reverse proxy); malicious watchlist import (client-side schema validation, no server processing).

---

## 10. Non-Functional Architecture

| Area | Design |
|---|---|
| Performance | Cache-first reads; parallel upstream fetch with 10 s per-source timeout; HTMX progressive section loading so fast sections render first. |
| Scalability | Single-node by design. One application process (single worker) to keep SQLite writes and the scheduler single-instance. Horizontal scaling is out of scope for v1. |
| Reliability | Stale-while-error: cached data served when upstream fails; jobs idempotent; transactional bulk upserts; automatic migrations; database backup = copy of `/data` while container is stopped, or SQLite online backup command (documented in README). |
| Storage endurance | WAL mode; batched writes; README recommends USB SSD over SD card for Pi hosts. |
| Observability | JSON logs (stdout); `/healthz` (process + DB check); `/sources` status page; `sync_run` history retained 30 days. |
| Resource budget | ≤ 512 MB memory; bulk parsers stream data rather than loading whole files into memory. |

---

## 11. Technology Stack

| Layer | Choice | Rationale |
|---|---|---|
| Language | Python 3 (3.12 minimum) | Most accessible language for forks; mature HTTP, RSS and scheduling libraries; good arm64 support |
| Web framework | FastAPI with Uvicorn (single worker) | Async upstream fan-out; lightweight; built-in request validation |
| Templating / UI | Jinja2 server-rendered templates + HTMX (vendored) + minimal first-party JavaScript (watchlist only) | No front-end build pipeline; low resource use; works without JavaScript except watchlist |
| HTTP client | httpx (async) | Concurrent connector calls with timeouts |
| RSS parsing | feedparser | Handles RSS and Atom variants robustly |
| HTML sanitisation | nh3 | Maintained allow-list sanitiser |
| Scheduling | APScheduler (in-process) | No extra container |
| Database | SQLite (WAL, FTS5) via SQLAlchemy Core; migrations via Alembic | No database server on Pi; full-text indexing built in; versioned schema |
| Container | Multi-architecture image (linux/arm64, linux/amd64) built with Docker Buildx | Pi and x86 hosts from one tag |
| Registry | GitHub Container Registry (`ghcr.io/bbultitude/secbrief`) | Co-located with repo; free for public images |
| CI | GitHub Actions | Native to repo |

---

## 12. API Design

### 12.1 HTML routes

| Route | Purpose |
|---|---|
| `GET /` | Dashboard: lookup box, latest KEV additions, top news |
| `GET /cve/{cve_id}` | CVE detail page |
| `GET /search?q=` | Full-text search across cached CVEs and news |
| `GET /exploited` | Exploited / Now Critical view |
| `GET /news?region=&category=&source=&q=&page=` | News feed |
| `GET /watchlist` | Watchlist (client-side data) |
| `GET /sources` | Source and feed health |
| `GET /about` | Attribution, licences, NVD notice, disclaimer |

### 12.2 JSON API (read-only, versioned)

| Endpoint | Response |
|---|---|
| `GET /api/v1/cve/{cve_id}` | Full normalised record including remediation and source metadata |
| `GET /api/v1/cve/summary?ids=CVE-…,CVE-…` | Watchlist summaries (≤ 50 IDs): KEV flag, EPSS, remediation count, EOL flag, last modified |
| `GET /api/v1/kev?days=` | KEV additions in window |
| `GET /api/v1/news?…` | Paginated news (same filters as HTML) |
| `GET /api/v1/sources/status` | Source/feed health |
| `GET /healthz` | `200 {"status":"ok"}` or `503` |

### 12.3 Error handling

| Status | Condition | Body |
|---|---|---|
| 400 | Invalid CVE ID or parameter | `{"error":"invalid_request","detail":"…"}` |
| 404 | CVE not in CVE List | `{"error":"not_found","detail":"…"}` |
| 429 | Rate limit exceeded | `{"error":"rate_limited","retry_after":N}` + `Retry-After` header |
| 200 + `stale: true` | Upstream unavailable; cached data served | Normal body with per-section `source_status` |
| 503 | No cached data and all required upstreams unavailable | `{"error":"upstream_unavailable","detail":"…"}` |

HTML equivalents render friendly error pages. Stack traces are never exposed.

---

## 13. Deployment Architecture

### 13.1 Runtime
- Docker Compose with one `secbrief` service. No reverse proxy, TLS or tunnel components are included in the codebase.
- Volume `secbrief-data` → `/data`.
- Port `8080` is bound to localhost or a private Docker network only (Compose default `127.0.0.1:8080:8080`).

### 13.1.1 Reference edge deployment (documentation only — no code)
The README documents, without shipping configuration code:
1. **Cloudflare Tunnel (reference):** run `cloudflared` (operator-managed, as a host service or separate container on the same Docker network) and route the public hostname to `http://secbrief:8080` or `http://127.0.0.1:8080`.
2. **Cloudflare settings:** minimum TLS version 1.3, Always Use HTTPS, HSTS, WAF managed rules, optional rate-limiting rule on `/cve/*` and `/api/*`.
3. **SecBrief settings for Cloudflare:** `SECBRIEF_CLIENT_IP_HEADER=CF-Connecting-IP` and `SECBRIEF_TRUSTED_PROXIES` set to the cloudflared address or network.
4. **Alternative:** any TLS-terminating reverse proxy, with `SECBRIEF_CLIENT_IP_HEADER=X-Forwarded-For` and the proxy address in `SECBRIEF_TRUSTED_PROXIES`.

### 13.2 Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `SECBRIEF_PORT` | `8080` | Listen port |
| `SECBRIEF_DATA_DIR` | `/data` | Database and override files |
| `SECBRIEF_NEWS_RETENTION_DAYS` | `360` | News retention |
| `SECBRIEF_NEWS_POLL_MINUTES` | `30` | Feed polling interval |
| `SECBRIEF_NEWS_GROUP_SIMILARITY` | `0.6` | Cross-source grouping threshold |
| `SECBRIEF_CVE_CACHE_TTL_HOURS` | `24` | CVE cache freshness |
| `SECBRIEF_KEV_WINDOW_DAYS` | `30` | Exploited view window |
| `SECBRIEF_EPSS_MOVER_THRESHOLD` | `0.1` | EPSS change highlighting |
| `SECBRIEF_RATE_LIMIT_PER_MIN` | `60` | Per-IP request limit |
| `SECBRIEF_LOOKUP_MISS_LIMIT_PER_MIN` | `10` | Per-IP uncached lookup limit |
| `SECBRIEF_CLIENT_IP_HEADER` | *(empty)* | Header carrying the real client IP (e.g. `CF-Connecting-IP`, `X-Forwarded-For`); empty = use socket address |
| `SECBRIEF_TRUSTED_PROXIES` | *(empty)* | Comma-separated IPs/CIDRs allowed to supply `CLIENT_IP_HEADER` |
| `SECBRIEF_DISPLAY_TZ` | `UTC` | Display time zone (IANA name, e.g. `Australia/Brisbane`) |
| `SECBRIEF_LOG_LEVEL` | `INFO` | Logging verbosity |
| `SECBRIEF_NVD_API_KEY` | *(empty)* | Optional NVD key |

### 13.3 API keys (operator guidance — to be reproduced in README)

| Source | Key | How to obtain | Effect if absent |
|---|---|---|---|
| NVD | Optional, free | Request via the NVD "Request an API Key" page (email-verified) | Lower rate limit; site self-throttles and relies more on cache |
| All other v1 sources | Not required | — | — |

No GitHub token is required: the CVE canonical record is fetched from the CVE Services API, not the GitHub-hosted CVE List.

### 13.4 CI/CD (GitHub Actions)
1. On pull request: lint, type-check, unit and contract tests, Bandit, `pip-audit`.
2. On push to `master`: above + Buildx multi-arch image build + Trivy scan (fail on critical) + push `:edge` to GHCR.
3. On tag `vX.Y.Z`: release build, push `:X.Y.Z` and `:latest`.
4. Dependabot for Python dependencies, GitHub Actions and base image.

### 13.5 Repository ownership
README, `.gitignore`, Compose files, Dockerfile and CI workflows are created and maintained by Claude Code. `/CLAUDE.md` and `/docs/Handoff.md` are supplied by the user.

---

## 14. Testing Strategy

| Level | Approach |
|---|---|
| Unit | Parsers and normalisers for each connector tested against recorded fixtures; de-duplication, update detection, grouping and retention logic; CVE ID validation; EOL derivation; watchlist JS change-detection logic |
| Contract | Recorded real responses per upstream stored as fixtures; a scheduled (weekly) CI job fetches live samples and fails if schemas drift |
| Integration | Application with a temporary SQLite database; connector fan-out with mocked upstreams including timeout, 429 and 5xx cases to verify stale-data behaviour |
| End-to-end | Container started in CI; smoke tests for every HTML route and JSON endpoint; known CVEs exercising Windows, Debian-family and Red Hat-family remediation paths |
| Security | Bandit, `pip-audit`, Trivy image scan, OWASP ZAP baseline scan against the running container in CI; tests asserting security headers and sanitisation of hostile feed content |
| Performance | Smoke benchmark on arm64 (QEMU in CI is indicative only); manual verification on a Pi before first release against Section 4.2 budgets |

---

## 15. Risks & Mitigations

| Risk | Impact | Likelihood | Mitigation |
|---|---|---|---|
| Upstream API/feed format changes | Missing or broken sections | Medium | Connector isolation; weekly contract tests; per-source status page; stale-while-error |
| Upstream rate limits / bans from public traffic | Degraded freshness | Medium | Per-IP and global budgets; cache-first; optional NVD key |
| NVD enrichment backlog | No NVD CVSS for recent CVEs | High | Display CNA score from CVE.org; label which score is shown |
| Product-name mapping errors (MSRC/distro → platform) | Wrong EOL or platform association | Medium | Mapping table in code with tests; raw vendor product name always displayed alongside |
| Remediation detail (e.g. registry values) only in linked KB articles | Visitor must follow link | High | Show MSRC mitigations/workarounds verbatim where published; always link KB; never infer |
| Coverage burden of six Linux families | Maintenance effort | Medium | Common connector interface; RHEL rebuilds via RHEL data plus links |
| SD card wear on Pi | Data loss | Medium | WAL, batched writes, SSD recommendation, documented backup |
| Copyright of news content | Legal exposure for operators | Low | Headline + ≤ 300-character feed-supplied description + link only |
| Abuse of public instance | Resource exhaustion | Medium | Edge WAF/rate limiting (Cloudflare), application rate limits, bounded queries |
| Origin exposed directly (port published to LAN/internet) bypassing the edge | Edge controls bypassed; client-IP spoofing | Low | Compose binds to localhost by default; `TRUSTED_PROXIES` gate on client-IP header; README warning |
| Data-source terms of use | Non-compliance | Low | Attribution page; NVD notice; respect published rate limits |
| Operator misreads SecBrief as authoritative | Incorrect remediation decisions | Low | Disclaimer: SecBrief aggregates vendor data; the vendor source is authoritative; each item links to it |

---

## 16. Placeholders

| ID | What | Why | When | Interim assumption |
|---|---|---|---|---|
| P-01 | Exact endpoint contracts (URL paths, query parameters, response schemas) for each connector in Section 6.4 | Must be confirmed against live responses from inside the build environment; design phase confirmed source identity and access pattern only | Connector build stage, before each connector's fixtures are recorded | Each source is reachable over public HTTPS without a key (except optional NVD key) and provides the data listed in Section 6.4. If a source does not, Claude Code raises it before proceeding rather than substituting another source. |
| P-02 | Live verification of feed URLs marked "See P-02" in Section 6.6 (including the exact iTnews Security and CSO Online Australia URLs) | Not all feeds could be fetched during design; URLs must be validated from the runtime network | News ingester build stage (seed `feeds.yaml` creation) | URLs as listed. Any feed that fails validation is shipped `enabled: false` with a comment, and reported to the user for a replacement decision. |
| P-03 | Photon OS lifecycle dates source | endoflife.date coverage of Photon OS not confirmed in design phase | Lifecycle connector build stage | If not available from endoflife.date, Photon releases are populated in `lifecycle-overrides.yaml` with the vendor lifecycle page as source URL. |

---

## Appendix A. Data Source Licensing & Attribution

- Every page footer: "Data from CVE.org, NVD, Microsoft MSRC, CISA KEV, FIRST EPSS, endoflife.date and Linux distribution security trackers. See About for sources and terms."
- NVD notice displayed on `/about`: "This product uses the NVD API but is not endorsed or certified by the NVD."
- CVE® is a registered trademark of The MITRE Corporation; attribution displayed on `/about`.
- News items link to the original article; only feed-supplied headline and description are stored.
- Disclaimer on `/about` and CVE pages: "SecBrief aggregates vendor-published information. Always confirm against the linked vendor source before acting."
