# SecBrief — Improvements.md

## 1. Document Metadata

| Field | Value |
|---|---|
| Project | SecBrief |
| Repository | https://github.com/BBultitude/SecBrief (default branch `master`) |
| Document path | `Docs/Improvements.md` |
| Date updated | 2026-12-16 (Design-v3 tasks TASK-039 to TASK-052 added) |
| Author | Claude (Strategist role) |
| Reviewed by | Bryan Bultitude |
| Approval status | TASK-001 to TASK-021: approved and in use as the live tracking document. TASK-022, TASK-024, TASK-025, TASK-026 and the revised sequencing: approved by the user 2026-12-12 (added from Design-v2). **TASK-039 to TASK-052 and the revised sequencing (Design-v3): not approved; awaiting owner approval (Design-v3 approved 2026-12-16).** |
| Active architecture | `Docs/Design-v3.md` (Approved — Locked 2026-12-16; supersedes `Docs/Design-v2.md`). Design-v2 and Design-v1 are retained as historical references. |

---

## 2. Summary of Current State

**Update 2026-12-16 (Design-v3):**
- TASK-027 to TASK-038 are built and are ratified by Design-v3 (R3-01 to R3-13; TASK-029's red `tag-failing` chip kept).
- Design-v3 (approved and locked 2026-12-16) replaces the live NVD keyword search with a local NVD mirror and adds fourteen tasks (TASK-039 to TASK-052). TASK-041 supersedes the NVD-calling parts of TASK-022.
- **Release scope changed:** `v1.0.0` implements **Design-v3** (owner decision, DC3-18). TASK-020 now depends on TASK-039 to TASK-052.
- New design placeholders: P-06 (sync page size and memory), P-07 (mirror disk), P-08 (Pi backfill time) resolved in TASK-040; P-09 (endoflife.date extended-support field) resolved in TASK-049. P-05 retired.

**As at 2026-12-12 (Design-v2):**

- **Codebase:** TASK-001 to TASK-019 and TASK-021, TASK-022, TASK-024, TASK-025 and TASK-026 built (13 upstream sources, 16 seed feeds all enabled, migrations `0001` to `0008`, 11 scheduled jobs). 776 tests plus 34 live contract tests; ruff, mypy strict and Bandit clean. Details: section 7 (snapshot as at the start of the Design-v2 work).
- **Open work from v1:** TASK-003 and TASK-004 await an arm64 build, a Pi memory check and first live GitHub Actions results; TASK-020 (release gate) not started. TASK-021 (visual pass) complete.
- **Architecture:** Design-v2.md (approved and locked 2026-12-12) ratifies every as-built deviation recorded in `Docs/Pending-Design-Changes.md` and adds four tasks: TASK-022 (product/keyword search and keyword watching), TASK-024 (dashboard KEV panel), TASK-025 (platform section presentation), TASK-026 (replacement feeds). TASK-023 (admin page) is declined.
- **Design placeholders:** P-01, P-02, P-03 and P-05 (NVD keyword result ordering, resolved live in TASK-022) resolved. P-04 (Pi measurements) measured 2026-12-12, see TASK-020.
- **Release scope:** `v1.0.0` implements Design-v2 (user decision D13, 2026-12-12).

---

## 3. Improvements List

Task status values: `Not started` · `In progress` · `Complete` · `Blocked`.
**Implementation Notes** are written by Claude Code during and after implementation.

---

### TASK-001 — Repository scaffolding and tooling

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | High |

**Description:** Create the project structure, Python packaging (`pyproject.toml`), dependency pinning with hashes, linting/formatting/type-checking configuration, test framework, `.gitignore`, README skeleton and the `feeds.yaml` and `lifecycle-overrides.yaml` file locations.

**Motivation:** Provides a consistent base for every later task.

**Impact:** Maintainability; contributor experience for forks.

**Dependencies:** `/CLAUDE.md` and `/docs/Handoff.md` present (user-supplied).

**Risks:** Over-engineering the structure early. Mitigation: only create what Design-v1.md requires.

**Acceptance Criteria:**
- [x] Project layout separates web, services, connectors, storage, scheduler and news modules.
- [x] Python 3.12+ declared; dependencies pinned with hashes.
- [x] Linter, formatter and type checker run cleanly on the empty project.
- [x] `pytest` runs with at least one passing placeholder test.
- [x] `.gitignore` excludes `.env`, virtual environments, caches, local databases and `/data`.
- [x] README contains project description, status and licence. Full operator docs come in TASK-019.

**Implementation Notes:**
- Layout: `src/secbrief/{web,services,connectors,storage,scheduler,news}` (empty packages only; nothing beyond Design-v1 created), `tests/`, `config/`.
- Seed config files live in `config/feeds.yaml` and `config/lifecycle-overrides.yaml` as empty stubs; Design-v1 does not fix their repo path, so `config/` was chosen. Contents are populated by TASK-014 and TASK-009. Override path `/data/...` is unchanged.
- Tooling: `uv` (project) with hash-pinned `requirements.txt` (runtime) and `requirements-dev.txt` exported from `uv.lock` via `uv export`. Ruff (E,F,I,B,UP,S), mypy strict, pytest + pytest-asyncio.
- Dependencies are declared unpinned in `pyproject.toml`; exact versions are fixed by `uv.lock` and the hashed exports. Re-export both files after any dependency change.
- Verified (Python 3.12.16): `ruff check`, `ruff format --check`, `mypy` (strict) clean; `pytest` 1 passed.
- `.gitignore` also ignores `.remember/` (local tooling directory present in the repo root).
- Network note: PyPI and the uv Python download host are reachable from this environment; `services.cve.org` did not resolve, so some upstream hosts may be blocked (relevant to P-01/P-02).

---

### TASK-002 — Storage layer

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | High |

**Description:** Implement the SQLite storage layer: WAL mode, the full Design-v1.md §8 schema, indexes, FTS5 virtual tables, versioned migrations applied automatically on start-up, and a documented backup procedure.

**Motivation:** Every feature depends on persistence and indexing.

**Impact:** Performance (cache-first reads); reliability (transactional upserts).

**Dependencies:** TASK-001.

**Risks:** Schema churn as connectors are built. Mitigation: migrations from day one.

**Acceptance Criteria:**
- [x] Database created at `${SECBRIEF_DATA_DIR}/secbrief.db` in WAL mode.
- [x] All entities and indexes in Design-v1.md §8 exist, including unique constraints on `news_item(source_id, guid)` and `news_item(source_id, canonical_url)`.
- [x] FTS5 tables `cve_fts` and `news_fts` exist and are kept in sync on insert, update and delete.
- [x] Migrations run automatically on start-up and are idempotent.
- [x] All timestamps are stored in UTC.
- [x] The online backup procedure is documented and tested.

**Implementation Notes:**
- `src/secbrief/storage/`: `db.py` (engine with WAL/foreign_keys/busy_timeout pragmas, `migrate`, `open_db`, `reflect_tables`, `backup`), `timeutil.py` (UTC helpers), `migrations/` (Alembic, run programmatically with `command.upgrade` on start-up).
- Schema lives in one hand-written migration (`0001_initial.py`) so it stays frozen as history; query code uses `reflect_tables()` (Core `Table` objects reflected from the migrated DB, FTS/alembic tables excluded), so there is no second schema definition to drift.
- Timestamps are `YYYY-MM-DDTHH:MM:SSZ` text enforced by `CHECK ... GLOB` on every timestamp column; `to_utc_iso` rejects naive datetimes. Date-only fields (KEV `date_added`/`due_date`, EPSS `score_date`, lifecycle `support_end`/`security_end`) are plain dates.
- Choices within Design-v1 §8 (not architectural): surrogate integer keys on `cve_metric`, `cve_reference`, `lifecycle`, `news_item_cve` composite key; `lifecycle` has `UNIQUE(product, release)`, `platform` has `UNIQUE(family, product, release)`; `news_group.primary_item_id` and `news_item_cve.cve_id` carry no FK (avoids a cycle; news may mention uncached CVEs). `epss_snapshot(cve_id, score_date)` index is the primary key. `news_item.guid` is nullable (canonical-URL fallback identity).
- FTS: `news_fts` is an external-content FTS5 table keyed on `item_id`; `cve_fts` (cve_id, description, products) is standalone and resynced by triggers on `cve`, `affected_platform` and `platform` (product/release renames). Found and fixed a gap during testing: platform renames initially did not refresh `cve_fts`.
- Downgrades are intentionally unsupported.
- Backup: SQLite online backup API (`storage.db.backup`), documented in README and tested. Verified with 13 passing tests, ruff and mypy (strict) clean.

---

### TASK-003 — Container and Compose

| Field | Detail |
|---|---|
| Category | Security |
| Status | Complete |
| Priority | High |

**Description:** Write the Dockerfile and `docker-compose.yml` per Design-v1.md §9 and §13: multi-architecture build (linux/arm64, linux/amd64), non-root user, read-only root filesystem, `/data` volume, dropped capabilities, `no-new-privileges`, healthcheck, and localhost-only port binding. No proxy, TLS or tunnel components are included.

**Motivation:** The container is the delivery mechanism and a primary security boundary.

**Impact:** Security; portability to Raspberry Pi.

**Dependencies:** TASK-001.

**Risks:** Wheels missing for arm64. Mitigation: choose dependencies with arm64 wheels and verify the build in CI.

**Acceptance Criteria:**
- [x] The image builds for both linux/arm64 and linux/amd64. *(amd64 on the dev host; arm64 built natively on a Raspberry Pi 4 on 2026-12-12 by the user and running healthy. The CI multi-arch Buildx run is tracked under TASK-004.)*
- [x] The container runs as a non-root user with a read-only root filesystem; only `/data` is writable.
- [x] All capabilities are dropped and `no-new-privileges` is set in Compose.
- [x] Compose publishes `127.0.0.1:8080:8080` by default.
- [x] The healthcheck uses `/healthz`.
- [x] Steady-state memory is ≤ 512 MB, verified in TASK-020 (Pi 4: peak 197.6 MiB).

**Implementation Notes:**
- Files: `Dockerfile` (multi-stage, `python:3.12-slim`, venv installed with `--require-hashes` from `requirements.txt`, uid 10001, `/data` volume, `python -m secbrief`), `docker-compose.yml`, `.dockerignore`.
- To make the healthcheck and read-only runtime verifiable, a minimal app was added: `src/secbrief/web/app.py` (only `/healthz`, process + DB check, API docs disabled) and `src/secbrief/__main__.py` (single uvicorn worker). TASK-006 extends this app; it is not new scope beyond that task.
- Verified (amd64): `docker compose build`/`up`: container healthy via the Dockerfile HEALTHCHECK (`/healthz`); runs as uid 10001; `touch /app/x` fails (read-only root), `/data` writable; Compose inspect shows `ReadonlyRootfs=true`, `CapDrop=[ALL]`, `no-new-privileges:true`; port bound `127.0.0.1:8080`.
- **Not verified here:** (1) arm64 image build: this host has no QEMU/binfmt for arm64 and installing it needs a privileged host change, which I did not make. Mitigation evidence: `uv pip compile --python-platform aarch64-manylinux_2_28 --only-binary :all:` resolves all 28 runtime packages to wheels, so no source builds are needed on arm64. The Dockerfile is architecture-agnostic; the multi-arch build is exercised in CI by TASK-004 (QEMU + Buildx). (2) Memory <= 512 MB: deferred to TASK-020 as specified.
- No memory limit is set in Compose: bulk syncs are designed to stream and the budget is verified in TASK-020 rather than enforced by OOM-kill.
- `docker compose` passes only `SECBRIEF_NVD_API_KEY` and `SECBRIEF_DISPLAY_TZ` for now; further variables are added as the tasks that introduce them land (documented in TASK-019). **Update (TASK-019):** Compose now passes every operator setting through (an empty value means the code default); only `SECBRIEF_DATA_DIR`, `SECBRIEF_HOST` and `SECBRIEF_PORT` are fixed by the image. Guarded by `tests/test_docs.py`.
- Base image is pinned by tag (`python:3.12-slim`), not digest; Dependabot (TASK-004) tracks the base image.
- **Status update 2026-12-12:** the image is now `python:3.13-slim` (Dependabot PR #1, verified in TASK-004's update note). Still open, and all of them need hardware or a live run rather than code: (1) the **arm64 build** (not verifiable on this x86-64 host; CI builds it with QEMU/Buildx once the workflow has run); (2) the **memory budget on a Raspberry Pi** (measured on x86-64: idle about 70-100 MiB, peak 197.5 MiB during the largest sync, well inside 512 MB; the Pi run is TASK-020).
- **Update 2026-12-12 (TASK-020):** the user built the image on a Raspberry Pi 4 Model B (aarch64) with `docker build` from the repository and ran it with the Compose-equivalent hardening flags (read-only root, all capabilities dropped, `no-new-privileges`, bind-mounted data directory owned by uid 10001); it reports healthy and serves pages. This closes the two open criteria above. Measurements are in TASK-020.

---

### TASK-004 — CI/CD pipeline

| Field | Detail |
|---|---|
| Category | Security |
| Status | In progress |
| Priority | High |

**Description:** Set up GitHub Actions workflows and Dependabot per Design-v1.md §13.4, plus a weekly contract-test workflow per §14.

**Motivation:** Supply-chain security and repeatable releases.

**Impact:** Security; reliability.

**Dependencies:** TASK-001, TASK-003.

**Risks:** Multi-arch builds under QEMU are slow. Mitigation: cache Buildx layers.

**Acceptance Criteria:**
- [x] Pull requests run lint, type-check, unit tests, Bandit and `pip-audit`, and fail on findings. *(live run seen 2026-12-12: `ci.yml` on the Dependabot pull request passed; every push to `master` also runs the same `checks` job on Python 3.12 and 3.13 through `image.yml`, all green)*
- [x] Pushes to `master` build the multi-arch image, run a Trivy scan (failing on critical findings) and push `ghcr.io/bbultitude/secbrief:edge`. *(live runs seen 2026-12-12: the `image` job succeeded on the last runs; the published `edge` manifest has `linux/amd64` and `linux/arm64`; the package is public, an anonymous pull token and manifest request returned 200)*
- [ ] Tags `vX.Y.Z` publish `:X.Y.Z` and `:latest`.
- [x] Dependabot is configured for pip, GitHub Actions and the Docker base image.
- [x] A weekly scheduled workflow runs the live contract tests (populated by the connector tasks).
- [x] No secrets are stored in the workflows. The GHCR push uses the built-in `GITHUB_TOKEN`.

**Implementation Notes:**
- Files: `.github/workflows/ci.yml` (PR + reusable: uv sync --frozen, hashed-requirements-vs-`uv.lock` drift check, ruff, mypy, pytest, Bandit, pip-audit), `image.yml` (push to `master` / tags `vX.Y.Z`: calls CI, builds amd64, Trivy gate, then multi-arch buildx push to GHCR with tags `edge`, `X.Y.Z`, `latest`), `contract.yml` (weekly + manual, runs `pytest -m contract`), `.github/dependabot.yml` (uv, github-actions, docker).
- Every third-party action is pinned to a full commit SHA with a version comment (resolved via `git ls-remote`; inputs checked against each action's `action.yml`). Dependabot keeps them current.
- Trivy runs as the `aquasec/trivy:0.77.0` container pinned by digest rather than `aquasecurity/trivy-action` (one fewer third-party action in the release gate; the action's `action.yml` was also not retrievable at the tag I looked up). `--ignore-unfixed` is used so only fixable CRITICAL findings fail the build; unfixed base-image CVEs would otherwise block releases with no possible remedy. This is my interpretation of "fail on critical" in Design-v1 §13.4: tell me if you want unfixed findings to fail too. Only the amd64 image is scanned (the arm64 image is built from the same Dockerfile, requirements and Debian packages).
- Contract tests: marker `contract` registered in `pyproject.toml`; default `addopts` deselects them. The weekly job tolerates pytest exit code 5 (no tests collected) until the connector tasks add contract tests; any real failure still fails the job.
- Verified locally: `actionlint` clean on all workflows; each CI command run locally (ruff, mypy, pytest, Bandit, pip-audit, export-drift diff, the exact Trivy command against the local image, exit 0). Bandit flagged the `0.0.0.0` bind in `__main__.py` (B104); kept deliberately (container-internal, Compose publishes to 127.0.0.1) with a justified `nosec`.
- **Status update 2026-12-12:** the repository has since been pushed, so the three open criteria below depend on the **results of the GitHub Actions runs, which Claude Code cannot read from this environment** (no GitHub CLI or network access to the Actions API was available). Action for the user: report the outcome of the latest runs of `ci.yml` (pull request and push), `image.yml` (multi-arch build, Trivy, GHCR `:edge` push; the GHCR package may need its visibility and write access set after the first push) and the first `contract.yml` run, then these criteria can be ticked or the failures fixed. Since this task was written CI also runs `tests/test_docs.py` and the Node-based watchlist tests (GitHub's Ubuntu runners include Node; a missing Node fails the test when `CI` is set).
- **Live run after TASK-032, 2026-12-13 (reported by the owner):** the `checks` job and the image creation completed successfully on the pushed fix; pytest reported 813 passed, 34 deselected. The Bandit step, which had failed the job and stopped the image build, now passes. The tag-publish criterion above is still open (needs a `vX.Y.Z` tag).
- Maintenance note: Dependabot (`uv` ecosystem) updates `uv.lock`; the CI drift check then fails until `requirements.txt` / `requirements-dev.txt` are re-exported with the `uv export` commands in their headers.
- **Open (needs a live run):** the three unchecked criteria cannot be confirmed until the repo is pushed to GitHub and the workflows run. Package `secbrief` on GHCR must also allow the repo's `GITHUB_TOKEN` to push (first push creates it; set package visibility to public if desired).
- **Update after Dependabot PR #1 (base image bumped to Python 3.13):** CI now runs the checks on a 3.12 + 3.13 matrix (3.12 = supported minimum, 3.13 = shipped in the image). The 3.13 image was verified locally (builds, healthy, serves a live CVE page) and the full suite passes on 3.13.
- **Live results read 2026-12-12 (TASK-020), from GitHub's public API without credentials:** `Image` push runs on `master` (latest `d26ef3f`, `4ee0b5c`, `d443ae5`) succeeded with `checks (3.12)`, `checks (3.13)` and `image` green; CodeQL runs passed; `ci.yml` has one run (the Dependabot PR, success). **Still open:** the tag criterion (`:X.Y.Z` and `:latest` only appear when `v1.0.0` is pushed; the registry currently lists only `edge`), and `contract.yml` has never run (its weekly schedule has not fired and it has not been started manually); the user can start it from the Actions tab (run workflow) so the first live contract run, including the new NVD keyword test, is seen. A Raspberry Pi `docker pull` of `:edge` was denied on 2026-12-12 although the package is public; the likely cause is a stale or invalid `ghcr.io` login in that Docker config (`docker logout ghcr.io`, then retry); not confirmed.
- **Status update 2026-12-17 (owner report):** the `Image` workflow published a new `:edge` after the Bundle D commit; the Raspberry Pi pulled it and it ran migrations 0011 and 0012. The push step runs last, after `checks` (the whole `ci.yml`) and the Trivy gate (fixable CRITICAL), so both passed for that commit. The manual `contract.yml` run on GitHub also passes after the Ubuntu skip change. Only the tag criterion stays open: it closes when `v1.0.0` is pushed and `:1.0.0` and `:latest` appear.

---

### TASK-005 — Connector framework, upstream budgets and scheduler

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | High |

**Description:** Build the common connector interface (`fetch(cve_id)` and `sync()`), normalised record types carrying `source_id`, `source_url` and `retrieved_at`, an outbound host allow-list, per-source global token buckets, per-source timeouts (10 s), the in-process scheduler with staggered jobs, run-on-start for overdue jobs, `sync_run` recording, and 30-day pruning of sync history.

**Motivation:** All data sources share these mechanics, and the global budgets protect upstream quotas.

**Impact:** Maintainability; reliability; upstream compliance.

**Dependencies:** TASK-002.

**Risks:** Scheduler duplication if multiple workers run. Mitigation: a single Uvicorn worker, enforced in configuration.

**Acceptance Criteria:**
- [x] Connectors register their allowed hosts, and requests or redirects to other hosts are rejected.
- [x] Global budgets are enforced per source, with NVD set to 5 requests/30 s without a key and 50 requests/30 s with one.
- [x] When a budget is exhausted, the lookup is served from cache with a "Source busy" status.
- [x] Every job writes a `sync_run` record. Overdue jobs run once on start-up.
- [x] Jobs are staggered and never run concurrently for the same dataset.
- [x] Unit tests cover the budget, timeout and allow-list behaviour.

**Implementation Notes:**
- `connectors/`: `base.py` (`Record` base dataclass with `source_id`/`source_url`/`retrieved_at`; `Connector`, `CveConnector.fetch`, `BulkConnector.sync`; `fetch_sections` concurrent fan-out returning per-source `SectionResult` with status OK / BUSY / UNAVAILABLE so one failing source never fails the others), `client.py` (`UpstreamClient`), `budget.py` (`Budget` sliding window, `nvd_budget`), `errors.py`.
- `UpstreamClient`: HTTPS only; host must be in the connector's declared `allowed_hosts` (`Connector.build_client` wires the two together); redirects are followed manually and each hop is re-validated against the allow-list and consumes budget (max 5); hard 10 s timeout per request; transport errors are re-raised as `UpstreamError` carrying only the exception type, so URLs, headers and keys never reach logs.
- Budgets: in-memory sliding window per source. NVD 5/30 s without key, 50/30 s with one (`nvd_budget`). Budgets are per process, which is correct under the single-worker design.
- `scheduler/runner.py`: APScheduler 3.x `AsyncIOScheduler` (pinned `<4`, since 4.x has a different API). `Job(name, interval, func, dataset)`; every run writes a `sync_run` row (`running` → `ok` / `error`, with truncated error text); jobs overdue at start-up (no successful run within the interval) run once, staggered by `stagger_seconds` (default 30 s) per job index; jobs sharing a `dataset` are serialised with a lock and `max_instances=1` prevents same-job overlap; `running` rows left by a crash are closed as `interrupted` on start; a built-in daily `sync_run_prune` job deletes rows older than 30 days. Single worker is enforced by `__main__` (`workers=1`).
- DB writes from jobs go through `asyncio.to_thread` so a busy SQLite writer cannot block the event loop; bulk connectors should do the same.
- Verified: 40 tests passing (budget window and recovery, NVD limits, allow-list incl. http/lookalike/IP/userinfo URLs, redirect to other host, redirect loop, budget exhaustion makes no request, timeout, error sanitising, fan-out partial success, scheduler recording, overlap, stagger, run-on-start, crash recovery, pruning); ruff, mypy strict, Bandit clean.
- **Closed in TASK-007:** "lookup is served from cache with a 'Source busy' status". The framework yields `SectionStatus.BUSY` when a budget is exhausted; the cache fallback itself belongs to the lookup service in TASK-007 and is verified there (TASK-007 criterion: stale/unavailable handling).
- Verified in TASK-007: `tests/test_lookup.py::test_busy_budget_after_success_shows_stale_busy` (budget exhausted after a prior success: no upstream call, cached NVD data kept, source marked busy+stale) and `tests/test_web_cve.py::test_stale_and_busy_messages` (page text "Source busy — showing cached data from …").

---

### TASK-006 — Web baseline and security controls

| Field | Detail |
|---|---|
| Category | Security |
| Status | Complete |
| Priority | High |

**Description:** Build the FastAPI application shell: base templates, vendored HTMX, the security headers and Content Security Policy (CSP), template auto-escaping, the allow-list sanitiser (nh3), input validation, per-IP request and cache-miss rate limiting, client-IP derivation (`CLIENT_IP_HEADER` + `TRUSTED_PROXIES`), friendly error pages, the JSON error format, `/healthz` and structured JSON logging. This covers Design-v1.md §6.1, §6.2, §9 and §12.3.

**Motivation:** These security controls must exist before any upstream content is rendered.

**Impact:** Security; consistency of all later pages.

**Dependencies:** TASK-001, TASK-002.

**Risks:** A strict CSP breaking HTMX. Mitigation: vendored HTMX, no inline scripts, and tests asserting the headers.

**Acceptance Criteria:**
- [x] All responses carry the CSP and headers specified in Design-v1.md §9, and no inline scripts are present.
- [x] No external asset is loaded.
- [x] The client-IP header is honoured only from `TRUSTED_PROXIES`, and spoofed headers from other addresses are ignored (tested).
- [x] Exceeding the per-IP limits returns 429 with `Retry-After`.
- [x] Hostile HTML and JavaScript in test content is rendered inert (tested).
- [x] `/healthz` returns 200 or 503 according to process and DB checks.
- [x] Logs are JSON on stdout and never contain API keys.
- [x] Stack traces are never exposed.

**Implementation Notes:**
- Files: `config.py` (`Settings.from_env`, fail-fast validation), `logging_config.py` (JSON formatter + secret redaction), `web/app.py` (`create_app` factory; `/healthz`; static mount; docs/OpenAPI disabled), `web/security.py` (headers middleware), `web/ratelimit.py`, `web/clientip.py`, `web/sanitise.py`, `web/errors.py`, templates `base.html`/`error.html`, `static/app.css`, vendored `static/vendor/htmx.min.js`.
- Vendored HTMX 2.0.11 (0BSD) from the npm tarball, with its sha512 verified against the registry; licence and provenance in `static/vendor/`. No CDN. `base.html` sets `htmx-config includeIndicatorStyles=false` so HTMX injects no inline `<style>` (which the CSP would block).
- Security headers are applied by a pure-ASGI middleware (outermost, so 429s carry them) and also inside `error_response` because Starlette's 500 handler runs outside the middleware stack. CSP is exactly the §9 value: no `unsafe-inline`.
- Client IP: socket peer by default. When `SECBRIEF_CLIENT_IP_HEADER` is set it is honoured only if the peer is in `SECBRIEF_TRUSTED_PROXIES`; for multi-value headers the right-most entry that is not itself a trusted proxy is used (earlier entries are client-controlled); malformed values fall back to the peer. Uvicorn's own `proxy_headers` is **disabled** (`__main__`), otherwise it would rewrite the peer from `X-Forwarded-For` for 127.0.0.1 and defeat this logic.
- Limits: in-memory per-IP sliding windows (`RateLimiter`, reusing `Budget`), memory-bounded at 10,000 tracked clients. `/healthz` and `/static/` are exempt from the per-IP request limit (so the Docker healthcheck and asset loads cannot self-throttle a client). The cache-miss limit is exposed as `enforce_lookup_miss(request)` for the lookup service (TASK-007) to call only when an upstream fetch is needed; it is covered by a test route here.
- Errors: HTML pages for browsers, JSON per §12.3 for `/api/*` and `/healthz`; validation errors return 400 (not FastAPI's 422) naming only the parameter, never the submitted value; unhandled errors return a generic 500 and the traceback goes to the server log only.
- Sanitiser: `sanitise_html` / Jinja filter `vendor_html` (nh3 allow-list: a[href], p, br, ul, ol, li, code, pre, em, strong, b, i, blockquote; http/https/mailto only; rel noopener/noreferrer/nofollow). Bandit B704 suppressed on the single `Markup(...)` wrap of already-sanitised output, with the reason stated inline.
- Logging: one JSON object per line on stdout (`log_config=None` so uvicorn uses it too); configured secrets (NVD key) are redacted from messages and tracebacks. Uvicorn access logging is off (design: IP is logged for rate limiting only).
- Additions to the design's §13.2 variable list, for the TASK-019 README: `SECBRIEF_HOST` (bind address; code default `127.0.0.1`, the Docker image sets `0.0.0.0` since Compose publishes only to `127.0.0.1`). `SECBRIEF_PORT` is read in `__main__`. Remaining §13.2 variables are added to `Settings` by the tasks that use them.
- Verified: 78 tests passing; ruff, mypy (strict), Bandit, pip-audit clean. In the real container: CSP and the other headers present on a 404 page; `Server` header absent; 70 requests with rotating spoofed `X-Forwarded-For` gave 60x404 + rest 429 (spoofing ignored); JSON 429 body with `Retry-After`; JSON logs on stdout.

- **UI testing (real browser, Playwright against the running container):** 404 and 429 pages load with title/heading correct; HTMX 2.0.11 initialises under the strict CSP (`window.htmx` present); 0 inline `<script>`/`<style>` elements; all requests same-origin (page, `app.css`, `htmx.min.js`, favicon); no CSP violations in the console (only the intentional 404/429 resource messages); accessibility tree shows skip link, banner, main landmark and h1; at 375 px width there is no horizontal scroll and the 429 page (screenshot reviewed) renders with correct gutters and the live retry countdown. UI testing found one defect, a missing `/favicon.ico` producing a console 404 on every page; fixed with `static/favicon.svg` + `<link rel="icon">` and re-verified.
- Browser UI checks are manual (Playwright MCP), not an automated suite in CI. An automated browser suite (Python Playwright in CI) is possible if you want one; not added because it was not in the approved task list.

---


### TASK-007 — CVE.org and NVD connectors, lookup service and CVE detail page

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | High |

**Description:** Implement the CVE.org (CVE Services API) and NVD API 2.0 connectors, the lookup service (validation → cache TTL → parallel fan-out → merge → persist), the `/cve/{id}` page with progressive HTMX section loading, `/api/v1/cve/{id}`, and the dashboard lookup box. Resolve Placeholder P-01 for both sources.

**Motivation:** This is the core of the CVE lookup capability.

**Impact:** User experience; accuracy.

**Dependencies:** TASK-005, TASK-006.

**Risks:** NVD enrichment backlog. Mitigation: display the CNA score from CVE.org with a label showing which score is in use.

**Acceptance Criteria:**
- [x] Invalid IDs return 400, and IDs not in the CVE List return 404 with a friendly page.
- [x] Cached results newer than `SECBRIEF_CVE_CACHE_TTL_HOURS` are served without upstream calls.
- [x] The page shows the description, CNA, dates, CVSS from both CNA and NVD (labelled), CWE and references, each with its source and retrieval time.
- [x] When an upstream fails, cached data is shown marked stale, or the section reads "Source unavailable".
- [x] `SECBRIEF_NVD_API_KEY` is used when set and never exposed.
- [x] P-01 is resolved for CVE.org and NVD: contracts confirmed, fixtures recorded, contract tests added.

**Implementation Notes:**
- **Schema gap (Handoff §9) and resolution:** Design-v1 §8 cannot store per-source retrieval time/status for CVE-level data or CWE ids. Raised with the user, who chose additive tables: migration `0002` adds `cve_source(cve_id, source_id, source_url, retrieved_at, status, error)` (retrieved_at = last *successful* retrieval, status/error = latest attempt, so a failed refresh leaves data visibly stale) and `cve_cwe(cve_id, cwe_id, source)`. Existing tables are unchanged. **Deviation from Design-v1 to be ratified in Design-v2.** Later connectors reuse `cve_source` for their section status.
- **P-01 resolved for CVE.org and NVD** (live, 2026-12-12; no API key needed for either):
  - CVE.org: `GET https://cveawg.mitre.org/api/cve/{id}` returns CVE JSON 5.x (`cveMetadata`, `containers.cna`). Unknown ID: HTTP 404 `{"error":"CVE_RECORD_DNE"}`. State `REJECTED` carries `rejectedReasons` instead of descriptions; any other state (e.g. `RESERVED`) is treated as not in the CVE List. CNA CVSS lives in `containers.cna.metrics[].cvssV{4_0,3_1,3_0}`; ADP (e.g. CISA) scores are deliberately not shown as CNA scores. The site `services.cve.org` is not the API (and did not resolve from the sandbox).
  - NVD: `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={id}`, optional `apiKey` header. Unknown ID returns **200 with an empty `vulnerabilities` list** (handled as "no record", not an error). Metric entries have `type` Primary (NVD's own analysis) or Secondary (CNA/third parties); only Primary is labelled NVD, since CNA scores already come from CVE.org. Records "Awaiting Analysis" carry only Secondary scores, which is the enrichment-backlog case shown with an explanatory message and the CNA score. CVSS v2 is not displayed (design lists 3.1/4.0; 3.0 is also kept for older CVEs). CWE ids matching `CWE-<n>` only (NVD-CWE-Other/noinfo are skipped).
  - Fixtures: real recorded responses in `tests/fixtures/` (Log4Shell, an Awaiting-Analysis CVE, a rejected CVE, a nonexistent ID; see its README). Live contract tests in `tests/contract/` (marker `contract`, weekly job) passed against the real services when written.
- **Lookup strategy** (`services/lookup.py`): CVE.org first (decides 404 and stops garbage IDs spending NVD's 5 requests/30 s), then the remaining sources concurrently within the remaining share of a 15 s total deadline (Design-v1 §4.2). Per-source freshness uses the 24 h TTL (`SECBRIEF_CVE_CACHE_TTL_HOURS`); a source that just failed is not retried for 5 minutes (in-memory back-off); concurrent visitors for one CVE share a single upstream call (per-CVE lock); a connector bug is isolated to its own section. `cve_source.error` holds `busy` when a budget was exhausted.
- **Pages:** `/` (lookup box, accessible label, HTML pattern hint) → `/lookup?cve=` (normalises, 303 to `/cve/{ID}`, 400 with guidance if invalid); `/cve/{id}` renders CVE.org data immediately and loads the NVD block through HTMX (`/cve/{id}/section/nvd`); `?wait=1` renders everything server-side (also the no-JavaScript fallback link). The section endpoint refuses to query NVD for CVEs that are not already cached. Every section states its source, link and retrieval time (CNA score, CWE and references cite CVE.org; NVD block cites NVD). Vendor text is escaped; non-http(s) reference URLs are shown as text, not links. Times display in `SECBRIEF_DISPLAY_TZ`.
- **API:** `/api/v1/cve/{id}` returns the normalised record plus `stale` and per-source `source_status` (`ok` / `stale` / `busy` / `unavailable`, with source URL and retrieval time); errors use the §12.3 formats (400/404/429/503).
- **Rate limiting:** `enforce_lookup_miss` is called only when a request will trigger upstream calls, so cached page views do not count against `SECBRIEF_LOOKUP_MISS_LIMIT_PER_MIN`; the HTMX section request is not counted a second time (it is still subject to the per-IP request limit and the NVD budget).
- **Hardening added:** htmx config now also sets `allowEval:false` and `allowScriptTags:false`; connectors refuse non-canonical IDs before building any URL; NVD key is a header only, hidden from `Settings.__repr__`, redacted from logs, and tested absent from every response.
- **Settings added:** `SECBRIEF_CVE_CACHE_TTL_HOURS`, `SECBRIEF_DISPLAY_TZ` (validated IANA name), `SECBRIEF_NVD_API_KEY`.
- **Verified:** 140 tests passing (parsers on real fixtures, connectors, lookup service incl. TTL/stale/busy/back-off/coalescing/deadline, web routes, API), ruff, mypy strict, Bandit, pip-audit clean.
- **UI testing (real browser, Playwright against the container using live CVE.org and NVD):** dashboard form with a messy input (`  cve-2021-44228 `) redirected to the canonical URL; CVE page rendered, then HTMX fetched `/section/nvd` and swapped in the NVD score (10.0 Critical, CWE-917) with the placeholder gone; live Awaiting-Analysis CVE showed the CNA score (4.3) plus the NVD backlog message; unknown CVE gave a friendly 404 with correct landmarks; invalid ID gave a 400 with format guidance; `?wait=1` made no HTMX request; zero console errors or warnings (no CSP violations) on the CVE pages; at 360 px no horizontal overflow (long URLs wrap, vector wraps inside the scrollable table; screenshot reviewed). UI testing found that the CNA score, CWE and References sections lacked their own source/retrieval line (criterion requires it); fixed and re-verified in the browser (each section now shows its source), with a regression test.
- Not done here: the watchlist star on the CVE page (TASK-017), KEV/EPSS, EOL and remediation sections (TASK-008, 009, 010+), and the page footer/About attribution (TASK-018).

---

### TASK-008 — KEV and EPSS sync, and the Exploited / Now Critical view

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | High |

**Description:** Build the CISA KEV sync (every 6 hours) and the FIRST EPSS sync (daily bulk, per-CVE fallback) with bounded snapshot retention (Design-v1.md §7.3). Prefetch full records for newly added KEV CVEs. Build the `/exploited` view with three panels: recent KEV additions, older CVEs newly exploited (published more than 365 days before being added to KEV), and EPSS movers. Add KEV and EPSS sections to the CVE page, and `/api/v1/kev`. Resolve P-01 for KEV and EPSS.

**Motivation:** Lets users see what is actively exploited, including older CVEs that have newly become critical.

**Impact:** Security prioritisation.

**Dependencies:** TASK-007.

**Risks:** EPSS dataset size on a Pi. Mitigation: stream-parse the file and apply the retention bounds.

**Acceptance Criteria:**
- [x] KEV fields (date added, due date, ransomware use, required action) appear on the CVE pages.
- [x] The three panels on `/exploited` follow `SECBRIEF_KEV_WINDOW_DAYS` and `SECBRIEF_EPSS_MOVER_THRESHOLD`.
- [x] EPSS snapshots are retained only within the §7.3 bounds and pruned daily.
- [x] KEV prefetch respects the global budgets.
- [x] P-01 is resolved for KEV and EPSS.

**Implementation Notes:**
- **Gap resolved with the user (Handoff §9):** Design-v1 §7.2 specifies one transaction per bulk dataset. A real run showed the EPSS load (425k rows) holding SQLite's single write lock for ~5.5 s locally (~9 s in the container), so concurrent visitor lookups failed with `database is locked` (and the KEV job was recorded as failed). The user chose **chunked commits**: the EPSS file is first validated in a read-only pass (a bad file writes nothing), then loaded in 25,000-row commits with a 0.1 s pause between them. Trade-off: the load is not atomic (a failure mid-load leaves a valid partial update; re-running is idempotent; readers can briefly see a mix of yesterday's and today's scores). **Deviation from Design-v1 §7.2 to be ratified in Design-v2.** KEV (1.8k rows) is still a single transaction.
- **P-01 resolved for KEV and EPSS** (live, 2026-12-12, no keys): KEV `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (≈1.9 MB JSON, `ETag`/`Last-Modified` supported, used for conditional requests; 1,826 entries). EPSS bulk: `https://epss.cyentia.com/...` 301s to `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`, which 302s (relative `Location`) to the dated file; we start at the final host and allow both hosts. File: 3 MB gzip, 425,631 rows, first line `#model_version:…,score_date:YYYY-MM-DDT…Z`, header `cve,epss,percentile`; 42,568 rows have percentile ≥ 0.90. EPSS per-CVE fallback: `GET https://api.first.org/data/v1/epss?cve=` (an unknown CVE returns 200 with `data: []`). Fixtures in `tests/fixtures/{kev,epss}`; 4 live contract tests added (`tests/contract/test_kev_epss_live.py`), all passing.
- **Components:** `connectors/kev.py` (pure `parse_kev`, `KevConnector`: conditional GET, in-memory ETag, `new_ids` from each sync), `connectors/epss.py` (`EpssBulkConnector`: streamed to a temp file, 100 MB cap, then loaded in a worker thread; `EpssConnector`: per-CVE fallback, skipped when bulk data already covers the CVE via `Connector.satisfied`), `storage/datasets.py` (`Datasets`: KEV mirror, EPSS load, pruning, and the queries behind the Exploited view), `services/jobs.py` (jobs + prefetch), `UpstreamClient.stream` (same allow-list/redirect/budget rules as `get`).
- **Safeguards:** KEV mirror refuses a feed with < 100 entries and a malformed feed never wipes the table; EPSS rejects a file with a bad header/date, < 1,000 valid rows or > 1% invalid rows, before writing anything; the scheduler's `database is locked` failure mode is covered by a test that a second writer with no busy timeout gets in at every chunk boundary.
- **Jobs (scheduler, §6.7):** `kev_sync` every 6 h, `epss_sync` daily, `epss_prune` daily (30-day snapshot bound; snapshots kept only for percentile ≥ 0.90, KEV, or locally cached CVEs). After each KEV sync, CVEs newly added **within the window** (the first sync reports the whole catalogue as new, so older entries are deliberately skipped) are prefetched through the normal lookup path, capped at 50 per sync, so per-source budgets apply (a busy source is recorded and retried on a later visit). Prefetch is best-effort: its failures are logged and never fail the KEV job. The scheduler only runs in the production factory (`create_production_app`); `create_app` defaults to no scheduler so tests never touch the network.
- **Exploited view** (`/exploited`): (a) KEV additions in `SECBRIEF_KEV_WINDOW_DAYS` (default 30); (b) older CVE newly exploited (published > 365 days before KEV add; only CVEs already cached can be aged, which the page says); (c) EPSS movers: score rise ≥ `SECBRIEF_EPSS_MOVER_THRESHOLD` (default 0.1) against a snapshot ≥ 7 days older. Movers cannot appear until ~7 days of snapshots exist and the page says so while history builds. Each dataset shows its source link and last sync, with a "may be out of date" notice when older than 2× its interval. `/api/v1/kev?days=` (1-365, else 400). Nav link added. CVE page gains an Exploitation section (KEV listing with required action, EPSS score/percentile/date) with sources; KEV is shown as "not yet synced" rather than a false "not listed" before the first sync.
- **Settings added:** `SECBRIEF_KEV_WINDOW_DAYS`, `SECBRIEF_EPSS_MOVER_THRESHOLD`.
- **Verified:** 208 tests passing + 6 live contract tests; ruff, mypy (strict), Bandit, pip-audit, actionlint clean.
- **Live run (production app, real CISA/FIRST/CVE.org/NVD, fresh volume, with ~200 simulated visitor lookups running during the loads):** all jobs `ok`; KEV 1,826 rows; EPSS 425,564 rows changed in 14 s; 42.8k snapshots; DB 37 MB; **container memory peaked ≈ 95 MiB** (budget 512 MB); every visitor request returned 200 (slowest 2.0 s) while the bulk loads ran. The first live run, before chunking, reproduced the lock failure and is what led to the deviation above.
- **Storage note for Pi/SD:** the 30-day snapshot bound keeps ≈ 43k rows/day (≈ 1.3M rows at steady state, tens of MB); this follows from the design's percentile ≥ 0.90 rule, so SSD storage is advisable (already recommended in §10).
- **UI testing (real browser against the live container):** `/exploited` rendered real data (47 KEV additions, 5 older CVEs newly exploited, truthful "retrieved" times, no stale notices once jobs succeeded; the earlier run correctly showed "KEV data may be out of date" while its job had failed); clicking a table row opened the CVE page whose Exploitation section showed the real KEV listing and EPSS score with sources; a busy NVD source degraded only its own block; console clean; no page-level horizontal overflow at 360 px. Defects found by UI testing and fixed: CVE ids/dates wrapped mid-token (now `nowrap`); scrollable table regions were not keyboard-focusable (now `tabindex=0`, `role=region`, labelled; regression test). Visual styling is deliberately minimal pending TASK-021.

---

### TASK-009 — Lifecycle sync, EOL banner and appliance note

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | High |

**Description:** Implement the endoflife.date sync and the `lifecycle-overrides.yaml` mechanism (repo default, replaceable from `/data`), the platform-to-lifecycle mapping, the EOL banner (FR-04) and the appliance-base note (FR-05) on CVE pages. Resolve Placeholder P-03 (Photon OS lifecycle source) and P-01 for endoflife.date.

**Motivation:** Directs effort to upgrading an end-of-life OS instead of remediating CVEs individually.

**Impact:** Security posture; decision quality.

**Dependencies:** TASK-007.

**Risks:** Product-name mismatches. Mitigation: a tested mapping table, with the raw vendor name always displayed.

**Acceptance Criteria:**
- [x] EOL status is data-driven and never hard-coded.
- [x] Every override entry requires a vendor source URL, and entries without one are rejected at load time.
- [x] The EOL banner text and source link appear for any EOL affected platform.
- [x] The appliance note appears for all six Linux families.
- [x] P-03 is resolved and its outcome recorded in the Implementation Notes.
- [x] P-01 is resolved for endoflife.date.

**Implementation Notes:**
- **P-03 resolved:** Photon OS **is** covered by endoflife.date (`photon`: releases 1.0 to 5.0, vendor policy link = VMware's Photon announcement), so no override is needed for it; `config/lifecycle-overrides.yaml` ships empty with a documented example. **P-01 resolved for endoflife.date** against the live v1 API (`GET https://endoflife.date/api/v1/products/{slug}`, no key): fields used are `result.name`, `links.releasePolicy` (vendor page, falling back to `links.html`), and per release `name`, `eolFrom` (security-support end), `eoasFrom` (active-support end), `isEol`. Real responses for all 13 products are in `tests/fixtures/endoflife/`; live contract tests (weekly job) check three products' shape and that every mapped slug still exists.
- **Components:** `services/platforms.py` (the tested mapping table `PRODUCT_SLUGS`: canonical `platform.product` per family to endoflife slug; `lifecycle_key`; appliance families; the exact FR-04/FR-05 texts), `storage/lifecycle.py` (`LifecycleStore`: stable-id upsert, prune, `link_platforms`, `ensure_platform` for the remediation connectors to call, `platforms_for_cve`), `connectors/lifecycle.py` (`parse_product`, `load_overrides`, `LifecycleConnector`), daily `lifecycle_sync` job (own dataset), CVE page "Affected platforms" section.
- **Release naming convention for the remediation connectors (TASK-010 to 013):** `platform.product` must be a key in `PRODUCT_SLUGS` and `platform.release` must equal the endoflife.date release name exactly (e.g. Windows Server `2022`, `2012-r2`; Debian `12`; Ubuntu `24.04`; RHEL `9`; SLES `15.6`; Photon `4.0`; Alpine `3.20`; Amazon Linux `2023`/`2`; Windows client releases use endoflife's names such as `11-24h2-w`, which TASK-010's MSRC mapping must produce). Raspberry Pi OS uses its Debian base release number and resolves to Debian's lifecycle. Unmapped platforms are listed with no lifecycle claims. A new product needs one line in `PRODUCT_SLUGS` (and an override entry if endoflife.date lacks it).
- **EOL is data-driven, never hard-coded:** stored at sync time from the source flag or security-end date, and also re-derived at read time from the stored date so a date passing between daily syncs takes effect immediately (tested). The 'security end' used is endoflife's `eolFrom`, which for Debian is the end of LTS support (Debian's own security team ends earlier, shown by `eoasFrom`).
- **Overrides:** an entry needs `product`, `release` (quoted string), and an https vendor `source_url`; unknown keys, bad dates, non-https URLs and non-quoted releases are rejected, with every problem listed. An invalid file is rejected **as a whole** and the app **refuses to start** (validated in the lifespan) and the sync fails before any network call, so a bad file is never half-applied. A file in `/data` replaces the shipped default. **Precedence (decided by the user, 2026-12-12): overrides only fill gaps.** An entry is used only when endoflife.date has no row for that product + release; if endoflife.date later gains the release, the synced data takes over the row (implemented as `LifecycleStore.upsert(..., only_over=OVERRIDE)`; tests: override ignored when endoflife has the release, and gives way when it gains it). This supersedes the original "replace" behaviour.
- **Sync behaviour:** 13 products, one request each, sequential. If some products fail, the others are stored, the failed products' existing rows are kept (not pruned) and the job is recorded as an error naming them. Releases that vanish upstream are removed. Row ids are stable so platform links survive.
- **Judgement call on FR-04:** the "upgrade instead of remediating" banner is shown for every status except `not_affected`; a not-affected EOL platform gets a neutral "Security support ended …; this CVE does not affect it" line, because the upgrade advice is irrelevant to a CVE that does not touch it. **User decision (2026-12-12): defer the final treatment of this banner to the TASK-021 visual design pass**; current behaviour stays until then (also tracked in `Docs/Pending-Design-Changes.md`). The appliance note (FR-05) is family-based and shown for all six Linux families regardless of status, as specified.
- **Platforms section only appears when `affected_platform` rows exist.** Those rows are created by the remediation connectors (TASK-010 to 013), so until then it is exercised with rows created through the real `ensure_platform` path.
- **Verified:** 283 tests passing (+ 8 live contract tests); ruff, mypy strict, Bandit, pip-audit clean. Live run: the production app synced all 13 products (252 releases, job `ok`; e.g. Photon 3.0 correctly EOL since 2025-10-02, Alpine 3.20 EOL since 2026-04-01).
- **UI testing (real browser, live data):** seven platforms on a real CVE page rendered correctly: three upgrade banners with the exact FR-04 text, security-end dates and vendor policy links (Debian 11, Photon 3.0, Windows Server 2012 R2); supported releases show "Security support until …" with a link; five appliance notes (Debian, Raspberry Pi OS, Photon x2, Alpine) and none for Windows; Raspberry Pi OS 12 resolved to Debian 12's lifecycle; console clean; no overflow. UI testing is what exposed the not-affected banner problem above.
- **Security review finding (fixed):** the upstream `releasePolicy` URL was stored and rendered as a link without a scheme check, unlike override URLs. Upstream URLs now go through the same validator as overrides (absolute `https` with a host; otherwise fall back to the endoflife.date page, then a synthesised `https://endoflife.date/<slug>`), and the template only renders `https://` links (else "Lifecycle source unavailable"). The CSP already blocks `javascript:` navigation, so this is a second layer. Regression tests cover bad schemes at parse time and a tampered database value at render time. Other upstream-derived links were checked: reference URLs are already restricted to http(s); source links for CVE.org, NVD, KEV and EPSS are constants.

---

### TASK-010 — MSRC connector (Windows remediation)

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | High |

**Description:** Implement the MSRC connector, mapping affected products and builds, KBs, remediation types, and the mitigations, workarounds, FAQ and exploitation assessment text, displayed verbatim. Map MSRC product names to `platform` records. Resolve P-01 for MSRC.

**Motivation:** Windows remediation is a primary use case.

**Impact:** Reduces research time for Windows CVEs.

**Dependencies:** TASK-007, TASK-009.

**Risks:** Registry or config detail often appears only in linked KB articles. Mitigation: display the vendor text verbatim and always link the KB, with no inference.

**Acceptance Criteria:**
- [x] For a known Windows CVE, the page lists affected products with their KB numbers and links.
- [x] Mitigations and workarounds are shown verbatim through the sanitiser.
- [x] Products with no remediation show the FR-03 message.
- [x] Windows products that have reached EOL show the EOL banner from TASK-009.
- [x] The raw MSRC product name is displayed alongside the mapped platform.
- [x] P-01 is resolved for MSRC.

**Implementation Notes:**
- **P-01 resolved for MSRC** (live, 2026-12-12, no key). Two per-CVE calls on the Security Update Guide API (`https://api.msrc.microsoft.com/sug/v2.0/en-US/`): `vulnerability/{CVE}` (exploitability fields; Mitigation / Workaround / FAQ articles as HTML; 404 when MSRC has no entry) and `affectedProduct?$filter=cveNumber eq '{CVE}'` (one row per product and architecture with `kbArticles`: KB number and URL, fixed build, supersedence, reboot flag; 200 with no rows for an unknown CVE). `cvrf/v3.0/cvrf/{CVE}` is **not** a per-CVE endpoint (404); the monthly CVRF documents (about 4 MB each) are therefore not needed, so there is no conflict with the §4.2 uncached-lookup budget. Real responses for four CVEs are in `tests/fixtures/msrc/`; live contract tests added (`tests/contract/test_msrc_live.py`, weekly job). `fixedBuildNumber` is often null for older products and the product list also carries non-OS items (Azure, SQL Server, "WebP Image Extension"), so only product names starting with "Windows" in the `Windows` and `ESU` families are kept (application-level fixes are out of scope per §3.4).
- **Schema gap raised and resolved with the user (Handoff §9):** Design-v1 §8 has nowhere for the raw vendor product name or for CVE-level mitigation/workaround/FAQ/exploitability text (`remediation` requires a platform; MSRC publishes these per CVE). The user chose **additive tables**: migration `0003` adds `cve_advisory(cve_id, source_id, kind, ordinal, text)` and `affected_vendor_product(cve_id, platform_id, source_id, vendor_product)`. Existing tables unchanged. **Deviation from Design-v1 to be ratified in Design-v2** (listed in `Docs/Pending-Design-Changes.md`). The Linux connectors (TASK-011 to 013) can reuse both tables.
- **Components:** `connectors/msrc.py` (`parse_msrc`, `MsrcConnector`, self-imposed `msrc_budget()` of 60 requests/minute because MSRC publishes no limit; the OData filter is built only from a canonical CVE id), records in `connectors/records.py`, `services/platforms.py` (`windows_platform` mapping table, `lifecycle_candidates`), `LookupService._store_msrc` (replaces the Windows-family rows, remediation, vendor names and advisories for the CVE in one transaction; `cve_source` records status), `LifecycleStore.platforms_for_cve` / `advisories_for_cve`, new `partials/platforms.html` loaded through HTMX (`/cve/{id}/section/platforms`, `?wait=1` fallback), `/api/v1/cve/{id}` now also returns `platforms` (with `remediations` and `vendor_products`) and `advisories`.
- **Behaviour:** the page section "Affected platforms and remediation" always renders. Each platform lists its KBs (link to the vendor KB page, fixed build, update type, ESU marker, reboot flag, supersedence), the raw MSRC product names, then the EOL banner/appliance note from TASK-009. A listed product with no KB shows "No vendor remediation published (as of <time>)" (FR-03). CVE-level Microsoft text (exploitability assessment as plain text; mitigations, workarounds, FAQ as vendor HTML through `vendor_html`) follows the platforms. A CVE with no Windows products reads "Microsoft's Security Update Guide lists no Windows products for this CVE." Platform status is `affected` (MSRC only lists affected products; remediation presence is what distinguishes the FR-03 case). Architectures and Server Core variants share one platform; identical KB + build pairs are stored once; vendor KB URLs that are not https are replaced by `support.microsoft.com/help/<KB>`; vendor article text is capped at 20,000 characters and 50 articles; a truncated product list (count > rows) is refused rather than shown partial.
- **Mapping and release names:** platform release uses endoflife.date names (`11-24h2`, `2012-r2`, `2008-r2-sp1`, `23h2-ac`, `20h2-sac`...); a test asserts every mapped name in the recorded CVEs resolves to a real lifecycle row. Products with no mapping (Windows Vista, Windows RT 8.1) keep their raw name and an empty release, with no lifecycle claim. The raw release strings are shown as-is for now (e.g. "Windows Server 2008-r2-sp1"); friendlier display names belong to TASK-021.
- **Windows client edition decision (user, 2026-12-12):** MSRC names client versions without an edition but endoflife.date has Enterprise/Education (`-e`) and Home/Pro (`-w`) rows with different dates. A client platform links to the **later (-e) row first**, then exact, then `-w`, so a still-supported edition is never told to stop patching; the page then states "Lifecycle dates are for the Enterprise/Education edition; Home/Pro support may have ended earlier." LTSC/IoT rows are never used. This supersedes the "-w" mapping mentioned in TASK-009's notes. Logged in `Docs/Pending-Design-Changes.md`.
- **Tests:** 40 new tests in `tests/test_msrc.py` (parsers on real fixtures, mapping table, connector request shape and failure modes, storage replace-not-duplicate, page, FR-03, hostile vendor HTML rendered inert, progressive loading, MSRC outage degrading only its own section, API); `tests/helpers.py` mock serves MSRC fixtures. Verified: 333 tests passing (+ 10 live contract tests passing against the real services); ruff, mypy strict, Bandit, pip-audit clean.
- **UI testing (real browser, container with live MSRC and endoflife.date):** CVE-2017-0144 loaded the MSRC section through HTMX (no `aria-busy` left), listed 13 platforms with KB links, raw product names, ESU markers and the exploitability text; after the lifecycle sync the EOL banners appeared for Windows 7, 8.1, Server 2008/2008 R2/2012/2012 R2 and client 10 releases, Server 2016 showed "Security support until 2027-01-12", and the Enterprise-edition note appeared on Windows 10 1607; console clean; no horizontal overflow at 375 px (screenshot reviewed).
- **Not done / limits:** KB download-catalogue links are not stored (the KB page links onward); products without a lifecycle mapping (Vista, RT) get no EOL banner; the page does not yet show MSRC severity/CVSS (CVSS stays CNA/NVD per TASK-007).

---

### TASK-011 — Debian family connectors

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | High |

**Description:** Build the Debian Security Tracker connector (daily bulk sync, streamed) and the Ubuntu per-CVE connector, and map Raspberry Pi OS to its Debian base release with the Pi-specific-packages note. Resolve P-01 for both sources.

**Motivation:** Covers the primary Linux platforms (Ubuntu Server and Raspberry Pi OS).

**Impact:** Linux remediation coverage.

**Dependencies:** TASK-007, TASK-009.

**Risks:** Debian bulk file size on a Pi. Mitigation: stream-parse it and upsert only changed rows.

**Acceptance Criteria:**
- [x] For each Debian and Ubuntu release, the status and fixed package version are shown with a source link.
- [x] Raspberry Pi OS rows show the Debian base release and the tracking caveat.
- [x] The bulk sync stays within the §4.2 memory budget.
- [x] P-01 is resolved for Debian and Ubuntu.

**Implementation Notes:**
- **P-01 resolved for Debian and Ubuntu** (live, 2026-12-12, no keys).
  - Debian: `GET https://security-tracker.debian.org/tracker/data/json` is one JSON object of about 99 MB (16.7 MB gzipped, `Last-Modified` present): `{source_package: {CVE-id: {description, scope, releases: {codename: {status, fixed_version, urgency, repositories, nodsa_reason}}}}}` with 88k CVEs and 308k release rows. `status` is `resolved` / `open` / `undetermined`; `resolved` with `fixed_version` "0" means never affected; `urgency` "end-of-life" means it will not be fixed. It carries only `bookworm`, `trixie`, `forky` and `sid` (Debian 11 has left the tracker). There is no per-CVE JSON, only an HTML page, so the bulk file is the design's source. A plain `json.load` peaked at about 400 MB RSS in a test.
  - Ubuntu: `GET https://ubuntu.com/security/cves/{CVE}.json` returns `packages[].statuses[]` (`release_codename`, `status`, `description` = fixed version when `released`, `pocket` incl. `esm-infra`/`esm-apps`); unknown CVE is 404. **Latency risk:** cold responses were slow or failed (17 s, 42 s, 50 s then 504; cached ones about 1 s), so with the 10 s per-source timeout Ubuntu will often show "Source unavailable" on a first visit and succeed on a later one (the 5-minute retry back-off applies). The rest of the page is unaffected. Real responses for two CVEs and a 404 are in `tests/fixtures/ubuntu/`; an excerpt of the real tracker file is `tests/fixtures/debian/sample.json`. Live contract tests added (`tests/contract/test_distro_live.py`, weekly job).
- **Schema gap raised and resolved with the user (Handoff §9):** Design-v1 §7.1 reads bulk data "from storage" but §8's `remediation` / `affected_platform` need a cached `cve` row, and the tracker covers about 88k CVEs we have not cached. The user chose an **additive mirror table**: migration `0004` adds `debian_tracker(cve_id, package, release, status, fixed_version, urgency, note)` with no foreign key (like the KEV/EPSS mirrors). A lookup copies a CVE's rows into the normal platform/remediation tables. **Deviation from Design-v1 to be ratified in Design-v2** (`Docs/Pending-Design-Changes.md`). The mirror keeps `bookworm`/`trixie`/`forky` (sid and `TEMP-` ids excluded): 224,081 rows, whole database about 60 MB.
- **Components:** `connectors/debian.py` (`_Reader` incremental JSON reader written on the standard library rather than adding `ijson`, `iter_cves`, `DebianTrackerConnector` bulk sync spooled to a temp file with a 300 MB cap, `DebianCveConnector` which reads the local mirror and makes no network call, `debian_findings`), `storage/debian.py` (`DebianStore.load`), `connectors/ubuntu.py` (`parse_ubuntu`, `UbuntuConnector`, self-imposed 30 requests/minute budget because Ubuntu publishes no limit), neutral `Finding` / `PlatformFindings` records, `LookupService._store_findings` (shared `_write_platform_data` with MSRC; a source only deletes the platform rows it owns, so Debian and Ubuntu, which share family `debian`, never remove each other's data), daily `debian_sync` job (own dataset), release tables `DEBIAN_RELEASES` / `UBUNTU_RELEASES` (generated from endoflife.date codenames; a test checks every endoflife release is covered and agrees; an unknown codename is shown raw with no lifecycle claim).
- **Load behaviour:** pass 1 validates and writes nothing (fewer than 50,000 valid rows or more than 1% unknown statuses is refused); pass 2 upserts in 25,000-row commits (same chunked-commit deviation as EPSS) writing only rows that differ; pruning runs per package, plus a final removal of vanished packages. Re-running changes 0 rows (tested). **Memory:** the first version decoded a whole package at a time and peaked at about 408 MiB in the container; reading one CVE entry at a time and pruning per package brought the real first load to a **peak of 197.5 MiB** (idle about 73 MiB; budget 512 MB), in 25 s locally, 224,081 rows.
- **Status mapping:** Debian `resolved` with a version is `fixed` (package remediation with the fixed version and a link to the tracker page); `resolved` "0" is `not_affected`; `open` is `affected` (or `will_not_fix` for urgency end-of-life; the no-DSA reason is kept in the package line); `undetermined` is `under_investigation`. Ubuntu: `released` `fixed`, `not-affected`, `ignored` `will_not_fix`, `needs-triage` `under_investigation`, `needed`/`active`/`pending`/`deferred` `affected`, anything else `unknown`; `DNE` (package absent) and the `upstream` pseudo-release are skipped; ESM pockets are labelled "Ubuntu Pro / ESM". A platform can have several packages: its single status is the least reassuring (affected, then under investigation, will not fix, unknown, fixed, not affected) while every package's line and fix is listed (tested on a real three-package CVE).
- **Raspberry Pi OS** rows are generated from the Debian rows for the same base release, with the design's caveat text on each row ("Raspberry Pi OS is mapped to its Debian base release. Raspberry Pi-specific packages may not be tracked by the Debian Security Tracker.").
- **Page/API:** the existing "Affected platforms and remediation" section now also renders package fixes ("fixed in version X", linked to the vendor page), per-source empty states ("Debian Security Tracker has no entry for this CVE.", same for Ubuntu), the FR-03 message for open/unfixed packages, and a source line per source. The JSON API already returns `platforms`, so it carries Debian/Ubuntu data. A Debian mirror that has never synced marks only the Debian source "unavailable".
- **Tests:** 36 new tests in `tests/test_distro.py` (stream reader for 1-byte to whole-file chunking and malformed/truncated input, mirror rows, load idempotence/change/prune/refusals, findings mapping per status, connectors, Debian+Ubuntu coexistence and replace-not-duplicate, multi-package precedence, page output); test mock serves Ubuntu and Debian. Verified: 369 tests passing (+ 12 live contract tests); ruff, mypy strict, Bandit, pip-audit clean.
- **UI testing (real browser, container with live Debian mirror, Ubuntu, MSRC, endoflife.date):** CVE-2021-44228 showed Debian 12/13/14, Raspberry Pi OS 12/13/14 and Ubuntu 16.04 to 22.04 with package lines, "fixed in version" links, the ESM label on 16.04, EOL banners for Ubuntu 16.04/18.04/20.04, "Security support until" for Debian 12/13 and Ubuntu 22.04, the Pi caveat, one source line per source and the MSRC "no Windows products" line; console clean; no overflow. UI testing found that older interim Ubuntu releases showed raw codenames ("Ubuntu hirsute"); the release table was then generated from the endoflife data and re-verified live (21.04, 21.10).
- **Known limits (not fixed here):** the lifecycle banner for Ubuntu releases uses endoflife.date's end of standard support, so a release that still gets Ubuntu Pro (ESM) fixes (e.g. 20.04) shows the generic "no longer receives security updates" banner next to an ESM fix; Debian data is as fresh as the daily sync and a CVE's copy is refreshed on the normal 24 h TTL; the appliance note repeats on every Linux platform row (as FR-05 reads) and release names are shown as raw endoflife names, both for TASK-021.

---

### TASK-012 — Red Hat family connector

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** Build the Red Hat Security Data API connector covering per-release status, errata, fixed packages and statements or mitigations. Show Rocky, Alma and Oracle Linux as RHEL rebuilds with links to each distro's errata. Resolve P-01.

**Motivation:** Covers the Red Hat family, including appliance bases such as Nutanix.

**Impact:** Linux remediation coverage.

**Dependencies:** TASK-007, TASK-009.

**Risks:** Visitors may assume a rebuild's errata are identical to RHEL's. Mitigation: explicit "rebuild of RHEL <release>" labelling plus each distro's own link.

**Acceptance Criteria:**
- [x] RHEL per-release status, errata IDs and fixed packages are shown with source links.
- [x] Rocky, Alma and Oracle rows are labelled as rebuilds and link to their own errata.
- [x] P-01 is resolved for Red Hat.

**Implementation Notes:**
- **P-01 resolved for Red Hat** (live, 2026-12-12, no key): `GET https://access.redhat.com/hydra/rest/securitydata/cve/{CVE}.json` (about 0.3 s). Fields used: `affected_release[]` (`product_name`, `advisory` RHSA/RHBA, `package` NEVRA, `release_date`, `cpe`), `package_state[]` (`product_name`, `fix_state`, `package_name`), `mitigation` (`{value, lang}`) and `statement` (text). An unknown CVE is HTTP 404 (body is a JSON-encoded string, so only the status is used). Observed `fix_state` values: Not affected, Affected, Will not fix, Out of support scope (also Fix deferred / New / Under investigation are mapped). Each fix appears once per CPE (`/a:` and `/o:`), so rows are de-duplicated. Real responses for three CVEs and a 404 are in `tests/fixtures/redhat/`; a live contract test is in `tests/contract/test_redhat_live.py` (weekly job).
- **Scope decision (reported, not in the design):** the API returns many rows that are not RHEL "releases": layered/extended streams ("Red Hat Enterprise Linux 8.6 Extended Update Support", "...Update Services for SAP Solutions", AUS/E4S/TUS) and layered products (OpenShift, JBoss, Ceph). Only the base releases `Red Hat Enterprise Linux N` (N = 6, 7, 8, 9, 10) are listed, which matches the lifecycle model and keeps the page readable (a single CVE can carry 30+ stream rows). The page states what is omitted ("Red Hat's layered and extended-support streams ... are not listed here; see Red Hat's CVE page") with a link to Red Hat's page in the source line.
- **Components:** `connectors/redhat.py` (`parse_redhat`, `RedHatConnector`, self-imposed 30 requests/minute budget because Red Hat publishes no limit), shared `PlatformFindings` storage (family `redhat`; the record now also carries CVE-level `advisories`), `services/platforms.py` (`REBUILD_RELEASES`, `REBUILD_ERRATA`, `RHEL_STREAMS_TEXT`), template changes (package-fix lines with a link to the RHSA, vendor text grouped per source, per-source empty state and source line).
- **Per release:** package states and fixes are combined into one platform status with the least reassuring winning (affected, under investigation, will not fix, unknown, fixed, not affected); every package's line is listed. Fixes show the advisory, release date and fixed package, linked to `https://access.redhat.com/errata/<advisory>` (that URL pattern was checked live). RHEL 6 and 7 get the EOL banner from the lifecycle data; a not-affected EOL release gets the neutral line.
- **Rebuilds (Rocky, AlmaLinux, Oracle Linux):** for each RHEL major that has findings, a row per distro that offers that major (Rocky/Alma 8-10, Oracle 6-10; checked against the endoflife.date data in a test) labelled "rebuild of RHEL N (Red Hat status: ...)" with a pointer to the distro's own errata page (`errata.rockylinux.org`, `errata.almalinux.org`, `linux.oracle.com/errata/`; all returned 200). **No status is claimed for a rebuild** (`unknown`): Red Hat's status is shown only as context, because rebuild errata lag and can differ, which is the risk this task names. Rebuild errata are not ingested (Design-v1 §6.4). Oracle's per-CVE page exists only for CVEs Oracle fixed (404 for e.g. Log4Shell), so the errata index is linked instead. Each rebuild row gets its own lifecycle and appliance notes (Oracle 6/7 correctly show EOL).
- **Schema change (small, mine, logged):** Red Hat's `statement` text had no home in `cve_advisory.kind`; migration `0005` rebuilds that additive table (from migration 0003) with an extra `statement` kind, copying existing rows (tested: existing rows kept, new kind accepted, an unknown kind rejected). To be ratified in Design-v2 with the rest of the advisory table. Red Hat text is plain text (shown escaped with line breaks kept), Microsoft text stays sanitised HTML; the page titles are per vendor ("Mitigations (Red Hat)", "Statement (Red Hat)").
- **Tests:** 27 new tests in `tests/test_redhat.py` (real responses: not affected everywhere, fixed with advisory and link, mixed and end-of-support states, duplicate CPE rows, streams and other products excluded, every `fix_state` mapping, malformed rows, rebuild rows and their tables against endoflife data, vendor text, connector request/404/failures, migration 0005, storage replace-not-duplicate, coexistence with another family, page output including the escaped statement, outage isolation, API). Test mock serves Red Hat. Verified: 509 tests passing (+ 27 live contract tests); ruff, mypy strict, Bandit, pip-audit clean.
- **UI testing (real browser, container with live Red Hat, Debian, Ubuntu, MSRC data):** CVE-2024-6387 listed RHEL 6/7/8/10 not affected (6 and 7 with the neutral end-of-support line) and RHEL 9 fixed by RHSA-2024:4312 with the linked package; Rocky/Alma/Oracle rows for each major with "unknown" status and the pointer text; Oracle 6/7 EOL banners; Red Hat mitigation and statement; the streams note; a source line per source; migration 0005 applied to the existing volume; console clean; no overflow at 375 px (screenshot reviewed).
- **Known limits:** the page for a CVE that every family reports on is long (29 platform rows for CVE-2024-6387) and repeats the appliance note on each Linux row, both for TASK-021; EUS/E4S/etc. streams are not shown; Red Hat severity ("Important") and its CVSS are not displayed (CVSS stays CNA/NVD per TASK-007).

---

### TASK-013 — SUSE, Photon OS, Alpine and Amazon Linux connectors

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** Build the remaining four connectors per Design-v1.md §6.4: SUSE (per-CVE), and Photon OS, Alpine secdb and Amazon Linux ALAS (bulk daily). Resolve P-01 for each.

**Motivation:** Completes the coverage of appliance-base families.

**Impact:** Linux remediation coverage.

**Dependencies:** TASK-007, TASK-009.

**Risks:** Inconsistent data formats across sources. Mitigation: per-connector fixtures and contract tests. If a source cannot meet the design, raise it with the user and do not substitute another source.

**Acceptance Criteria:**
- [x] Each family shows its per-release status and fixed versions with source links.
- [x] Each connector has fixtures and contract tests.
- [x] P-01 is resolved for all four, with any shortfall reported to the user.

**Implementation Notes:**
- **P-01 resolved for all four sources** (live, 2026-12-12, no keys; real responses in `tests/fixtures/{suse,photon,alpine,amazon}/`, live contract tests in `tests/contract/test_linux_families_live.py`). **No source was substituted; two access patterns differ from Design-v1 §6.4, both approved by you** (below).
  - **SUSE** (per CVE): CSAF VEX files `https://ftp.suse.com/pub/projects/security/csaf-vex/{year}/cve-{year}-{n}.json` (lower-case id; 404 when SUSE has no entry). `product_status` lists `<Product>:<package>` ids under known_affected / known_not_affected / recommended (fixed package as name-version-release). Files are 17 KB to 1.3 MB, so the body is size-capped (10 MB).
  - **Photon OS** (per CVE; deviation): OpenVEX `https://packages.broadcom.com/photon/photon_cve_metadata/cve/{year}/{CVE}.json` (about 2 KB; 404 when absent; the old packages.vmware.com host redirects). Statements carry `status`, `status_notes` and rpm purls with `photon=phN`. The design's bulk files are 14 MB (4.0) and 41 MB (5.0) with 84k rows (confirmed equivalent for CVE-2024-6387), so **the per-CVE file is used instead of a daily bulk sync (your decision)**.
  - **Alpine** (bulk, daily): `https://secdb.alpinelinux.org/` lists branch directories; each has `main.json` and `community.json` (about 0.1 MB each) with `packages[].pkg.secfixes{version: [CVE...]}`; version "0" means never affected. Only fixes are listed, so absence is not "not affected" (the page says so). `edge` is not mirrored.
  - **Amazon Linux** (bulk, daily): each release's `mirror.list` gives the repo base URL; `repodata/repomd.xml` names `updateinfo.xml.gz` and its sha256 (AL2 about 1.9 MB, AL2023 about 2.7 MB gzipped, 18-23 MB of XML); each `<update>` has the ALAS id, severity, issued date, CVE references and packages. The ALAS web pages are HTML only. Advisory page links follow `https://alas.aws.amazon.com/AL2023/{id}.html` and `/AL2/{id}.html` (both checked live).
- **Schema (your decision, same model as Debian):** migration `0006` adds the mirror tables `alpine_secfixes` and `amazon_alas` (no foreign key); a lookup copies a CVE's rows into the normal platform tables. Logged for Design-v2. Live sizes: Alpine 123,579 rows (24 branches, 20 s), Amazon about 284,000 rows (AL2 62,598, AL2023 221,889, about 5 s); `-debuginfo` and `-debugsource` packages are dropped (they were 28% of the rows and mean nothing to a visitor). **Container peak memory during the syncs: about 120 MiB.**
- **Components:** `connectors/suse.py`, `photon.py`, `alpine.py`, `amazon.py`, `packages.py` (name/version splitting and "a, b and N more"), `storage/alpine.py`, `storage/amazon.py`, `UpstreamClient.get_limited` (size-capped GET), `services/platforms.py` (`suse_platform` and the notes), daily `alpine_sync` and `amazon_sync` jobs (own datasets), template additions (per-source empty state, source line, notes).
- **SUSE scope (reported, like the RHEL streams):** only SUSE Linux Enterprise Server and openSUSE Leap are listed. SLES for SAP, Micro, HPC, Desktop, Manager, Liberty Linux, CaaS Platform, special variants (ESPOS, BCL, TERADATA, EXTREME CORE) and Tumbleweed are not, with a page note. **LTSS is its own row** ("SLES 15.5 LTSS", no lifecycle claim) so a release's standard end-of-support banner is not applied to LTSS customers. Releases map to endoflife.date names (`15 SP6` to `15.6`, `15` to `15.0`, `16.1` as is; a test checks every produced release exists in the data). Binary packages are grouped by version so one fix reads as one line.
- **Amazon integrity and safety:** the download is verified against the checksum published in `repomd.xml` (mismatch refuses the whole release and writes nothing; tested), size-capped at 100 MB compressed and 400 MB decompressed (decompression-bomb guard, tested), the mirror base URL must be on `cdn.amazonlinux.com`, and each release is replaced only after a validation pass (fewer than 500 rows is refused and the old rows are kept). A failing release does not block the other. **XML parsing uses the standard library `iterparse`** (no new dependency; `defusedxml` is only a dev dependency here) with two Bandit suppressions whose justification is that the data comes from AWS's CDN over https and is checksum-verified; Python's bundled expat also rejects entity-expansion attacks. Tell me if you would rather add `defusedxml` as a runtime dependency.
- **Latency finding (SUSE):** `ftp.suse.com` answered in 4 to 27 s (typically about 8 s) in repeated measurements, so the design's 10 s per-source timeout would fail most first visits. The SUSE client uses a **14 s timeout** instead (`SUSE_TIMEOUT_S`); the 15 s uncached-lookup deadline (§4.2) still bounds the page and the section loads progressively, so this is a small, documented deviation (logged for Design-v2). SUSE can still show "Source unavailable" on a slow first visit; a later visit succeeds. Photon answered in about 1 s.
- **Bug found by UI testing and fixed (affects earlier tasks too):** the platforms section only loaded progressively when MSRC was due, so a CVE cached before a source was added (or whose other sources had gone stale) never fetched the newer sources unless MSRC also expired. It now loads whenever any platform source is due (`pending_platforms`), with a regression test.
- **Tests:** 49 new tests in `tests/test_linux_families.py` (product mapping table, SUSE grouping/LTSS/affected/ignored products/oversize/format errors, Photon statuses/notes/malformed, Alpine rows/sync/refusals/partial failure/findings, Amazon rows/epoch/duplicates/sync/checksum/bomb/mirror-list refusal/findings, storage in the platform tables with replace-not-duplicate, page output, unsynced-mirror isolation, the load trigger). Test mock serves all four hosts and computes Amazon's checksum on the fly. Verified: 558 tests passing (+ 31 live contract tests); ruff, mypy strict, Bandit, pip-audit clean.
- **UI testing (real browser, container with the live mirrors and all eight vendor sources):** CVE-2024-6387 loaded progressively and showed SLES 15.6 and Leap 15.6 fixed by `9.6p1-150600.6.3.1`, Photon 4.0 not affected / 5.0 fixed `9.3p2-9.ph5`, Alpine 3.20 (EOL banner) and 3.22 fixed, Amazon Linux 2023 fixed by ALAS2023-2024-649, the three scope/limit notes and a source line for each of the eight sources; console clean; no overflow at 375 px.
- **Known limits:** a CVE covered by every family now has 65 platform rows on one page (appliance note repeated on each Linux row), which needs grouping by family in TASK-021; Alpine and Amazon list fixes only, so a missing row is not a "not affected" statement (stated on the page); Debian/Ubuntu/Photon/SUSE ESM-style extended support is not reflected in the lifecycle banners.

---

### TASK-014 — News ingester

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | High |

**Description:** Implement the ingester per Design-v1.md §6.5: conditional polling, plain-text sanitisation, 300-character descriptions, GUID/canonical-URL identity, update detection with the **Updated** tag, cross-source grouping, CVE ID extraction, retention purge and per-feed health. Create the seed `feeds.yaml` from §6.6, replaceable from `/data`. Resolve Placeholder P-02.

**Motivation:** Provides the consolidated, trusted news source the user asked for.

**Impact:** Situational awareness.

**Dependencies:** TASK-005, TASK-006.

**Risks:** Feeds with unstable GUIDs causing duplicates. Mitigation: the canonical-URL fallback plus tests.

**Acceptance Criteria:**
- [x] Re-polling an unchanged feed creates no new rows.
- [x] A changed article updates in place, keeps its original published date and shows the Updated tag.
- [x] Items sharing a CVE ID, or with title similarity ≥ `SECBRIEF_NEWS_GROUP_SIMILARITY` within 72 hours, are grouped under "Also covered by".
- [x] Items older than `SECBRIEF_NEWS_RETENTION_DAYS` (default 360) are purged daily.
- [x] A feed failing for 24 hours is flagged on the status page, and the other feeds continue unaffected.
- [x] P-02 is resolved: every seed feed is validated, failures ship with `enabled: false`, and they are reported to the user.

**Implementation Notes:**
- **P-02 resolved** (live from the build environment, 2026-12-12): of the 16 seed feeds, **14 verified and enabled** and **2 ship `enabled: false`** with reasons and replacement candidates in `config/feeds.yaml`. Differences from the design table: (1) *Google Online Security Blog*: the design URL `security.googleblog.com/feeds/posts/default` redirects to plain `http://feeds.feedburner.com/...`, which the https-only client refuses, so the same feed is used at `https://feeds.feedburner.com/GoogleOnlineSecurityBlog`; (2) *iTnews Security*: the exact feed is category ID 32 on the iTnews RSS endpoint (`.../RSS/rss.ashx?type=Category&ID=32`), whose links carry `utm_*` tracking that is stripped. **Reported for a replacement decision:** *MSRC Blog* (`msrc.microsoft.com/blog/feed` now redirects to an HTML page; no RSS/Atom feed exists for the blog; candidate: the Security Update Guide release feed `https://api.msrc.microsoft.com/update-guide/rss`, which is a different, ~3 MB feed) and *CSO Online Australia* (`cso.com.au` no longer resolves; candidate: CSO Online global edition `https://www.csoonline.com/feed/`, which works but is Global). Live contract tests for all 14 enabled feeds are in `tests/contract/test_news_live.py` (weekly job).
- **Components (`src/secbrief/news/`):** `feeds.py` (`load_feeds`: whole-file validation with every problem listed, https only, unique ids, region AU/Global; `/data/feeds.yaml` replaces the shipped file; an invalid file stops start-up like the lifecycle overrides), `text.py` (plain-text conversion with `nh3` so script/style content is dropped and entities decoded, word-boundary truncation to at most 300 characters, URL canonicalisation, CVE extraction, Jaccard similarity), `store.py` (`NewsStore`: identity, update detection, grouping, retention, feed health), `ingester.py` (`NewsIngester`, `parse_feed`, `build_client`). Settings added: `SECBRIEF_NEWS_RETENTION_DAYS` (360), `SECBRIEF_NEWS_POLL_MINUTES` (30), `SECBRIEF_NEWS_GROUP_SIMILARITY` (0.6). Jobs: `news_poll` every `NEWS_POLL_MINUTES` and `news_purge` daily, one dataset so they never overlap. No migration: the §8 news tables from migration 0001 were sufficient. `docker-compose.yml` now passes these through as well (changed in TASK-019, which also documents them).
- **Security:** feedparser output is reduced to plain text (templates escape it); only absolute http(s) links without credentials are kept (a `javascript:` or `data:` link drops the item); the outbound allow-list is the set of hosts of the enabled feeds, http is refused and a redirect to an unlisted host is refused (tested); each feed is capped at 5 MB and 300 entries; a future publish date is clamped to now; a response that is not a feed (HTML sign-in page, empty body) is a failure, not an empty success.
- **Identity and updates (§6.5):** `(source, guid)`, falling back to `(source, canonical URL)` (lower-case scheme/host, `utm_*`, `fbclid`, `gclid` and similar removed, fragment dropped). A changed title/description hash, or a later feed `updated` time, updates the row in place, keeps the original published date, sets `is_updated` and `updated_at` (re-extracting CVEs and re-grouping). `updated_at` holds the feed's own updated time (or the poll time when the feed gives none) so an unchanged re-poll never flags an item. A feed's own `updated` is only used when the feed really carries one: feedparser silently maps a missing `updated` to the publish date, which is avoided. Conditional requests send the stored `ETag`/`Last-Modified`; a 304 counts as a success and keeps the validators. Verified live: 388 items from 14 feeds in about 5 s.
- **Grouping:** items from different sources are grouped when they share a CVE id or their title similarity (Jaccard on words of 3+ characters) is at least the threshold, within 72 hours of each other; the earliest item is the primary; a bridging item merges groups. **Refinement of the design (found in live data):** items citing more than three CVEs are treated as roundups and do not group by CVE (they can still group by title). Without it, CISA's "Adds Six Known Exploited Vulnerabilities" chained twelve unrelated stories into one group in the first live run; after the change the largest live group is six items about one ASP.NET flaw. Logged in `Docs/Pending-Design-Changes.md`.
- **Retention and health:** `purge` removes items older than the retention period (CVE links go with them, the full-text index follows through the existing triggers), deletes groups left with fewer than two members and recomputes primaries. Feed health lives in `news_source` (`last_success_at`, `consecutive_failures`, `last_error`). `NewsStore.unhealthy(now)` returns enabled feeds that are failing and have not succeeded for 24 hours (or never) and is tested; **the status page that displays the flag is TASK-018**, so that part of the criterion is met at the data layer here. A feed removed from `feeds.yaml` is disabled, never deleted, so a config edit cannot delete stored articles. `poll()` raises (job recorded as an error) only when every feed failed; one dead feed is recorded in its own health fields while the others continue.
- **Tests:** 66 new tests in `tests/test_news.py` (text helpers, feeds file incl. start-up refusal and every rejection case, real recorded feed excerpts for RSS, Atom, no-guid and tracking-URL cases in `tests/fixtures/news/`, idempotent re-polling, conditional requests, in-place updates, URL identity, CVE extraction, full-text index, grouping incl. thresholds, windows, same-source and merging, roundup refinement, retention, failure isolation and 24 h health, allow-list and https enforcement, size and non-feed responses, job registration). Verified: 435 tests passing (+ 26 live contract tests incl. all 14 feeds); ruff, mypy strict, Bandit, pip-audit clean.
- **Live run (production app, container, real feeds):** all 14 feeds `ok`, 388 items, 109 CVE links, 3 groups, no failures; container memory peaked at about 99 MiB. No pages exist yet for news (TASK-015), so there was no UI to check in a browser; the data was inspected directly.
- **Known limits:** descriptions are the feed's own text only (plain text, 300 characters), so feeds that publish only a title have an empty description; matching is title/CVE based, so two stories about the same event with different wording and no shared CVE are not grouped; grouping runs when an item is stored or its text changes, not retroactively when the threshold is changed.

---

### TASK-015 — News UI and filters

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** Build the `/news` page and `/api/v1/news`. Each entry shows the headline, short description, source, date, region, category, Updated tag, "Also covered by" group and linked CVE IDs. Filters cover region, category, source and text, with pagination. Show top news on the dashboard.

**Motivation:** Gives the user one consolidated view of security news.

**Impact:** User experience.

**Dependencies:** TASK-014.

**Risks:** Low.

**Acceptance Criteria:**
- [x] All the elements in the description render, and the page works without JavaScript.
- [x] Filters combine correctly and pagination is stable.
- [x] Each item links to the original article. Only the headline and description from the feed are displayed.

**Implementation Notes:**
- **Pages and API:** `GET /news?region=&category=&source=&q=&page=` (server-rendered; the filters are a plain GET form, so it works without JavaScript), `GET /api/v1/news` (same filters; returns `page`, `per_page`, `total`, `pages`, `synced_at`, `stale`, the filters echoed back and the stories with `also_covered_by`, `cves`, `updated`/`updated_at`), headlines on the dashboard (latest 5, "More news" link) and a "News" link in the navigation. Code: `web/routes_news.py`, `NewsStore.list_items` / `filter_options` in `news/store.py`, `news.html`, a `news_item` macro shared by the page and the dashboard.
- **What each story shows (FR-08):** linked headline (to the original article only, `rel="noopener noreferrer nofollow"`; non-http(s) links are never rendered even if the database were tampered with), feed description (plain text, 300 characters), source, region, category, published time in `SECBRIEF_DISPLAY_TZ`, an **Updated** tag written as text with its time (not colour alone), linked CVE ids (to `/cve/{id}`) and the "Also covered by" list. Only the feed's headline and short description are displayed, as the design requires.
- **Grouping in the list:** filters apply to every article, then each cross-source group is shown once, as its earliest matching member (the primary when it matches), with the other members beneath it, so a stored group never appears as duplicate rows and filtering by a source still finds a story that source covered. The count shows stories, not articles. Implemented with one window-function query (`ROW_NUMBER() OVER (PARTITION BY group)`), so counting and pagination are exact.
- **Pagination:** 20 stories per page, newest first by published time then id (a total order, so pages never overlap or skip, tested with 45 items sharing timestamps); older/newer links keep the filters; a page past the end is a 200 with a friendly message; `page` must be 1 to 10,000 (otherwise 400).
- **Validation and search safety (§9):** region must be AU/Global; category and source must be values that exist in the data; text is limited to 200 characters; any violation is a 400 in the standard HTML/JSON error formats. Free text becomes FTS5 tokens that are each double-quoted words (`fts_query`, ANDed, at most 10), so no operator, column filter, prefix, NEAR or quote can reach the query (tested with 15 hostile strings including quotes, `OR`, `NEAR(`, `*`, `title:`, `--`, null bytes and full-width letters); text with no word characters matches nothing rather than everything. `fts_query` is reusable for TASK-016.
- **Freshness:** like the Exploited page, a notice shows when news was never fetched or the last poll is older than two poll intervals ("News may be out of date: last checked ...").
- **Not done here (outside this task):** the dashboard's "latest KEV additions" from Design-v1 §12.1 is not part of any task in Improvements.md (TASK-008 built `/exploited` instead); I did not add it. The feed source/health status page is TASK-018; visual styling is deliberately minimal pending TASK-021.
- **Tests:** 47 new tests in `tests/test_web_news.py` (empty state, ordering, every filter and combinations, option values from data, 400 cases, search-syntax safety, group collapsing and filtering of groups, stable pagination, escaping of hostile text and a tampered link, dashboard, API shape). Verified: 482 tests passing (+ 26 live contract tests); ruff, mypy strict, Bandit, pip-audit clean.
- **UI testing (real browser, container with live feeds; 380 stories in the database):** `/news` rendered 20 stories on page 1 of 19 with working "Older" link, source/region/category/date lines, CVE links and an "Also covered by" list; selecting Region = AU and searching "cyber attack" through the form returned the 2 matching Cyber Daily stories with the form state kept and a "Clear filters" link; at 375 px there was no horizontal overflow (screenshot reviewed: headline, source line, description, CVE link and the also-covered list all wrap correctly); the dashboard listed the five latest headlines with a "More news" link and the lookup form intact; zero console errors or warnings.

---

### TASK-016 — Full-text search

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** Build `/search?q=` across cached CVEs and news using FTS5, with parameterised queries and a 200-character limit on the query.

**Motivation:** Lets users find cached CVEs and news by keyword or product.

**Impact:** User experience.

**Dependencies:** TASK-007, TASK-014.

**Risks:** FTS query-syntax injection. Mitigation: escape or tokenise user input before building queries.

**Acceptance Criteria:**
- [x] Results are grouped as CVEs and News, and each links correctly.
- [x] FTS special characters in the input cannot cause errors or alter the query (tested).
- [x] Queries longer than 200 characters are rejected with 400.

**Implementation Notes:**
- **Page:** `GET /search?q=` (server-rendered, a plain GET form; works without JavaScript) and a "Search" link in the navigation. Results are two sections, **CVEs (n)** then **News (n)**. Each CVE links to `/cve/{id}` and shows its id, CNA, published date, a 240-character excerpt of the description and a "Rejected" tag where it applies; each news story uses the same story block as `/news` (headline linked to the original article, source, date, CVE links, "Also covered by"). Code: `services/search.py` (`search_cves`), `web/routes_search.py`, `search.html`.
- **What is searched:** CVEs by id, description and affected product names, using the existing `cve_fts` index (kept current by the existing triggers on insert, update, delete and platform changes; tested), ranked by FTS5 `rank`; news by headline and description through the existing `news_fts` index (the same path as the `/news` text filter, so it follows group collapsing). A CVE id that is cached is always listed first even when other records mention it. The CVE list shows the best 25 (the total count is shown with a "Showing the best 25 of N" notice) and the news list the best 10 with a "See all N matching stories" link to `/news?q=`.
- **Scope note shown on the page:** CVE results cover only records already stored on this site (CVEs that have been looked up, or prefetched when added to KEV), with a link to look up any other CVE by id. Search never calls an upstream source, so it does not use the lookup-miss budget.
- **Safety (§9):** the text is limited to 200 characters (longer is a 400 in the standard error format; exactly 200 is accepted); words become double-quoted FTS tokens (`fts_query`, ANDed, at most 10) bound as a parameter, so no operator, column filter, `NEAR`, prefix or quote reaches the query. Tested with 25 hostile inputs (quotes, `OR`/`AND`/`NOT`, `NEAR(`, column filters such as `cve_id:` and `description:`, `*`, parentheses, backslash, SQL fragments, full-width letters, a null byte, a 200-character string); text with no word characters matches nothing; a literal "or" is just a word; the query is HTML-escaped wherever it is echoed (heading, input value, empty-result messages, page title) and stored descriptions containing search syntax or HTML are rendered inert.
- **Shortcuts (deliberate):** matched words are not highlighted in the excerpts (the excerpt is the start of the description); there is no JSON search endpoint because Design-v1 §12.2 does not list one; CVE results are not paginated beyond the top 25.
- **Tests:** 40 new tests in `tests/test_search.py` (form and scope note, grouping and links, matching by description/id/product/case, exact id first, rejected tag, empty states, limits and "see all", excerpting, index follows insert/update/delete, 25 hostile queries, operator words as words, no-word input, 200/201 character limit, escaping, harmless stored syntax characters). Verified: 598 tests passing (+ 31 live contract tests); ruff, mypy strict, Bandit, pip-audit clean.
- **UI testing (real browser, container with the live database: 50 cached CVEs, 380 stories):** searching "openssh" returned CVE-2024-6387 (CNA redhat, date and excerpt) and no news; a hostile query (`log4j "OR" ('`) returned CVE-2021-44228 safely (the literal word "or" appears in its description); "exploited" returned 6 CVEs and 21 stories with the first 10 shown and a working "See all" link to `/news?q=exploited`; at 375 px no horizontal overflow; console clean.

---

### TASK-017 — Watchlist

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** Build the browser-local watchlist per Design-v1.md §6.9: a star control on CVE pages, the `/watchlist` page, change detection through `/api/v1/cve/summary?ids=` (up to 50 IDs), mark-as-seen, and JSON export and import, all handled client-side.

**Motivation:** Lets users track CVEs they're working on without accounts.

**Impact:** User experience; no server-side personal data.

**Dependencies:** TASK-008, TASK-009, TASK-010.

**Risks:** Data is lost if the visitor clears their browser storage. Mitigation: export, plus a note on the page.

**Acceptance Criteria:**
- [x] The watchlist is stored only in `localStorage` key `secbrief.watchlist.v1`, and no server-side storage is used.
- [x] Changes are highlighted until marked seen: KEV added, EPSS change ≥ threshold, new remediation, platform became EOL, or record modified.
- [x] Import validates the schema and ID format, and rejects files with more than 500 entries.
- [x] The summary endpoint rejects requests with more than 50 IDs.
- [x] The JavaScript complies with the CSP, with no inline scripts.

**Implementation Notes:**
- **Pieces:** a star on every CVE page ("☆ Watch this CVE" / "★ Watching", an `aria-pressed` toggle shown only when JavaScript runs, with a polite live-region message), the `/watchlist` page (a static shell: the list is never sent to the server and `POST /watchlist` is 405), `GET /api/v1/cve/summary?ids=` and a "Watchlist" navigation link. First-party JavaScript only: `static/watchlist-core.js` (pure logic, no DOM) and `static/watchlist.js` (UI), loaded as `<script type="module" src=...>`; there is no inline script or handler anywhere, the CSP is unchanged (`default-src 'self'`), and all text is written with `textContent`, never parsed as markup.
- **Storage (§6.9):** only `localStorage` key `secbrief.watchlist.v1`, holding `{version, entries: [{cve_id, added_at, last_seen_snapshot}]}`; no cookies, no other keys, nothing sent to the server (tests assert the single key and the absence of `innerHTML`, `eval`, `document.cookie`, `sessionStorage` and external URLs in the scripts). Blocked or full storage (private windows) never throws: the star disables itself with an explanation and the page says the watchlist is unavailable; a damaged stored value is ignored with a message, not crashed on. The page tells visitors the list lives only in their browser and to export a backup.
- **Summary endpoint:** returns for each id `cached`, `state`, `kev` (true / false / null until KEV has synced), `kev_date_added`, `epss`, `remediation_count`, `eol`, `last_modified_at`, `refresh_due`, plus the server's `epss_threshold`. It is read-only (tests prove it makes no upstream call), accepts 1 to 50 ids (51 or more, none, or any invalid id is a 400 in the standard error format; ids are normalised, de-duplicated and keep their order) and is registered before `/api/v1/cve/{cve_id}` so "summary" is never taken as an id. `eol` follows the page's rule (an affected platform past its security end; platforms the CVE does not affect are ignored).
- **Change detection:** compared with the snapshot stored when you last looked: KEV newly listed, EPSS moved by at least the threshold in either direction (default 0.1, the same `SECBRIEF_EPSS_MOVER_THRESHOLD` the server uses), more remediations than before, a platform now end of life, or a different last-modified time. Changes show as a "Changed" tag with a list of what changed (text, not colour alone) until "Mark seen" (per entry) or "Mark all as seen". A new entry stores a baseline snapshot when starred (or on the first visit to the page if that fetch failed), so only later changes are flagged. A record that is not stored on the site yet shows "Not stored on this site yet" and never reports changes.
- **Staleness (a design gap I closed with existing parts):** because the summary is read-only, remediation, EOL and modified changes only show when the stored CVE record has been refreshed. The summary says when a record is stale (`refresh_due`), and the watchlist page then refreshes up to 3 stale records per visit through the normal `/api/v1/cve/{id}` endpoint (same cache, upstream budgets and per-IP miss limit as visiting the page; it stops quietly on a 429) and re-reads their summaries. KEV and EPSS changes need no refresh (bulk-synced). Design-v1 §6.9 does not say how stored records stay fresh for watchers; logged for Design-v2.
- **Export / import (FR-12, client side only):** "Export JSON" downloads `secbrief-watchlist.json` (`{version, exported_at, entries}`). Import accepts that format or a bare list and validates everything: file size (1 MB), valid JSON, every id against `CVE-YYYY-NNNN` (normalised to upper case), dates (an invalid date becomes now), snapshot fields are type-checked and unknown fields dropped (prototype-pollution safe), duplicates merge, more than 500 entries in the file is rejected (exactly 500 is accepted) and a merge that would exceed 500 in total is rejected. Existing entries win on a merge. Errors are shown in the status region (no `alert()`), and nothing is changed on failure.
- **Bug found by the unit tests and fixed:** an EPSS move of exactly the threshold (0.15 against 0.05) was missed because `0.15 - 0.05` is `0.0999...` in floating point; the comparison now has a 1e-9 tolerance.
- **Tests:** 19 Node unit tests for the client logic in `tests/js/watchlist-core.test.mjs` (every change type and boundary, snapshots, id validation, chunking, import validation and limits, merge, storage failure modes), run from `tests/test_watchlist_js.py` with Node's built-in runner (a missing Node is a skip locally and a failure when `CI` is set; GitHub's Ubuntu runners include Node); 22 Python tests in `tests/test_web_watchlist.py` (summary shape from stored KEV/EPSS/remediation/EOL data, no upstream calls, staleness flag, 50/51 id limit, invalid and duplicate ids, route precedence, no inline script or handler, CSP header, no cookies, JavaScript safety scan). Verified: 620 tests passing (+ 31 live contract tests); ruff, mypy strict, Bandit, pip-audit clean.
- **UI testing (real browser, container with live data):** starring CVE-2021-44228 and CVE-2024-6387 stored the documented key only (no cookies) with a baseline snapshot and updated the button and live message; `/watchlist` listed both with KEV, EPSS, remediation, EOL and modified columns; after setting an older snapshot, the page flagged all five change types for CVE-2021-44228 (KEV added, EPSS rose 50.0% to 100.0%, 16 new remediations, platform now EOL, record modified) with the row highlighted and a "Changed" tag, set a missing snapshot silently as a baseline, and "Mark seen" cleared the highlight and stored the new snapshot; Export produced a real download with both entries and their snapshots; Import rejected non-JSON, a malicious id and a 501-entry file with clear messages and no change, and accepted a valid file (lower-case id normalised, duplicate merged) after refreshing one stale record; at 375 px there is no page overflow and the table scrolls and is keyboard-focusable; no CSP violations or console messages.
- **Known limits:** the star and page need JavaScript (the design allows this); the list is per browser (no sync between devices; use export/import); a watched CVE that was never stored on the site only gets a baseline once someone looks it up; cached records are refreshed at most 3 per visit, so a long watchlist catches up over several visits.

---

### TASK-018 — Sources status, About and attribution

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** Build the `/sources` page and `/api/v1/sources/status`, the footer attribution, and the `/about` page with the source list, the NVD notice, the CVE trademark attribution and the disclaimer (Design-v1.md Appendix A).

**Motivation:** Transparency, and compliance with the data sources' terms.

**Impact:** Trust; compliance.

**Dependencies:** TASK-005, TASK-014.

**Risks:** Low.

**Acceptance Criteria:**
- [x] Every source and feed shows its last success, status and last error.
- [x] The NVD notice, CVE trademark attribution and disclaimer appear exactly as in Appendix A.
- [x] The footer attribution appears on every page.

**Implementation Notes:**
- **Pages and API:** `GET /sources` (server-rendered), `GET /api/v1/sources/status` (JSON), `GET /about`, and a footer on **every page** (including error pages, because they extend the base template) carrying the Appendix A sentence, with links to Sources and About. Code: `services/sources.py` (status model), `web/routes_sources.py`, `sources.html`, `about.html`, `base.html`.
- **What the status page shows (FR-13):** three tables, each row with the source name linked to the provider, a text status, last success, last attempt (or the schedule) and last error. (1) *Looked up per CVE*: CVE.org, NVD, EPSS fallback, MSRC, Ubuntu, Red Hat, SUSE, Photon, from the per-CVE `cve_source` records. (2) *Scheduled datasets*: KEV, EPSS, lifecycle, Debian, Alpine, Amazon and news polling, from `sync_run`. (3) *News feeds*: every feed with region/category, from `news_source`, including the two shipped disabled. A banner says how many need attention. Statuses are words, not colour: **ok**, **degraded** (latest attempt failed but it worked recently: 24 h for lookups and feeds, two intervals for scheduled work), **failing** (no recent success), **stale** (last run worked but is more than two intervals overdue), **never** (not tried yet), **disabled**; a legend is on the page. Feeds use the 24-hour rule from Design-v1 §6.5; errors are the already-sanitised messages (status codes and exception types only, tested for no key or password strings). The internal "busy" marker is shown as "Request budget exhausted; cached data was shown instead".
- **Schema (small, mine, logged):** `cve_source` held only the last *success*, so a failing source could not be told from an idle one. Migration `0007` adds a nullable `attempted_at` column to that additive table (rows written earlier fall back to the success time) and the lookup service now records it on every attempt, success or failure; a failure still leaves `retrieved_at` untouched (tested). To be ratified in Design-v2 with the rest of `cve_source`.
- **About (FR-14, Appendix A):** the NVD notice, the CVE trademark line, the disclaimer and the news statement appear with the exact wording (tests compare the strings), plus a table of the 13 providers with what each is used for and a link to the provider's own terms or home page. **Link targets were each fetched and returned 200 before being used, and the page does not characterise any provider's licence beyond linking to it** (nothing is stated that I could not verify). It also gives the project licence (MIT) with a link to the repository and a privacy paragraph (no cookies, no analytics, IP used for rate limiting only, watchlist in the browser).
- **Tests:** 28 new tests in `tests/test_sources.py` (every status rule for lookups, datasets and feeds including boundaries, NULL `attempted_at`, running rows ignored, poll interval from settings, JSON shape and https-only URLs, the lookup service recording attempts, both pages, the footer sentence on 11 different pages including 404 and 400 error pages, CSP and no inline script). Verified: 648 tests passing (+ 31 live contract tests); ruff, mypy strict, Bandit, pip-audit clean.
- **UI testing (real browser, container with live data and the 0007 migration applied to the existing volume):** `/sources` showed 8 per-CVE sources, 7 datasets and 16 feeds with real history (for example Ubuntu "timed out after 10.0s", SUSE "timed out after 14.0s", NVD and MSRC budget-busy, the two disabled feeds), "No source currently needs attention", scrollable keyboard-focusable tables and no overflow at 375 px; `/about` showed all required texts and 13 https links with `noopener`; the footer was present; console clean. UI testing found the feed details printed twice and the raw "busy" marker; both were fixed.
- **Known limits:** per-CVE health reflects the most recent lookups (it is "never" until someone looks something up); a source that has not been queried recently is shown by its last result rather than re-probed (the page never calls an upstream source); statuses are computed per request from small queries, which is cheap at this scale.

---

### TASK-019 — Operator documentation

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** Write the full README: quick start, the environment variable reference (Design-v1.md §13.2), API key guidance (§13.3), the Cloudflare Tunnel reference deployment and alternative reverse proxies (documentation only, §13.1.1), backup and restore, the SSD recommendation for Raspberry Pi, and how to customise `feeds.yaml` and `lifecycle-overrides.yaml`.

**Motivation:** Lets others self-host and modify the project.

**Impact:** Adoption; supportability.

**Dependencies:** TASK-003 to TASK-018.

**Risks:** Documentation drifting from the code. Mitigation: the variable reference is checked against the code's configuration schema in CI.

**Acceptance Criteria:**
- [x] All the sections in the description are present.
- [x] Every environment variable in the code is documented, and vice versa (CI check).
- [x] The README warns against publishing port 8080 directly.
- [x] No reverse proxy or tunnel configuration code is shipped.

**Implementation Notes:**
- **README (rewritten):** what it is and what it contains, quick start (clone, `docker compose up -d --build`, health checks, what the first five minutes look like), a dedicated **"Never publish port 8080"** section, the full configuration table, API keys, putting it on the internet (Cloudflare Tunnel reference, any other reverse proxy, how client IPs are decided, the security headers), customising `feeds.yaml` and `lifecycle-overrides.yaml` (format, rules, how to place and remove a file in the volume), backup and restore, Raspberry Pi notes (64-bit OS and **SSD, not SD card**), operating notes and a troubleshooting table, the pages and API, development and licence. No claim was written that I had not checked: **every procedure was run in the real container and corrected where it failed** (below), links were fetched (all 200 except one Raspberry Pi page that blocks bots, which is not linked), and statements about measured memory and timings use the numbers recorded in earlier tasks. Where something is unverified the README says so (the arm64 image has not been run on real hardware; that remains a v1.0.0 release check in TASK-020).
- **Configuration:** the 16 variables in the code are all documented (the design table lists 15; `SECBRIEF_HOST`, added in TASK-006, was missing). `docker-compose.yml` now passes **every operator-facing setting through** as `${VAR:-}` (an empty value means "use the default", so the defaults live only in the code); `SECBRIEF_DATA_DIR`, `SECBRIEF_HOST` and `SECBRIEF_PORT` are fixed by the image and documented as such. Verified live: defaults boot healthy with all-empty values, an override (`SECBRIEF_NEWS_POLL_MINUTES=45`, `SECBRIEF_DISPLAY_TZ`) takes effect, and an invalid value (`SECBRIEF_RATE_LIMIT_PER_MIN=abc`) stops start-up with `ValueError: ... must be an integer` in the logs.
- **Verified procedures (and what testing them found):**
  - *feeds.yaml:* copying a file into the volume and restarting applies it; an invalid file refuses to start with every problem listed; removing it (via a one-off container, since the root file system is read-only) restores the shipped list. **Testing found a gap:** the Sources page kept showing the old feed list until the next poll, so start-up now applies the feed list to the database (`sync_sources`) straight away (test added).
  - *lifecycle-overrides.yaml:* a valid file is stored at the next lifecycle sync (confirmed by clearing the job's last run and restarting); an invalid file (unquoted release, http source URL, missing fields) refuses to start with each problem named.
  - *backup:* the online backup, copying it out with `docker compose cp` and removing it from the volume all work (about 160 MB after a full sync).
  - *restore:* **the obvious approach fails**: `docker compose cp` into the volume leaves the file owned by the host user, which the app's non-root user cannot write ("attempt to write a readonly database"), and `chown` is refused because the container drops all capabilities. The documented procedure instead copies the backup in as the app's own user through a one-off container with the backup bind-mounted read-only (it also removes stale `-wal`/`-shm` files). Verified: data written after the backup was gone, `integrity_check` returned `ok`, the container became healthy and a cached CVE was served.
- **CI guard (`tests/test_docs.py`, runs in the normal test job):** every `SECBRIEF_*` variable in the code is in the README table and vice versa; documented defaults equal the code's actual defaults (including `SECBRIEF_PORT` and `SECBRIEF_HOST` read in `__main__.py`); Compose passes exactly the documented settings minus the image-fixed three; empty values validate as "use the default"; the port-8080 warning and the loopback-only binding exist; all required README sections exist; relative links resolve; every `docker compose exec|run|cp` command in a code block names the real `secbrief` service; the documented backup command imports real functions; and **no proxy, tunnel or TLS configuration is shipped** (no Caddyfile, nginx/traefik/haproxy configs, cloudflared or certificate files; Compose has the single service and mentions none of them). I checked that the guard really fails: changing a documented default and deleting a table row each made it fail, and restoring the README made it pass.
- **Tests:** 10 new tests in `tests/test_docs.py` and 1 in `tests/test_news.py` (feed list applied at start-up), one existing Sources page test updated for the new fresh-install behaviour. Verified: 659 tests passing (+ 31 live contract tests); ruff, mypy strict, Bandit, pip-audit clean.
- **Not done / limits:** a published `ghcr.io` image is not mentioned as a way to install because the first live CI run (TASK-004) has not happened; the README says to build from source. The overrides file takes effect at the next daily sync rather than instantly. A `.env.example` was not added because `.gitignore` deliberately ignores `.env.*`.

---

### TASK-020 — v1.0.0 release and Raspberry Pi verification

| Field | Detail |
|---|---|
| Category | Feature |
| Status | In progress (release commit prepared; waiting for the owner to commit, push, tag and check GHCR) |
| Priority | High |

**Description:** Verify the non-functional requirements on real Raspberry Pi hardware (arm64), run the full security test suite including the OWASP ZAP baseline scan, fix any blocking findings, and tag `v1.0.0`.

**Motivation:** Confirms the design's performance and security targets are met before release.

**Impact:** Release quality.

**Dependencies:** All prior tasks, including TASK-022 to TASK-026 (Design-v2 scope). **Updated 2026-12-16:** `v1.0.0` implements Design-v3, so TASK-039 to TASK-052 are also prerequisites.

**Risks:** Budgets not met on Pi 4. Mitigation: profile, tune, and report shortfalls to the user before tagging.

**Acceptance Criteria:**
- [x] On a Pi with 64-bit OS: memory ≤ 512 MB at steady state, idle CPU < 5%, cached CVE page ≤ 500 ms server time, uncached ≤ 15 s.
- [x] ZAP baseline scan (including `/search`, `/search/section/nvd` and the `/api/v1/keyword` endpoints), Trivy, Bandit and pip-audit show no unresolved high or critical findings. *(2026-12-17: ZAP 0 FAIL, no High or Medium; Bandit and pip-audit clean; Trivy 0 CRITICAL, 0 fixable HIGH, and 49 HIGH Debian findings with no fix, accepted by the owner in writing below: read as "no unresolved fixable high or critical".)*
- [x] All P-01, P-02 and P-03 outcomes are recorded. *(Design-v2 Appendix table, and the TASK-007 to TASK-013 notes)*
- [x] P-04 (Design-v2) resolved: Pi measurements recorded against Design-v2 §5.2; any shortfall reported to the user before tagging.
- [ ] `v1.0.0` is tagged and the images are published to GHCR.

**Additional acceptance criteria (Strategist, 2026-12-16, Design-v3 scope):**
- [x] ZAP baseline also covers `/api/v1/search` and the local `/api/v1/keyword` endpoints (the `/search/section/nvd` target no longer exists); the CSP `form-action` warning is gone (TASK-047). *(2026-12-17: 7 targets, 0 FAIL, no High or Medium.)*
- [x] Manual screen-reader check (NVDA or VoiceOver) of the search result groups and the phone menu, findings recorded. *(Waived by the owner 2026-12-17: not performed and not required for v1.0.0. The automated structure checks in the notes below are the only evidence.)*
- [x] Owner has reviewed NVD's terms of use for the local mirror (Design-v3 §17). *(Accepted by the owner 2026-12-17. One change: the NVD sync interval now has a floor of 2 hours, DC4-10.)*
- [x] Pi re-check with the v3 image after the mirror is complete: memory ≤ 512 MB steady state, cached CVE page ≤ 500 ms, search ≤ 500 ms. *(Recorded in TASK-040 and TASK-041 on a Pi 4 with the complete index: peak 308 MiB, resident 279 MiB, cached page 0.08 to 0.11 s, warm search 0.2 to 0.45 s; accepted deviations: peak above the 256 MiB sync ceiling (DC4-01) and a first search of a new word of 1.4 to 4.1 s. A last look at the release image is on the owner's checklist below.)*
- [x] README arm64 line corrected (DC3-19). *(2026-12-17)*

**Implementation Notes:**

*In progress. Raspberry Pi verification (P-04) recorded 2026-12-12; the remaining criteria are listed at the end.*

- **P-04: Raspberry Pi measurements against Design-v2 §5.2.** Taken by the user on a Raspberry Pi 4 Model B Rev 1.4, aarch64, 3.7 GiB RAM (about 1.8 GiB available alongside about 15 other containers), Docker with cgroup v2. Image built on the Pi from the repository (`secbrief:local`), run with `--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges`, data on an SSD bind mount (`/srv/sda1`), one Uvicorn worker, no NVD API key. Timings were taken on the Pi against its own LAN address, so they exclude network latency to a client and Cloudflare.

| §5.2 budget | Measured | Result |
|---|---|---|
| Memory ≤ 512 MB at steady state | peak (`VmHWM` of the app process) 202,300 kB = 197.6 MiB, unchanged after about 20 minutes of uptime that included every start-up job; resident 149 to 153 MiB afterwards | Pass (x86 peak was 197.5 MiB) |
| Idle CPU < 5% | 0.17 to 0.29% of one core across 14 idle samples (30 s and 60 s apart) | Pass |
| Cached CVE page ≤ 500 ms | 80 to 91 ms (5 runs, HTTP 200); `/search?q=openssh` 150 ms | Pass |
| Uncached CVE ≤ 15 s | 11.35 s (CVE-2023-4863, `?wait=1`, all sources, one run) | Pass; margin 3.6 s, **single sample** |
| Uncached keyword search (new) | 1.72 s (`fortinet`); cached 13 ms | Pass (no budget stated; within the 15 s deadline) |

- **Observations (not shortfalls):** (1) background syncs are not idle: CPU read 93% (one core) and 20% in the two samples taken while a scheduled job was running, then 0.2% once it finished; the first full set of syncs completed within about 5 minutes of start. (2) The uncached CVE time depends on the slowest upstreams (SUSE, Ubuntu), so it will vary from run to run; a Pi is not the cause of the slow part. (3) `docker stats` shows 0 B for memory on Raspberry Pi OS because the memory cgroup is disabled by default; the figures above come from `/proc/1/status` inside the container instead. (4) The Pi's published port conflicted with an existing service on 8080, so the host side was mapped to 8085; the container still listens on 8080 internally. No code change.
- **Not measured / limits:** only one uncached CVE sample; the peak was read after about 20 minutes, not after several daily cycles (the largest job, the Debian sync, had run); load from concurrent visitors was not tested; the 512 MB budget was not enforced with a container memory limit.
- **Security scans, 2026-12-12 (current code, fresh base image pull):**
  - **Bandit** (`bandit -r src`): exit 0, no findings. **pip-audit** (`-r requirements.txt --no-deps --disable-pip`): no known vulnerabilities.
  - **Trivy** (pinned `aquasec/trivy` 0.77.0 by digest, as in `image.yml`, but fed an image tarball instead of mounting the Docker socket; HIGH and CRITICAL, fixable and unfixable). **First scan:** 0 CRITICAL; 9 fixable HIGH in Debian packages (glibc `libc6`/`libc-bin` CVE-2026-136270; OpenSSL `libssl3t64`/`openssl`/`openssl-provider-legacy` CVE-2026-107494 and CVE-2026-124709; `libzstd1` CVE-2026-124851), 5 fixable HIGH in Python packages (msgpack 1.1.2, urllib3 2.7.0, setuptools 70.3.0) which were pip's own vendored copies, not application dependencies (the app uses `httpx`), and 47 unfixable HIGH in Debian packages. The CI gate (fixable CRITICAL) passed throughout; the HIGH findings are outside that gate but inside this task's criterion.
  - **Fix (Dockerfile, no design change):** the runtime stage now runs `apt-get upgrade` (Debian security updates that the `python:3.13-slim` base had not picked up yet; the fresh pull still carried them) and removes pip, setuptools and wheel from both the builder venv and the runtime image (nothing installs packages at run time; `HEALTHCHECK` and the app use the standard library and installed packages only). **Rescan: 0 CRITICAL, 0 fixable HIGH, 0 Python findings.** The rebuilt image started healthy under the full hardening flags (read-only root, `--cap-drop ALL`, `no-new-privileges`, named data volume), served `/healthz` and `/`, and `tests/test_docs.py` still passes. Not yet rebuilt on arm64 or the Pi with this change (CI builds both architectures on the next push; the Pi needs `git pull` and a rebuild).
  - **Remaining 47 HIGH findings (11 distinct CVEs), no Debian fix exists yet, recorded as accepted until one does:** util-linux family (`mount`, `login`, `bsdutils`, `libmount1`, `libblkid1`, `libuuid1`, `libsmartcols1`, `liblastlog2-2`; e.g. CVE-2026-76642, restricted bind-mount and `nsenter`/`X-mount` issues), `libacl1` (CVE-2026-54369 symlink traversal), `libncursesw6`/`libtinfo6`/`ncurses-*` (CVE-2025-69720 buffer overflow), `libsqlite3-0` (three CVEs, e.g. CVE-2026-119373 crafted session changeset), `libsystemd0`/`libudev1` (CVE-2026-16742 systemd-homed), `perl-base` (CVE-2026-9538 Archive::Tar). Why accepted: the container runs as uid 10001 with all capabilities dropped, a read-only root filesystem and `no-new-privileges`, so the mount, `nsenter`, `login`, systemd and Perl issues need privileges, tools or services that are neither present nor reachable; the SQLite session-changeset feature is not used (the app builds queries with bound parameters on its own database, never loads external databases or changesets). Dependabot and the weekly base image refresh will bring fixes; re-run Trivy before tagging.
  - **ZAP baseline, 2026-12-12** (`ghcr.io/zaproxy/zaproxy:stable`, `zap-baseline.py -m 1`, passive rules only, no active attacks) against the CI-published hardened image (digest `sha256:14cc26df…`, no pip) running locally under the full hardening flags. Five separate runs, one per target: `/`, `/search?q=meraki`, `/search/section/nvd?q=meraki`, `/api/v1/keyword?q=meraki` and `/api/v1/keyword/summary?k=meraki&k=nutanix` (all returned 200 first). Each run: **0 FAIL, 8 WARN, 60 PASS**; no High or Critical alerts. Warnings and my reading of them:
    - *CSP: Failure to Define Directive with No Fallback* (Medium): the CSP has no `form-action` (it does not fall back to `default-src`). **Not changed:** the CSP string is fixed in Design-v2 §5 ("As built") and asserted by tests, so adding `form-action 'self'` is a design change for the user to decide (see the gap note below). Impact today is low: every form is a same-origin GET.
    - *Private IP Disclosure* (Low): `10.3.0.18` on `/cve/...` pages is a Mitel product version quoted in the CVE description ("MiCollab through 10.3 (10.3.0.18)"), not a SecBrief address. False positive.
    - *Dangerous JS Functions* (Low): `eval(` inside vendored `htmx.min.js`. Accepted: the design sets `htmx.config.allowEval=false` and `allowScriptTags=false`, and the CSP has no `unsafe-eval`.
    - *Cross-Origin-Embedder-Policy missing* (Low), *Non-Storable / Storable and Cacheable Content*, *Modern Web Application*, *Suspicious Comments* (one code comment in `watchlist.js`), *User Controllable HTML Element Attribute* (the `q` value echoed into the search input; Jinja autoescape is on and covered by tests): informational or by design.
    - **Not covered by ZAP baseline:** active scanning (injection, XSS probing), authenticated flows (the app has none), and the HTMX section loaded by script (requested directly instead).
  - **Hardened image in CI and on the Pi:** the `Image` workflow for commit `2cb7088` passed (`checks` 3.12 and 3.13, multi-arch `image` job incl. the Trivy gate). The user pulled the published digest `sha256:14cc26df…` on the Raspberry Pi 4: `python -m pip` reports "No module named pip", the container recreated from `ghcr.io/bbultitude/secbrief:edge` and `/healthz` returned `{"status":"ok"}`. This confirms the Dockerfile change builds and starts on arm64. The package `ghcr.io/bbultitude/secbrief` is public; only the `edge` tag exists until `v1.0.0` is pushed.
  - **Gap for the user (not decided by me):** (1) add `form-action 'self'` to the CSP (Design-v2 change, then the header string and its tests); (2) the 47 unfixed HIGH Debian findings above are recorded as accepted, but the criterion reads "no unresolved high"; the user should confirm that acceptance or hold the tag until Debian ships fixes.
- **User decisions, 2026-12-13:** (1) the Raspberry Pi verification is good (the Pi criterion stays ticked). (2) CSP `form-action`: leave as is for v1.0.0; the ZAP finding is accepted (every form is a same-origin GET) and `form-action 'self'` is left for a later release. (3) **Hold the tag:** the 47 unfixed HIGH Debian findings (11 distinct CVEs) are not accepted; do not tag `v1.0.0` until Debian ships fixes. The scans criterion therefore stays unchecked.
- **First live `contract.yml` run, reported by the owner 2026-12-16:** 31 of 34 passed; the three ACSC feeds (`acsc-alerts`, `acsc-advisories`, `acsc-news` on `www.cyber.gov.au`) failed with "timed out after 10.0s" waiting for response headers from the GitHub runner. From the developer machine the same URLs answer in about 70 ms with HTTP 200, and the production poller fetched them, so the likely cause (not confirmed) is that the host stalls requests from GitHub's cloud address ranges. Owner chose to keep the feeds and make the contract test report this case as a skip: `tests/contract/test_news_live.py` now skips on a plain header timeout (`UpstreamError` itself, not its allow-list or budget subclasses) and still fails on a bad status, an empty feed or a parse failure. Not yet re-run on GitHub; the next manual run of `contract.yml` should show these three as skipped with the reason.
- **Remaining for TASK-020:** (a) wait for Debian fixes to the 11 CVEs listed above (the weekly base image refresh and Dependabot bring them in), then re-run Trivy against the rebuilt image and confirm no unresolved HIGH or CRITICAL findings, then tick the scans criterion; (b) the first live `contract.yml` run and the tag-publish check (see TASK-004); (c) in the release commit, set the version in `pyproject.toml` and the `secbrief` entry in `uv.lock` from `0.0.0` to `1.0.0` (image tags come from the git tag, not from this file; both were checked consistent with `uv lock --check`); (d) the user tags `v1.0.0` and pushes, which publishes `:1.0.0` and `:latest` to GHCR (`image.yml` triggers on tags `vX.Y.Z`).

**Release-gate work, 2026-12-17 (Claude Code, amd64 on the developer machine; nothing here ran on a Pi or on GitHub):**
- **Bandit** exit 0 (only the known `nosec` notes). **pip-audit** (`-r requirements.txt --no-deps --disable-pip`): no known vulnerabilities.
- **Trivy** (pinned `aquasec/trivy@sha256:6c905f47…` as in `image.yml`, image tarball, HIGH and CRITICAL, fixable and unfixable). Scanned the current `Dockerfile` (Debian 13.8, Python packages 0 findings). A cached build showed 51 HIGH with 2 fixable (`shadow`: `login.defs`, `passwd`, CVE-2026-150246); a clean `--no-cache --pull` build, which is what CI does, shows **49 HIGH, 0 CRITICAL, 0 fixable, 13 distinct CVEs, none with a Debian fix yet**: ncurses CVE-2025-69720 (`libncursesw6`, `libtinfo6`, `ncurses-base`, `ncurses-bin`); SQLite CVE-2026-119373, -119374, -119379, -119586 (`libsqlite3-0`); systemd CVE-2026-16742 (`libsystemd0`, `libudev1`); `libacl1` CVE-2026-54369; util-linux family CVE-2026-76642, -78408, -78409, -78410 (`bsdutils`, `libblkid1`, `liblastlog2-2`, `libmount1`, `libsmartcols1`, `libuuid1`, `login`, `mount`, `util-linux`); `dpkg` CVE-2026-91094; `perl-base` CVE-2026-9538. All six ids named in the 2026-12-12 note are still unfixed; the count went from 47 findings (11 CVEs) to 49 (13). **The scans criterion stays unticked and the 2026-12-13 hold on the tag stands.** No release edits (version, README banner) were made.
- **ZAP baseline** (`ghcr.io/zaproxy/zaproxy:stable`, passive, `-m 1`, one run per target, local server on a copy of the complete NVD copy): `/`, `/search?q=meraki`, `/api/v1/search?q=meraki`, `/api/v1/keyword?q=meraki`, `/api/v1/keyword/summary?k=meraki&k=nutanix`, `/exploited`, `/cve/CVE-2021-44228`, all 200. Each run **0 FAIL, 2 to 5 WARN, 63 to 66 PASS**; no High or Medium alerts, and the CSP `form-action` warning of 2026-12-12 is gone. Remaining: three Low "Cross-Origin-Embedder / Opener / Resource-Policy header missing or invalid" (the newer ZAP adds Opener and Resource; adding these headers would be a design change, not made), and Informational (suspicious comments, modern web application, storable and cacheable content, user-controllable attribute: the echoed `q`, escaped by Jinja).
- **Live contract tests, once, locally:** 34 passed, 1 failed on the first run: `test_nvd_last_modified_window_live_contract` ("nvd_sync: timed out after 10.0s"). It passed three runs in a row afterwards (about 2 s each), so NVD was slow once. The test builds its client with the default 10 s timeout while production waits 120 s for `nvd_sync` (DC4-04); the test was not changed. The three ACSC feeds passed from this machine. The GitHub `contract.yml` run is still the owner's.
- **Accessibility supplement for the screen-reader pass (not a substitute for it):** `/search?q=log4j` at 1280 px: `lang="en"`, one h1, headings h1 then four h2 (no skipped level), one banner, two named navs ("Main", "Jump to results"), a named search form, main and footer, no duplicate landmark names, no unnamed controls (54 focusable), no duplicate ids, no images without alt, a "Skip to content" link, polite status regions for the watchlist and theme. Three result groups (Stored CVEs, Known exploited, All CVEs) are `<details>` with the h2 in the summary, so they are announced as collapsible; the News group is a labelled `<section>`. Phone menu at 375 px: native `<details>` with a "Menu" summary; Enter opens it, the five links show; on `/weekly` the summary reads "Menu: Weekly" and the current link has `aria-current="page"`; no horizontal overflow. **Observation, not a design requirement:** Escape does not close the open menu (native `<details>`; the design requires only that it opens and closes without JavaScript). Console clean.
- **NVD terms, read from the live NVD pages (rendered in a browser) for the owner's review:** *Terms of use:* "Services which utilize or access the NVD API are asked to display the following notice prominently within the application: \"This product uses the NVD API but is not endorsed or certified by the NVD.\""; the NVD name may identify the source but "may not [be used] to imply endorsement"; "If you modify the content accessed through the API, you may not attribute the source as the NVD."; "Without an API key, you may make a number of queries equal to the public rate limits"; keys are not to be shared; exceeding or circumventing limits can get access blocked. *Start Here:* 5 requests in a rolling 30 seconds without a key, 50 with one; "It is recommended that users \"sleep\" their scripts for six seconds between requests."; the pages describe downloading "the complete NVD dataset" and keeping it current with last-modified windows, "No more than once every two hours". Neither page mentions mirrors or redistribution by name. **What the code does:** the exact notice is on `/about` under Attribution, and `/sources` links the terms; the request budget is exactly 5 per 30 s without a key and 50 with one (`nvd_budget`), with a 0.1 s pause between pages; the sync is the backfill plus last-modified windows; default interval 6 hours. **Points for the owner's decision:** (1) the notice is on `/about` only: is that "prominently"? (2) pacing meets the rate limit but is a burst of five then a wait, not the recommended six-second sleep; (3) `SECBRIEF_NVD_SYNC_HOURS` accepts 1, which is more often than NVD's "no more than once every two hours" guidance; (4) descriptions are stored and shown as received, with `<mark>` added only at display, so no content is modified and attributed to NVD. This is my reading of public pages, not legal advice.
- **Disk note:** `/var` was at 99% when the pulls started (Docker data; about 6.5 GB of unused images and 1.6 GB of build cache that are not from this project). The ZAP image pull used most of what was left and Trivy then failed once with "no space left on device"; Trivy's database went to a cache folder on `/` instead. ZAP, my scan images and the Trivy image were removed afterwards.

**Accepted risk: unfixed Debian findings (owner decision 2026-12-17; supersedes the hold of 2026-12-13):**
- **Decision:** the owner accepted the 49 HIGH findings (13 CVEs) in Debian 13 system packages that have no fixed version, for `v1.0.0`, and chose to tag rather than wait or change the base image. Debian's security tracker lists all 13 as open ("vulnerable") for trixie on 2026-12-17; some are already fixed in Debian's newer test releases, so the fixes exist upstream but have not reached trixie.
- **Why it is acceptable:** none can be reached over HTTP; each needs local access or a tool the app does not run. The container runs as uid 10001 with all capabilities dropped, a read-only root filesystem and `no-new-privileges`, and only port 8080 is published. By CVE (descriptions from Trivy's report):
  - util-linux (CVE-2026-76642, -78408, -78409, -78410): privileged `mount` helpers and `nsenter` used by a local unprivileged user; mount needs capabilities the container drops.
  - systemd-homed (CVE-2026-16742): local privilege escalation of a homed-managed user; no systemd runs in the container. libacl (CVE-2026-54369): symlink traversal by a local attacker. dpkg (CVE-2026-91094): unpacking crafted source packages; nothing is installed at run time. ncurses (CVE-2025-69720): the `infocmp` tool. perl (CVE-2026-9538): Perl's Archive::Tar reading a crafted tar; the app does not run Perl.
  - SQLite (CVE-2026-119373, -119374, -119379, -119586), the one library the app does use, read against our code: -119373 needs an FTS5 table created with `detail=none` (none of ours is: `cve_fts`, `news_fts` and `nvd_fts` use the default); -119374 needs an attacker-supplied database file (the app opens only its own database); -119379 needs the session extension and `sqlite3changeset_apply` (the app uses neither); -119586 is in the `sqlite3` command-line shell, which is not in the image. This is the developer's reading of the CVE descriptions and the code, not a vendor statement.
- **What is not accepted silently:** the CI gate still fails the build on any fixable CRITICAL finding; the Dockerfile still runs `apt-get upgrade` and removes pip, setuptools and wheel, so any Debian fix lands at the next image build (the `Image` workflow runs on pushes and tags only, and Dependabot bumps the base image weekly, so a rebuild is what brings a fix in). **Standing action:** re-run Trivy on each release and after each Debian point release, and remove findings from this list as they are fixed.
- **Base images compared (Trivy, HIGH and CRITICAL, base image alone, 2026-12-17):** `python:3.13-slim` 65 (16 fixable, which this Dockerfile's `apt-get upgrade` and pip removal clear); `python:3.13-slim-bookworm` (Debian 12) 40 including 2 CRITICAL (23 fixable); `gcr.io/distroless/python3-debian13` 39 (0 fixable); `python:3.13-alpine` 6 (all fixable). Debian 12 and distroless are not better. Alpine looks cleanest but Trivy's Alpine data lists only issues that already have a fix, so it is not like for like, and it changes the C library (musl), the wheels, SQLite and the Pi results, so it would be a design change. Not chosen for `v1.0.0`; open for a later release.

**Owner decisions and follow-up, 2026-12-17:**
- Screen-reader pass: waived (not performed). NVD terms: accepted. `SECBRIEF_NVD_SYNC_HOURS` now accepts 2 to 24 (it accepted 1 to 24; the default stays 6, which already met NVD's "no more than once every two hours"): `config.py`, README, and the range test (1 is now rejected). Recorded as DC4-10. NVD's other points (notice on `/about` only, burst pacing) were accepted as they are.
- **GitHub `contract.yml`, run manually by the owner:** 31 passed, 3 skipped (the ACSC feeds, as designed), 1 failed: `test_ubuntu_live_contract` asserted 404 for the missing CVE and got "504 Gateway Time-out" from Ubuntu. Locally the same test gave a 504 on the first request in one of three runs and on the missing-CVE probe in another, so Ubuntu's host is intermittently slow (the connector already documents 40 s or more cold). Fixed in the test, the same way as ACSC: a 502, 503 or 504 from either request skips with the status in the reason; any other unexpected status still fails. Local runs after the change: pass, and skip on a probe 504. Confirmed: the owner's re-run of `contract.yml` on GitHub passed (2026-12-17).
- **How `v1.0.0` is made (for the owner, from `image.yml`):** a push to `master` publishes `:edge`; a tag `vX.Y.Z` publishes `:X.Y.Z` and `:latest`. The version in `pyproject.toml` is not read by the code. So: commit and push this to `master`, let CI build `:edge`, deploy `:edge` on the Pi and review (the final Pi look), then make one release commit (version 1.0.0 in `pyproject.toml` and `uv.lock`, README status banner), push it, wait for `Image` to pass, tag that commit `v1.0.0` and push the tag. Tagging is what makes it v1; the tag must point at the release commit so the package version and tag agree.

**Pi check of the published `:edge` image (owner, Raspberry Pi 4, LAN address, 2026-12-17, after the Bundle D commit; data on an HDD volume, existing database):**
- **Upgrade:** the old container's image was kept as `secbrief:previous`; the new image ran migrations 0010 to 0011 to 0012 at start-up in about 3 seconds, `/healthz` returned `{"status":"ok"}`, and `docker logs` showed no ERROR or WARNING lines after about 20 minutes.
- **Memory:** `VmHWM` 103,372 kB (101 MiB) right after start; **`VmHWM` 147,744 kB (144 MiB) and `VmRSS` 138,900 kB (136 MiB) about 10 to 20 minutes later**, after the start-up jobs (every dataset once) had run. Budget 512 MB. This is below the 308 MiB peak of the first NVD backfill because no backfill ran; a peak after a full day (the daily Debian sync) has not been read yet.
- **Timings, three warm runs each (curl total, seconds):** cached `/cve/CVE-2021-44228` 0.069 to 0.116 (target 0.5); `/search?q=apache` 0.331 to 0.448; `/search?q=netscaler` 0.282 to 0.470 (the new alias group, "Also searched" shown); `/search?q=windows` (the broadest word) 0.483, 0.490, 0.507, 0.512, 0.513, 0.531, so **at the 0.5 s limit, three of six runs a little over** (0.44 s measured for the same word on 2026-12-17 in TASK-041). The apache and netscaler results show the alias expansion did not slow search.
- **Cold first requests (first request of each word after the restart, start-up jobs still running):** `/cve` 0.99, apache 7.65 (3.45 in TASK-041), netscaler 0.94, **windows 11.16** (4.06 in TASK-041). Probably cold database pages on the HDD plus the start-up jobs competing; the 11 s for a broad word is longer than the cold times the owner accepted on 2026-12-17 (up to 4.1 s). Not investigated further.
- **Reading:** memory, cached page and typical search meet the budgets on the release image. Two items are for the owner: `windows`-type broad searches sit at about 0.5 s warm, and a cold first search of a broad word after a restart can take about 10 s.

**Remaining for TASK-020 (updated 2026-12-17, after the owner accepted the Debian findings):** (a) done: accepted in writing above, scans criterion ticked; (b) done above (owner to accept the two timing items); (c) done: the owner re-ran `contract.yml` on GitHub on 2026-12-17 after the Ubuntu skip change and it passed; TASK-004's CI results (`ci.yml`, `image.yml`) are still to be reported; (d) the release commit is prepared (version 1.0.0 in `pyproject.toml` and `uv.lock`, README status banner), the owner commits and pushes it, waits for `Image` to pass, tags that commit `v1.0.0`, pushes the tag and checks GHCR shows `:1.0.0` and `:latest`; then this task and TASK-004 can be set to Complete.
- **Pre-release checks on the release tree (2026-12-17, owner request):** `ruff check`, `ruff format --check`, `mypy`, Bandit and `uv lock --check` clean; full `pytest` 996 passed, 35 live-contract tests deselected as usual (12 min, not across UTC midnight). README "Pages and API" brought up to date (`/search` four groups, `/weekly`, `/api/v1/search`, `/api/v1/keyword`, `/api/v1/keyword/summary`); TASK-031 (screen reader, waived) and TASK-047 (ZAP `form-action`, confirmed) reconciled. A code audit and a design audit (browser, 1280 px and 375 px, local copy with the full NVD list) were run and reported to the owner; the owner chose to build the design findings before the tag (TASK-055 to TASK-058, recorded as DC4-11 to DC4-14 and DC4-16 in `Docs/Pending-Design-Changes-v4.md`), and the three code findings as TASK-054; the proxy setting for finding 1 is a Pi change. Final tree: 1029 tests passed (35 contract tests deselected, 12m44s); ruff, ruff format, mypy, Bandit and `uv lock --check` clean. Because the design work changed the pages, the `:edge` image and the quick Pi look (cached CVE page, `/search?q=windows` warm time, `VmHWM`) are repeated once more before the tag.

---

### TASK-021 — Visual design pass

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** One coherent visual design for the whole site, done after the functional tasks are complete: design tokens (colour, type scale, spacing) in `app.css`, light and dark themes (`prefers-color-scheme`), consistent page layout, navigation, tables, severity/KEV indicators that do not rely on colour alone, refined error and empty states, and a polished dashboard. No functional behaviour changes.

**Chosen direction (user, 2026-12-12):** a dark, bold-typography style: near-black background, very large bold sans-serif headings with one accent-coloured word, small uppercase monospace section labels, rounded cards with thin borders and soft coloured glows, a restrained accent palette (red, blue, purple, orange) mapped to categories (for example severity, KEV, EPSS, lifecycle), dark tables, chips for tags, generous spacing, "heading left, intro right" section layout. Reference mock: https://images-workbench.99static.com/wnoZ0PFOmuof7DhE-MjexJh6ofw=/99designs-contests-attachments/165/165857/attachment_165857825 . Take the style only: no third-party logo, name, copy or imagery. No external fonts or assets (CSP); system or self-hosted fonts only.

**Motivation:** The user asked for function and data first, then a single end-to-end visual pass so the finished product looks designed rather than incrementally styled.

**Impact:** User experience; perceived quality.

**Dependencies:** TASK-001 to TASK-019, TASK-022, TASK-024, TASK-025, TASK-026 (all pages and platform grouping exist).

**Risks:** Regressions in behaviour or accessibility. Mitigation: all tests must still pass, re-run the real-browser checks on every page, and keep the CSP (no inline styles or scripts, no external assets or fonts).

**Acceptance Criteria:**
- [x] A single stylesheet defines design tokens and is used by every page; no inline styles or scripts; no external assets.
- [x] Light and dark themes both meet WCAG 2.1 AA contrast.
- [x] Every page is reviewed in a real browser at desktop and 375 px widths with no horizontal page overflow.
- [x] Severity, KEV and stale/busy states are distinguishable without relying on colour.
- [x] Keyboard focus is clearly visible; layout works with browser zoom at 200%.
- [x] The full automated test suite passes unchanged apart from intentional markup changes.

**Implementation Notes:**

*Complete 2026-12-12. Style only was taken from the user's reference mock; no third-party name, logo, copy or imagery, no external fonts or assets.*

- **Stylesheet:** `app.css` rewritten around tokens (colour, surfaces, borders, accents red/blue/purple/orange plus green used only for "ok" status, radius, system font and mono stacks). Dark is the default; the same tokens are redefined in a `prefers-color-scheme: light` block. No toggle (it would need JavaScript and storage). Page glow is on `html` so there is no seam at the body edge.
- **Look:** near-black page with soft red and blue glows; very large bold headings with one accent word; small uppercase mono eyebrows with a glowing dot; rounded bordered cards (every top-level `section`); accent-coloured cards on the dashboard (Severity red, Exploitation orange, Remediation blue, Lifecycle purple); mono uppercase table headers on dark tables; pill chips and pill buttons (primary red, outlined secondary); two-column "heading left, intro right" page heads at 56 rem and wider; a simple footer.
- **Not by colour alone:** severity chips always carry the word plus a distinct glyph (◆ critical, ▲ high, ● medium, ○ low); status chips carry a glyph and word (✓ ok, ! degraded or stale, ✕ failing); notices carry an icon by type (i info, ! warning, ▲ KEV or end of life); changed rows carry a left bar plus the existing "Changed" tag and text.
- **Markup changes (intentional):** page-head wrapper, eyebrow and accent span in each `h1` (text unchanged); `warn` and `kev` notice classes; `sev sev-<level>` chips in the CVSS table; `tag tag-<status>` on `/sources`; `aria-current="page"` on the current navigation link; the dashboard card row; watchlist, search, news and error pages wrapped in section cards. No behaviour, routes or JavaScript changed. The two existing tests that matched the old markup were updated (`tests/test_sources.py`, `tests/test_web_exploited.py`).
- **Tests:** new `tests/test_css_contrast.py` (11 tests) reads the tokens from the CSS and checks WCAG AA in both themes: body, muted and link text on every surface including the tinted notices, rows and panels; every accent as text on the surfaces it is used on; button text; 3:1 for the focus ring and form-control borders; the stylesheet has no `@import`, `@font-face` or external or data URLs; no template or script uses inline styles. Suite: 776 passed, 34 live contract tests deselected; ruff, mypy strict, Bandit clean.
- **Real browser (Playwright, live data):** an automated sweep of 9 pages (dashboard, CVE, search, news, exploited, watchlist, sources, about, a 404) x 4 widths (1280, 640 as a 200% zoom stand-in, 375, 320) x both themes = 72 checks: expected status, no horizontal page overflow, no inline styles, the accent heading and the current-page link present, console clean apart from the intended 404. Keyboard focus shows a solid 3 px ring. Screenshots of the dashboard (dark and light), the CVE page (full page, severity and exploitation close-ups), the watchlist with changed rows and the sources page at 375 px were looked at. Wide tables scroll inside their own region (minimum width 34 rem on small screens) rather than squashing.
- **Not verified:** news and exploited pages were swept for layout but not looked at with real rows (the instance used had no news fetched and no KEV sync); real browser zoom at 200% (a 640 px viewport was used as the stand-in); Firefox and Safari (Chromium only); any assistive technology; print. The look is subjective, so the user should review the screenshots or the running site and ask for adjustments.
- **Operational note:** static files are served with an ETag and no `Cache-Control`, so a browser may show the old stylesheet for a short time after an upgrade (seen during testing; a reload fixes it). Not changed (out of scope).

---

### TASK-022 — Product and keyword search, and keyword watching

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

> **Strategist note (2026-12-16):** the NVD `keywordSearch` path, keyword cache and keyword budget built here are retired by Design-v3 and replaced by the local mirror (TASK-040, TASK-041). Keyword watching and the watchlist v2 schema remain.

**Description:** Implement Design-v2 FR-15, §7.9, §7.10, §8.5, §9 (migration `0008`) and §13: a keyword search service using NVD `keywordSearch` with a cache (`keyword_query`, `keyword_hit`), a progressive "Matching CVEs (NVD keyword search)" section on `/search` (`/search/section/nvd`, `?wait=1`), JSON endpoints `/api/v1/keyword` and `/api/v1/keyword/summary`, the `keyword_prune` job, two new settings (`SECBRIEF_KEYWORD_CACHE_TTL_HOURS`, `SECBRIEF_KEYWORD_QUERIES_PER_HOUR`), and keyword watching in the watchlist with the `secbrief.watchlist.v2` key and the v1→v2 migration.

**Motivation:** Search finds nothing for products such as Meraki, Nutanix or AHV because no stored record mentions them (PDC-33).

**Impact:** Coverage of vendor products with no stored record; watchlist value for infrastructure teams.

**Dependencies:** TASK-007 (NVD connector, budgets), TASK-016 (search), TASK-017 (watchlist).

**Risks:**
- NVD quota exhaustion from a public endpoint. Mitigation: cache, coalescing, per-IP uncached limit, keyword sub-budget; CVE lookups keep priority.
- Slow cold queries (up to 20 s seen). Mitigation: 15 s deadline, progressive section, stale results.
- Noisy matches. Mitigation: labelled as keyword matches with the §7.10 disclosure.
- Watchlist migration losing data. Mitigation: non-destructive migration (v1 removed only after a verified v2 write).
- P-05 (NVD ordering/page size) differs from the interim assumption. Mitigation: confirm before recording fixtures; report any difference to the user before proceeding.

**Acceptance Criteria:**
- [x] P-05 resolved against live NVD and recorded in Implementation Notes.
- [x] Keyword eligibility rules (2–64 characters, ≤ 4 words, allowed characters) enforced; ineligible input skips the NVD section with an explanation and returns 400 on the JSON endpoints; hostile input cannot alter the upstream request (tested).
- [x] An eligible keyword returns up to the newest 200 CVEs with NVD's total, each linking to `/cve/{id}`, with the disclosure text.
- [x] Repeated searches within the TTL make no NVD request; an NVD failure serves stored hits marked stale, or an unavailable message.
- [x] NVD budget, keyword sub-budget and per-IP uncached limit apply and are tested; concurrent requests for one keyword share one upstream call.
- [x] Migration `0008` creates `keyword_query` and `keyword_hit` only; downgrade drops them only.
- [x] `keyword_prune` removes keywords unused for 30 days and enforces the 5,000-keyword bound.
- [x] Watchlist: keywords can be added and removed (≤ 20); new matching CVEs are highlighted until marked seen; up to 3 stale keywords refreshed per visit; summary endpoint is read-only (tested).
- [x] v1→v2 migration: converts v1 data, verifies the write, removes v1; on write failure keeps v1 and reports it; only one key exists afterwards (tested in the Node suite).
- [x] Import accepts v1 and v2 files with validation; export writes v2.
- [x] Live contract test for the keyword query added to the weekly job.
- [x] README configuration table, Compose pass-through and `tests/test_docs.py` updated.

**Implementation Notes:**

*Stage A (server side) and Stage B (watchlist v2) complete 2026-12-12. Stage A notes first, Stage B notes at the end.*

- **P-05 resolved live (no API key):** NVD returns keyword results oldest first by `published`; `resultsPerPage` accepts at least 2,000. For "apache" (4,674 results) `startIndex=4474&resultsPerPage=200` returns the newest 200 (2026-11-25 to 2026-12-11); "meraki" has 15. The interim design assumption holds, so no design change: one request gives the total, and when it exceeds 200 a second request at `total − 200` fetches the newest 200. Both go through the shared NVD client (NVD budget applies).
- **Built:** `keyword.py` (eligibility), `connectors/nvd_keyword.py`, `storage/keywords.py`, `services/keyword.py`, `web/routes_keyword.py`, `partials/keyword.html`, migration `0008`, `keyword_prune` job (daily, dataset `keyword`), settings `SECBRIEF_KEYWORD_CACHE_TTL_HOURS` (6) and `SECBRIEF_KEYWORD_QUERIES_PER_HOUR` (60) with README, Compose and `tests/test_docs.py` updated. `/search` shows an NVD section loaded by HTMX (`/search/section/nvd?q=`), or inline with `?wait=1`.
- **Judgement calls to confirm (none changes the architecture):**
  1. Migration `0008` has a working `downgrade()` that drops only its two tables. Earlier migrations do not support downgrade; this task's acceptance criterion requires it.
  2. Stored description per hit is capped at 1,000 characters (the page shows 240).
  3. `keyword_hit`'s primary key `(keyword, cve_id)` serves lookups by keyword, so there is no separate index.
  4. `/api/v1/keyword/summary` takes repeated `k=` parameters (the CVE summary uses comma-separated `ids=`), as Design-v2 §8.5 specifies.
  5. `/api/v1/keyword` returns 503 when NVD fails and nothing is stored (the design lists 400, 429 and 200 only; 503 mirrors `/api/v1/cve/{id}`). On the page, a per-IP limit hit shows the stored results or a "busy" message rather than an error page.
- **Tests:** 64 new tests in `tests/test_keyword.py` (eligibility incl. hostile strings; connector on real fixtures, two-step apache request at `startIndex=4474`, hostile input never reaches the upstream request; service TTL, stale-while-error, 5-minute back-off, coalescing, sub-budget, NVD budget, deadline; prune 30 days and 5,000 cap; API and page; migration down; prune job run). Suite: 764 passed, 34 live contract tests (new `tests/contract/test_nvd_keyword_live.py`, run once live: passed); ruff, mypy strict and Bandit clean.
- **Real browser (Playwright, live NVD, production app):** `/search?q=meraki` and `q=apache` load the section through HTMX (15 results; "Showing the newest 200 of 4674"), `?wait=1` renders the same without HTMX, `q=a b c d e` shows the explanation and no section; at 1280 px and 375 px no horizontal overflow, no inline scripts, no external requests, console clean.
- **Not yet verified:** ZAP against the keyword endpoints (TASK-020); behaviour on a Pi.

*Stage B (watchlist v2) — 2026-12-12:*

- **Built:** `watchlist-core.js` (v2 key `secbrief.watchlist.v2`; `LEGACY_KEY` read only by the migration; `checkKeyword` port of the server rules; `loadState`/`saveState`; `addKeyword`, `baselineKeyword`, `newKeywordIds`, `markKeywordSeen`, `staleKeywords`; `parseImport` for v1 and v2; `serialise` writes v2; `mergeKeywords`), `watchlist.js` (keyword table, add form, "Mark seen"/"Mark all seen", up to 3 stale keywords refreshed per visit through `/api/v1/keyword?q=`, "Watch this keyword" on `/search`, star now preserves keywords), `watchlist.html`, `search.html`. No new server endpoints.
- **Migration:** v1 is converted, v2 is written and read back (exact string match), then v1 is removed. A failed or unverifiable write leaves v1 untouched (and removes any unverified v2 key) and the page says the watchlist could not be upgraded; a damaged v1 is left alone. If removing v1 fails after a verified write, v2 wins and the leftover key is harmless.
- **Interpretations confirmed by the user before coding:** (1) adding a keyword baselines against the stored results, so only later matches are highlighted; a keyword with nothing stored yet stays "baseline pending" (`last_checked_at` null) until its first results exist; (2) new matches are shown as CVE-id links with a count (first 10, then "and N more"), from the ids the summary returns; (3) keywords can be added from the form on `/watchlist` and from the button on `/search`.
- **Judgement calls:** import rejects a file with an unknown `version` (other than 1 or 2), and rejects over-limit lists rather than truncating them (as for CVE entries); an import of v1 entries merges into the existing list (existing entries win), same as before.
- **Tests:** Node suite 19 → 42 tests (migration success, write failure, unreadable write, damaged v1, v2-wins, removeItem failure; keyword rules with the same cases as `tests/test_keyword.py`; baseline, new ids, mark seen with the 500 cap, stale selection; import/export v1 and v2, limits, validation, merge); `tests/test_web_watchlist.py` updated (v2 key, only v2 is ever written) and one new test for the keyword section and search button. Suite: 765 passed, 34 live contract tests; ruff, mypy strict, Bandit clean.
- **Real browser (Playwright, live NVD):** seeded v1 list migrated on `/watchlist` (one key left, entries kept); "Watch this keyword" on `/search?q=meraki` stored 15 seen ids and kept the CVE entry; with two ids removed from `seen_ids` the page flagged "2 new" with links, and Mark seen cleared it; keyword added from the form (refreshed from NVD, baseline set); real export downloaded and re-imported (v2 file, then a v1 file merged in); a bad keyword file was refused with a message; a forced quota failure on the v2 write kept v1 and reported it, and the retry then migrated; 375 px: no overflow, no inline scripts, no external requests, console clean.
- **Not verified:** a browser with storage fully blocked (the module returns `unavailable`, covered by the Node tests only); Safari/Firefox (Chromium only); ZAP on the new endpoints (TASK-020).

---

### TASK-023 — Admin page for operator configuration (Declined)

| Field | Detail |
|---|---|
| Category | Security / Feature |
| Status | Declined (user decision, 2026-12-12) |
| Priority | — |

**Description:** Password-protected page to edit `/data/feeds.yaml` and `/data/lifecycle-overrides.yaml` (PDC-8).

**Decision:** Not built. Design-v2 §3.3 and §4.4 keep SecBrief without authentication, cookies or an administrative UI. File editing as documented in the README remains the method. The number is kept so it is not reused.

---

### TASK-024 — Dashboard: latest KEV additions panel

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Low |

**Description:** Add the panel Design-v2 FR-16 / §13.1 specifies for `GET /`: the latest 10 KEV additions (CVE id, vendor and product, date added, link to `/cve/{id}`) from the data `/exploited` already uses, with a link to `/exploited` and the same "may be out of date" notice.

**Motivation:** Delivers what Design-v1 §12.1 promised and no task covered (PDC-20).

**Impact:** Dashboard usefulness.

**Dependencies:** TASK-008, TASK-015.

**Risks:** Minimal. Dashboard query cost. Mitigation: indexed read on `kev(date_added)`, no upstream call.

**Acceptance Criteria:**
- [x] The dashboard shows the latest 10 KEV additions with links to their CVE pages.
- [x] An empty or unsynced catalogue shows an honest message (not "none listed").
- [x] The stale notice appears when KEV is older than twice its interval.
- [x] No upstream call is made by the dashboard (tested).
- [x] Works without JavaScript; CSP unchanged.

**Implementation Notes:**
- Reuses `Datasets.kev_since(date.min, 10)` (indexed on `kev(date_added)`) and the `/exploited` staleness rule (12 h = 2x the KEV interval). New helper `latest_kev(request)` in `web/routes_exploited.py`, called from the `/` route in `web/routes_cve.py`; panel markup in `templates/index.html` between the lookup box and the news (Design-v2 FR-16 order). Stored data only: a test asserts the dashboard makes no upstream call.
- States: never synced ("The KEV catalogue has not been synced yet" plus the "may be out of date: it has not been synced yet" notice), synced but empty ("No KEV entries are stored"), stale ("KEV data may be out of date"). The table sits in the same keyboard-focusable scroll region used elsewhere; the panel links to `/exploited`.
- Tests: 3 new in `tests/test_web_exploited.py` (honest empty/unsynced states, 10 newest first with links and the 12-row limit, stale notice).
- **Observed, not changed:** `sync_run` is only written when the KEV job finishes, and the job includes the 50-CVE prefetch, so after a cold start the "not synced yet" notice stays until the prefetch ends (several minutes with slow upstreams). `/exploited` behaves the same way. Raised for a possible later change (record the KEV sync separately from the prefetch); not part of this task.
- **UI testing (real browser, production app with live CISA data):** unsynced state rendered honestly; 10 rows newest first (2026-12-11 down to 2026-12-09), links to `/cve/{id}` and `/exploited`; heading order lookup, KEV panel, news; table region has `tabindex=0`, `role=region` and a label; no inline scripts or styles, no external requests, console clean; no page-level horizontal overflow at 375 px (the table scrolls inside its region and clips the date column, left for TASK-021). Not browser-verified: the panel in its fully "synced" state (unit-tested only), because the first KEV job was still running its prefetch.
- **Verified:** 663 tests pass at this point; ruff, mypy strict and Bandit clean.

---

### TASK-025 — Platform section presentation

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** Implement Design-v2 §7.11 and FR-04/FR-05 on the CVE page platforms section: group platforms by family (Windows, Debian family, Red Hat family, SUSE, Photon OS, Alpine, Amazon Linux), each with its own source line and empty state; show the appliance note once per Linux family; show friendly release display names from a tested code mapping table (raw name as fallback; raw vendor product name stays visible); keep the neutral `not_affected` EOL line and the upgrade banner per FR-04. Styling is left to TASK-021.

**Motivation:** A CVE covered by every family produces ~65 rows with a repeated appliance note and raw names such as `2008-r2-sp1` (PDC-4, 16, 28). TASK-021 is limited to visual changes, so this functional work needs its own task.

**Impact:** CVE page readability; accuracy of labels.

**Dependencies:** TASK-009 to TASK-013.

**Risks:** Display-name mapping errors. Mitigation: a test checks every release produced by the connectors and lifecycle data has either a mapping or a deliberate raw fallback; raw vendor names remain on screen.

**Acceptance Criteria:**
- [x] Platforms are grouped by family in a fixed order, with per-family source line and empty state.
- [x] The appliance note appears once per Linux family, not per row.
- [x] Friendly display names are shown for all mapped releases; unmapped releases show the raw name; tests cover Windows, Debian, Ubuntu, RHEL, SUSE, Photon, Alpine and Amazon names.
- [x] FR-04 behaviour unchanged: upgrade banner for EOL platforms, neutral line for `not_affected` EOL platforms.
- [x] `?wait=1` and HTMX paths render identically; the full test suite passes.

**Implementation Notes:**
- `services/platforms.py`: `display_name(family, product, release)`, `FAMILY_ORDER` and `FAMILY_LABELS`, registered as Jinja globals in `web/app.py`. Mapped: Windows client (`11-24h2` -> "Windows 11 24H2", `10-1507`, `7-sp1`, `8.1`), Windows Server (`2008-r2-sp1` -> "Windows Server 2008 R2 SP1", `2012-r2`, `23h2-ac` -> "(Annual Channel)", `*-sac` -> "(Semi-Annual Channel)"), SLES (`15.6` -> "SUSE Linux Enterprise Server 15 SP6", `.0` -> no SP, `LTSS` kept), and the Debian codename for Debian and Raspberry Pi OS ("Debian 12 (bookworm)") from the existing `DEBIAN_RELEASES` table. Everything else, and anything unmapped, keeps the raw `product release`. **Judgement call:** no Ubuntu codenames or "LTS" labels, because the existing table is incomplete and a wrong label is the risk this task names. Where the friendly name differs from the raw one, a "Release identifier: ..." line keeps the raw release visible; Windows keeps its "Vendor product names" line.
- `templates/partials/platforms.html` rewritten around fixed-order family groups (Windows, Debian family, Red Hat family, SUSE, Photon OS, Alpine Linux, Amazon Linux). A group appears when it has rows or one of its sources has a recorded status, so every family shows its own source line and empty state ("<source> has no entry for this CVE", or Microsoft's "lists no Windows products"). A platform whose family is outside the fixed list lands in an "Other platforms" group instead of disappearing. Family notes moved into their group: appliance note and Raspberry Pi note once each, RHEL streams, SUSE scope, Alpine and Amazon fixes-only notes. FR-04 is unchanged: upgrade banner per EOL row, neutral line for `not_affected` EOL rows, Enterprise/Education edition note. The vendor text sections (mitigations, workarounds, FAQ, exploitability) are unchanged and follow the groups. JSON API unchanged. Row order within a group is still the database order (family, product, release as text), not natural version order.
- Tests: new `tests/test_platform_display.py` (32: table per family, raw fallbacks, and a data-driven check that every release produced from the recorded MSRC fixtures, every SLES release in the endoflife fixture and every Debian codename is mapped); 5 new tests in `tests/test_web_lifecycle.py` (fixed group order, notes once per family, friendly name with raw identifier, EOL banner and neutral line inside groups, `?wait=1` and the HTMX section render the same platforms). Four existing assertions changed for the intended presentation: `test_msrc` (Windows 11 24H2), `test_linux_families` (two SLES names), `test_distro` (Raspberry Pi note count 3 -> 1).
- **UI testing (real browser, production app with live data):** CVE-2024-6387 now shows 65 rows in 7 groups with 6 appliance notes (previously one per row); CVE-2017-0144 shows the friendly Windows names with raw identifiers, the vendor product names, KB links and the EOL banners; no overflow at 375 px, no inline scripts or styles, no external requests, console clean. The HTMX progressive path was not exercised in the browser (covered by the render-parity test).
- **Verified:** 700 tests pass; ruff, mypy strict and Bandit clean.

---

### TASK-026 — Replacement seed news feeds

| Field | Detail |
|---|---|
| Category | Fix |
| Status | Complete |
| Priority | Medium |

**Description:** Replace the two seed feeds that ship disabled (MSRC Blog, CSO Online Australia) with the replacements approved in Design-v2 §7.6: *MSRC Security Update Guide* (`https://api.msrc.microsoft.com/update-guide/rss`, Global, Vendor) and *CSO Online* (`https://www.csoonline.com/feed/`, Global, News). Update `config/feeds.yaml`, the About/sources listing where feeds are named, and the README.

**Motivation:** Restores vendor (Microsoft) and industry news coverage lost when the original feeds disappeared (P-02 outcome).

**Impact:** News coverage.

**Dependencies:** TASK-014, TASK-018, TASK-019.

**Risks:** A replacement fails validation, or the MSRC feed's size (~3 MB) or entry count approaches the 5 MB / 300-entry caps. Mitigation: validate live; a failing feed ships `enabled: false` with a comment and is reported to the user (Design-v2 §7.6 rule); no cap is raised without approval.

**Acceptance Criteria:**
- [x] Both feeds validated live from the build environment, or shipped disabled with the reason recorded and reported.
- [x] The two retired entries are removed from `config/feeds.yaml` (stored articles from them are unaffected: removed feeds are disabled, never deleted).
- [x] Recorded fixtures and live contract tests exist for each enabled replacement.
- [x] Outbound allow-list includes the new hosts only through the enabled feed list (no code allow-list change).
- [x] README feed list and `tests/test_docs.py` pass.

**Implementation Notes:**
- Both feeds validated live on 2026-12-12 and ship **enabled**: CSO Online (`https://www.csoonline.com/feed/`): HTTP 200, 185 KB, 20 items, parses with the project parser; MSRC Security Update Guide (`https://api.msrc.microsoft.com/update-guide/rss`): HTTP 200, 3.4 MB (under the 5 MB cap), about 5,950 items spanning roughly three months.
- **MSRC is a per-CVE firehose, not an article feed.** Each item is one CVE revision ("CVE-... Remote Code Execution Vulnerability") with the revision note as its description. The ingester reads only the newest 300 entries per poll (`MAX_ENTRIES`); no cap was raised. Expect many CVE-only rows in `/news` (Vendor category), cross-source grouping by CVE with other coverage, and possible "Updated" tags on revised CVEs. User decision (2026-12-12): ship it enabled as Design-v2 §7.6 specifies and review the behaviour; an operator can disable it in `/data/feeds.yaml` (noted in the shipped file's header comment).
- `config/feeds.yaml`: `msrc-blog` and `cso-australia` removed (stored articles are unaffected: removed feeds are disabled, never deleted); `msrc-update-guide` (Global, Vendor) and `csoonline` (Global, News) added; 16 feeds, all enabled. The outbound allow-list changes only through the enabled feed list (no code change).
- Fixtures and tests: new `tests/fixtures/news/msrc-update-guide.xml` (a real response trimmed to 8 items) with a parse test; the CSO Online fixture already existed (`cso-noguid.xml`, a recorded response from that feed). `tests/test_news.py` now expects 16 enabled feeds and the two new ids. The live contract test (`tests/contract/test_news_live.py`) runs over every enabled seed feed, so it covers both; 16 live feed tests pass. README, About and Sources pages did not name the retired feeds (the README has no feed list), so no change; `tests/test_docs.py` passes.
- **Not verified:** `/news` in a real browser with these two feeds polling live (the dashboard did show live news from the other feeds). The MSRC volume is the thing to watch.
- **Verified:** 660 tests pass at this point; ruff clean.

---

### TASK-027: Landing, navigation and search layout

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | High |

**Description:** Result of a design review of the live site (browser captures at 1366x768 and 375 px in both themes, plus four independent reviews). (1) The landing page becomes a compact "Vulnerability briefing": one-line heading with its accent word, a "Data synced" line, and two panels side by side, latest KEV additions (red glow) and latest security news (blue glow), which fit one laptop view. The lookup form and the four static cards (Severity, Exploitation, Remediation, Lifecycle) are removed. (2) One search box in the header on every page: a CVE ID goes straight to its CVE page, any other text runs the keyword search. The Look up and Search tabs are replaced by "Briefing"; "Exploited now" is shortened to "Exploited". (3) Layout polish: News filters as a labelled grid, news-item meta row, headline links underlined on hover only, search results grouped with "Watch this keyword" in the results header, NVD matches capped at 10 with a "show more" link, long reference lists collapsed after 10, a phone-friendly header and a one-row footer.

**Motivation:** The landing page spent ~480 px of a 768 px screen on a hero, a lookup form and non-actionable cards; data started below the fold. Lookup, the Search tab and the News filter overlapped. The user's decision (2026-12-13): these are UI changes, not design changes, and go straight into this file.

**Impact:** All pages (header and nav), `GET /`, `GET /search`, `/news`, CVE page references. Style only except one route change: `/search` answers a query that is entirely a CVE ID with a 303 to `/cve/<id>` (the same normalisation as `/lookup`, which stays). Design-v2 FR-16's landing "lookup box" moves to the header.

**Dependencies:** TASK-015, TASK-016, TASK-021, TASK-022, TASK-024.

**Risks:** A keyword that contains "CVE" being swallowed by the redirect. Mitigation: only a query that is wholly a valid CVE ID redirects; a test covers ordinary text. Existing tests assert the old landing and nav; they are updated with the change.

**Acceptance Criteria:**
- [x] Landing page shows the heading, KEV panel and news panel side by side, with no lookup form and no cards; both panels are fully visible in a 1366x768 viewport (measured in a real browser).
- [x] Header search is present on every page with a unique input id and an accessible name; `/search?q=CVE-2021-44228` returns 303 to `/cve/CVE-2021-44228`; other text still searches; `/lookup` still works.
- [x] Nav is Briefing, News, Exploited, Watchlist with `aria-current` on the right item; phone header does not orphan a link.
- [x] News filter labels stay with their controls at 1366 px and 375 px; no horizontal overflow on any page at 375 px.
- [x] Search page groups CVE results and the NVD section; NVD matches show 10 with a way to see the rest; reference lists longer than 10 collapse without JavaScript.
- [x] Full test suite, ruff and mypy pass.

**Implementation Notes:**
- Landing page (`index.html`): heading "Vulnerability briefing" with the accent word, a "Data synced" line, and two panels side by side from 62 rem (below that they stack, so the KEV table never scrolls): KEV (red glow, 8 newest rows) and news (blue glow, 5 headlines with source and time). The panels are equal in width (1 to 1) and stretch to the same height. The lookup form, the four cards and the old hero are gone. New `news_item(..., compact=true)` variant; new classes `.dash`, `.panel`, `.panel-head`, `.more`, `.eyebrow.quiet`, `.mono`.
- One heading block for every page (`.page-head`, 44 px type, same eyebrow and spacing, lede kept to three lines, CVE page's watch button moved into the head). Measured on 10 pages at 1366x768: eyebrow at 83 px, heading 103 to 152 px, content from 172 px on every one (before: heading 44 or 62 px, content from 168 to 297 px).
- Header (`base.html`): brand, nav (Briefing, News, Exploited, Watchlist), one search box (`#site-q`, prefilled with the current query), theme toggle; phone order is brand and toggle, search, nav. Page `<main>` has `tabindex="-1"` for the skip link.
- `/search` redirects a query that is only a CVE ID to `/cve/<id>` (303) using `normalise_cve_id`; `/lookup` unchanged. Search results page: count links at the top (Stored CVEs, News, NVD matches; the NVD count is filled in by an htmx out-of-band swap when the section loads, so `routes_keyword.py` passes `oob`), stored CVEs and news side by side (replaced by the single column of TASK-031), the NVD list last with the first 10 shown and the rest in a `<details>`. The page's own second search box was removed. Bare `/search` shows a short prompt.
- News filter is one aligned toolbar (labels above fields, equal heights). Dividers replace nested boxes inside cards; headline links underline on hover. CVE page References show 10 and collapse the rest in a `<details>`.
- Em dashes removed from all UI copy (six strings in `_macros.html`, `watchlist.html`, `partials/keyword.html`); upstream text is left as published.
- Tests: updated for the new landing, nav and footer; new `tests/test_plain_code.py` (code rendering, entities), redirect test in `tests/test_search.py`. Two search tests that sent a bare CVE ID through `/search` now check the redirect and test the ranking in `search_cves` directly.
- **Browser-verified (local copy, real data):** landing panels end together at 661 px at 1366x768 (about 11 px short of fitting a 650 px tall viewport with heavy browser chrome); no horizontal scroll at 375 px on all eight pages; header search takes a CVE ID to its page and a keyword to search.
- Owner reviewed the local copy and accepted the visuals on 2026-12-13.
- **Not verified:** a real screen reader; the HTMX failure path.

---

### TASK-028: Theme: dark by default with a Light/Dark toggle

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | High |

**Description:** Dark is the default for every visitor, whatever the OS setting, and a header button switches to light and back; the choice is kept in the browser (`localStorage`, never sent to the server). Replaces TASK-021's OS-only behaviour ("no toggle"). Also replaces the primary button's `filter: brightness()` hover, which drops white-on-red below 4.5:1 in dark (4.02:1), with explicit hover colours that pass.

**Motivation:** On a laptop whose OS is set to light the site showed light only, with no way to choose. The design review also found the hover contrast gap, which the contrast tests did not cover.

**Impact:** `app.css` token blocks, `base.html` (meta tag, button, script), a small external `static/theme.js` (the CSP forbids inline scripts), the About page privacy wording, and `tests/test_css_contrast.py`.

**Dependencies:** TASK-021, TASK-027 (the header).

**Risks:** A flash of the wrong theme on load; no-JavaScript visitors cannot switch. Mitigation: the script is external and loads in `<head>` before first paint; without JavaScript the site is dark and fully usable. Two states only (dark and light); a "follow the system" option can be added on request.

**Acceptance Criteria:**
- [x] First visit renders dark even when the browser asks for light; the toggle switches theme and the choice survives a reload.
- [x] Toggle is a native button with a constant accessible name, `aria-pressed`, a visible focus ring and a target of at least 24 px.
- [x] Both themes still meet WCAG 2.1 AA in the contrast tests, including the button hover pairs and chip text on its tinted fill.
- [x] No inline scripts or styles; the stylesheet and script stay self-contained.
- [x] About page states that the theme choice is stored in the browser only.

**Implementation Notes:**
- Dark tokens in `:root` for everyone; light tokens in `:root[data-theme="light"]`; the `prefers-color-scheme` block is removed. New tokens `--btn-bg-hover` (darker, so white text keeps 4.5:1: dark 6.0:1, was 4.02:1 with the old brightness filter) and `--chip-fill` (chips get a faint tint of their own colour).
- `static/theme.js` (external, non-deferred, in `<head>`): applies the saved choice before first paint, un-hides the header button, saves to `localStorage["secbrief-theme"]` in try/catch. Two states only; a "follow the system" option is a noted shortcut. The button is a native `<button>` with a constant name "Light theme", `aria-pressed`, an inline SVG icon, 40 px target, hidden without JavaScript. `<meta name="color-scheme" content="dark light">` added.
- `tests/test_css_contrast.py` now splits on the light block, checks the hover pair and chip text on its tint in both themes, and asserts there is no `prefers-color-scheme` and no `brightness(`. 15 tests.
- **Browser-verified:** with the OS set to light, first visit renders dark; the toggle switches to light, sets `aria-pressed`, saves the choice, and the choice survives a reload.
- About page privacy section now says the watchlist and the theme choice are stored only in the visitor's browser.

---

### TASK-029: Design-review follow-ups (CVE page, colour meaning, accessibility, copy)

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Medium |

**Description:** Separable from TASK-027 and TASK-028. (1) A verdict strip under the CVE heading (CVSS, KEV yes/no, EPSS, platform status) with numbered section labels and a jump list, using data already on the page. (2) Per-release end-of-life notices become muted inline chips so the KEV alert is the one loud notice. (3) Colour meaning: red for KEV or critical only, blue for news or info, green for ok, orange for changed or stale; the CVE ID heading stops being red. (4) Accessibility: announce loading and failure of the HTMX sections, per-row labels and focus handling on the watchlist, `tabindex="-1"` on `main`, scroll regions only where content overflows, `th scope="row"` for CVE IDs. (5) Copy: define KEV, EPSS and CNA once, user-friendly empty states, a title for an empty search.

**Motivation:** The CVE page is ~10,500 px tall with the verdict spread over three sections; every EOL platform repeats the KEV alert's weight; the reviewers found these accessibility and wording gaps.

**Impact:** `cve.html`, `partials/platforms.html`, `watchlist.js`, `app.css`, several templates' copy and the tests that assert it.

**Dependencies:** TASK-025, TASK-027, TASK-028.

**Risks:** The CVE page has the heaviest test coverage. Mitigation: a separate commit and no data-shape changes.

**Acceptance Criteria:**
- [x] CVE page shows the verdict strip and section jump list; JSON API unchanged.
- [x] EOL rows use a muted chip; the KEV notice is the only red glowing notice.
- [x] HTMX sections have a persistent status container with a visible error message; watchlist buttons name their row.
- [x] Both themes still pass the contrast tests; no new inline scripts or styles.
- [x] Full test suite, ruff and mypy pass.

**Implementation Notes:**
- Landed earlier with other tasks: `tabindex="-1"` on `main` (TASK-027), em dashes removed from UI copy, the keyword-matches and source-status sentences reworded, the unsynced KEV wording. The search page already had a heading and title for the empty state, so that item needed no change.
- **Verdict strip and jump list (`cve.html`):** a four-cell strip under the heading from data already on the page: Severity (the highest cached CVSS base score with its chip, or "Not scored"), KEV ("Exploited in the wild" in red with a glyph, "Not listed", or "Not synced yet"), EPSS, and Platforms ("N listed, M affected" or a "See section 4" link while the lazy section has not loaded, so the cell never goes stale after the swap). An "On this page" nav lists the sections with numbers; headings carry `data-n`, shown by CSS, so heading text and tests are unchanged. Numbers follow the page (the Weaknesses section is optional, so References is 5 or 6). No JSON API change.
- **Colour meaning:** `.notice.eol` is now a muted inline notice (grey border, no fill, no glow); only `.notice.kev` keeps the red glow. The CVE ID heading is plain text (no `.accent`). Other red uses are KEV-derived (overdue chip, KEV tag, critical severity) or decorative (brand, page-title accent word). The red `tag-failing` source chip was left as is (a failing source is an error state); say if it should move to orange.
- **Abbreviations:** `<abbr title>` for KEV, EPSS and CNA on the CVE page (first use; global dotted-underline style).
- **Row headers:** CVE ids are `<th scope="row">` in the KEV tables (home, `/exploited`), the trending table and EPSS movers (the watchlist already used them). Three test regexes updated.
- **HTMX status (`/static/sections.js`, new, text only):** a persistent `role="status"` line on the CVE page and the search page. A failed or timed-out lazy section (`htmx:responseError`, `sendError`, `timeout`) sets a visible warning, rewrites the placeholder's text and clears `aria-busy`; the "Load without waiting" link stays (the text lives in its own `<span class="load-text">`; an early version replaced the whole paragraph and deleted the link, found in the browser). A section loaded by a request announces "Loaded the ..." through `htmx:load` (the old element's events never reach the page); sections rendered with the page announce nothing.
- **Watchlist (`watchlist.js`):** each button's accessible name includes its row ("Remove CVE-2021-44228", "Mark seen keyword x"); after Mark seen or Remove, focus goes to the same row's first button, the next row's, or the status line when the list is empty.
- **Scroll regions (`/static/regions.js`, new, loaded on every page):** a table wrapper is a focusable labelled region only while it overflows (ResizeObserver); without JavaScript every region stays focusable as before.
- **Owner question, same day ("if no platforms are affected, is there value in showing that section?"):** on a real CVE with no entries (a PAN-OS one) the section showed a filter form with nothing to filter and seven "no entry for this CVE" cards. Now, when there are no platform rows, no Microsoft or Red Hat text, and **every** platform source answered ok, the section is one sentence ("No affected platforms found. Every source checked ... answered and none lists this CVE.") plus a closed "Sources checked" list with each source's retrieval time and link. If any source failed, has not synced, or is unavailable (for example a distro mirror not yet loaded), the full detail stays, because "none found" would not be a safe claim. The heading, number and jump link are kept. Tests: 3 added.
- **Found and fixed while verifying:** TASK-036's "keep my choice" fallback link was on the NVD placeholder, not the platforms one; the platforms link now carries `?platform=` and its test checks the right element.
- Tests: `tests/test_web_cve.py` (+12) and `tests/test_web_exploited.py` (+1): strip content, honest pending state, jump targets exist and numbers have no gaps, plain h1, abbreviations, status line and scripts wired, EOL muted vs KEV loud (CSS), text-only scripts, watchlist labels and refocus (source checks), row headers. Both themes still pass the contrast tests.
- **Browser-verified (Playwright, local copy):** CVE page at 1280 px (strip, jump list, numbers, muted end-of-life notice beside the red KEV notice) and 375 px (strip in two columns, no horizontal scroll); real lazy load announced "Loaded the affected platforms."; failure path with the section requests blocked (visible warning, placeholders updated, `aria-busy` cleared); real keyboard Remove on the watchlist (labels, focus on the next row, then on the status line). **Not verified:** actual screen reader speech (NVDA, VoiceOver); `tag-failing` colour decision; the `h2` number badges' announcement (CSS content; the jump list carries the same numbers).

---

### TASK-030: Search-engine configuration (SEO)

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | High |

**Description:** Make the public site findable. A new setting, `SECBRIEF_PUBLIC_URL` (the site's own address, no path; passed through Compose and documented in the README), switches indexing on. When set: a canonical link, a description and Open Graph and Twitter card tags on every page, with a per-page title and description (the CVE page uses the first sentence of the CVE description); `/robots.txt` pointing at `/sitemap.xml`; `/sitemap.xml` listing the main pages and the CVE pages of recently exploited (KEV) vulnerabilities; `noindex` on search results, the watchlist, source status, error pages and filtered news. When empty (the default), every page carries `noindex` and `/robots.txt` disallows everything, so a local or test copy is never indexed. Also decodes HTML entities (such as `&nbsp;`) that some CNAs put in plain-text CVE descriptions, and shows Markdown-style code in Red Hat's plain-text mitigation and statement text as code, both found while reviewing how CVE pages read.

**Motivation:** The owner wants the site searchable through search engines. The origin cannot know its public address behind a tunnel, so the address is an operator setting.

**Impact:** `config.py`, `docker-compose.yml`, README configuration table and a new "Search engines" section, `base.html` head, new `routes_seo.py`, page titles and descriptions, `sanitise.py` (`plain_code`, `plain_text`). No data model change.

**Dependencies:** TASK-019, TASK-027.

**Risks:** Crawlers following CVE links cause upstream lookups for CVEs not yet stored. Mitigation: the existing per-IP rate limits and lookup-miss limit apply, `/search`, `/api/` and `?wait=` are disallowed in `robots.txt`, and the README advises rate-limiting `/cve/*` at the edge. CVE page sections that load through HTMX (platform remediation, NVD analysis) are not in the first HTML response; search engines that run JavaScript will see them, others will not.

**Acceptance Criteria:**
- [x] `SECBRIEF_PUBLIC_URL` is validated at start-up (an origin with no path; empty is allowed), documented, passed through Compose, and covered by `tests/test_docs.py`.
- [x] With it set, pages carry a canonical link, description and social tags; `/robots.txt` and `/sitemap.xml` are served; with it empty every page is `noindex` and robots disallows all.
- [x] Search, watchlist, source status and error pages are `noindex`; filtered news is `noindex,follow`.
- [x] Plain-text descriptions show decoded entities; Red Hat fenced and inline code renders as code, with all other text still escaped.
- [x] Full test suite, ruff and mypy pass.

**Implementation Notes:**
- `SECBRIEF_PUBLIC_URL` is validated in `config.py` (an `http(s)` origin, no path, trailing slash stripped; empty allowed), passed through `docker-compose.yml`, documented in the README table with a new "Search engines" section, and covered by `tests/test_docs.py`.
- `base.html` head: description, canonical link, Open Graph and Twitter card tags (title and description come from per-page blocks). Without the setting every page gets `<meta name="robots" content="noindex">` and no canonical. Per-page titles and descriptions for the briefing, news, exploited, about and CVE pages (CVE description is the first 155 characters of the CVE text). `noindex` on search, watchlist, sources and error pages; `noindex,follow` on filtered news; `/news?page=N` canonicalises to itself.
- `routes_seo.py`: `/robots.txt` (disallows `/search`, `/lookup`, `/api/`, `/watchlist` and `?wait=`; names the sitemap; disallows everything when the setting is empty) and `/sitemap.xml` (main pages plus the 500 newest KEV CVE pages, no `lastmod`).
- Found while reviewing CVE pages: some CNAs send HTML entities such as `&nbsp;` inside plain text, shown literally; `plain_text` filter decodes them once (CVE.org description, KEV required action, NVD keyword hits, search excerpts). Red Hat's plain-text mitigation and statement use Markdown-style fenced and inline code, shown as raw backticks; `plain_code` filter escapes everything, then turns only those two patterns into `<pre><code>` and `<code>`. Checked against recorded fixtures: Red Hat is the only source with Markdown; MSRC articles are HTML and already pass through the nh3 allow-list (its Markdown fields are not stored).
- Tests: `tests/test_seo.py` (16), `tests/test_plain_code.py` (5), docs tests.
- **Browser-verified (local copy):** CVE-2026-140097 shows two code blocks and four inline code spans, no raw fences.
- **Not verified:** real crawler behaviour, Search Console submission, and the live site (the owner must set `SECBRIEF_PUBLIC_URL` on the deployment, then submit `/sitemap.xml`). Crawlers following CVE links cause upstream lookups for CVEs not yet stored; existing rate limits apply.

---

### TASK-031: Search results as collapsible groups in one column

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | High |

**Description:** On `/search` the three result groups (Stored CVEs, News, NVD keyword matches) become one column, each a native collapsible `<details>` that is open by default and works without JavaScript. Each group shows its first rows (5 stored CVEs, 5 news stories, 10 NVD matches) and keeps the rest behind a nested "Show N more" link. A group with no results is a flat line, not collapsible. The NVD group's heading now sits outside the htmx swap, so a visitor's open or closed choice survives the asynchronous load; the swap replaces only the inner body and updates the count in the heading and in the jump link.

**Motivation:** Searching "cisco" gave 1 stored CVE, 2 news stories and 7,039 NVD matches, and the owner could not get to the data they wanted without scrolling past the rest. Three independent design reviews (UX, visual and interaction, accessibility and feasibility) agreed on native `<details>`; the owner chose one column with a capped width and capped rows.

**Impact:** `search.html`, `partials/keyword.html`, `app.css`, `routes_keyword.py` (passes `oob`, from TASK-027), tests. UI only; no data or API change.

**Dependencies:** TASK-016, TASK-022, TASK-027, TASK-028.

**Risks:** The htmx restructure could reset the open state or leave `aria-busy` set. Mitigation: tests for the response shape and a browser check that collapses the group while it is loading. A heading inside `<summary>` is valid HTML but its screen reader behaviour (VoiceOver, Firefox) is not verified.

**Acceptance Criteria:**
- [x] Each non-empty group is `<details open>` with its `h2` inside the `<summary>`; an empty group has no `details`.
- [x] Stored CVEs and News show 5 rows and NVD shows 10; the remaining rows are in the page behind "Show N more" (nothing is dropped).
- [x] The NVD section response contains only the body and out-of-band count updates; the page works without JavaScript (`?wait=1`).
- [x] Collapsing the NVD group while it loads keeps it collapsed after the swap; the heading count and the jump link both update.
- [x] Keyboard (Enter, Space) toggles a group and focus stays on the summary; no horizontal scroll at 375 px; both themes; chevron survives forced colours; no motion with `prefers-reduced-motion`.
- [x] Focus ring and chevron colour meet 3:1 on `card-2` in both themes (new contrast test); full test suite, ruff and mypy pass.
- [x] A real screen reader check of the heading inside the summary. *(Waived by the owner 2026-12-17: not performed and not required for v1.0.0; see TASK-020. The structure was checked with the browser's accessibility tree only.)*

**Implementation Notes:**
- One column: a `.stack` container (grid, full width like every other page) holds the results row and the groups; the side-by-side `.dash` is no longer used on Search. `.fold > summary` is a 44 px row with a border-drawn chevron (rotates when open, 0.1 s only when motion is allowed), hover on `--card-2`, the global focus ring. Counts stay in the heading as "(N)" so the accessible name carries them; the NVD number uses thousands separators in the heading, the jump link and the "Showing the newest N of M" note.
- NVD: the `<details>` and `h2` are in `search.html`; `partials/keyword.html` renders `<div id="nvd-body">` and, on the htmx route only, `<span id="nvd-count" hx-swap-oob>` and `<a id="nvd-jump" hx-swap-oob>`.
- **Measured (local copy, "cisco"):** all groups open, laptop page 2,791 px (was 2,407 px in the old two-column layout) and phone 5,054 px (was 4,956 px); with Stored CVEs and NVD collapsed the laptop page is 1,180 px. So collapsing is what shortens the page; with everything open the single column is slightly longer. A collapsed group is 60 px tall.
- Not done on purpose (reviewers advised against, or no demand): remembering open or closed state, a script that opens a group when its jump link is clicked, closed-by-default on phones.
- Tests: new cases in `tests/test_search.py` (group markup, flat empty groups, row caps with nothing dropped, one column) and `tests/test_keyword.py` (section response shape, no-JS page); existing assertions updated for the thousands separator.

---

### TASK-032: Code scanning clean-up (Bandit B406 and CodeQL alerts)

| Field | Detail |
|---|---|
| Category | Security |
| Status | Complete |
| Priority | High |

**Description:** After the UI work was pushed, the `checks` job failed on Bandit B406 (`xml.sax.saxutils.escape` imported in the new sitemap route) and GitHub code scanning reported five CodeQL alerts. All six are fixed without changing behaviour a visitor can see.

**Motivation:** The failing Bandit step stopped the image build, so the published `:edge` image could not be refreshed with the new UI. Open alerts also hide real findings.

**Impact:** `routes_seo.py`, `cve_id.py`, `routes_cve.py`, `routes_search.py`, and three test files plus `tests/helpers.py`. No data, API or design change.

**Dependencies:** TASK-004, TASK-030, TASK-031.

**Risks:** The two redirect alerts were false positives that a scanner cannot see through. Mitigation: the rebuilt path is covered by a test.

**Acceptance Criteria:**
- [x] `bandit -r src -q` exits 0 locally and in CI.
- [x] The `checks` job and the multi-arch image job pass on GitHub Actions after the fix.
- [x] The three test-code alerts (two "Bad HTML filtering regexp", one "Incomplete URL substring sanitization") are fixed at their source.
- [x] The two "URL redirection from remote source" alerts are fixed at their source.
- [x] GitHub code scanning shows the five alerts closed after the next scan (reported by the owner, 2026-12-13).

**Implementation Notes:**
- **Bandit B406:** `routes_seo.py` uses `html.escape` for the sitemap URLs instead of `xml.sax.saxutils.escape`; it escapes the same XML characters and the sitemap test still passes.
- **Redirects (`/lookup`, and `/search` for a bare CVE ID):** the ID was already validated by a strict pattern and the target is a relative `/cve/...` path, so it could not leave the site. New `cve_path()` in `cve_id.py` rebuilds the path from the parsed year and sequence numbers, so no request text is copied into the `Location` header. Real IDs come back unchanged (tested for five real formats); a malformed ID with extra leading zeros (for example `CVE-2026-00123`) would be redirected as `CVE-2026-0123`.
- **Test alerts:** a `script_tags()` helper in `tests/helpers.py` reads `<script>` tags with Python's HTML parser, replacing two regexes (`tests/test_web_watchlist.py`, `tests/test_sources.py`); `tests/test_cve_connectors.py` compares the URL host with `urlparse(...).hostname` instead of a `startswith` on the text.
- **CI result reported by the owner, 2026-12-13:** after the fix the checks and the image creation completed successfully; the pytest step reported 813 passed, 34 deselected (the live contract tests), 1 warning (a Starlette deprecation about `httpx` in the test client).
- **Confirmed by the owner, 2026-12-13:** all five CodeQL alerts are closed after the rescan, so the rebuilt redirect path satisfied the scanner without dismissing anything.

---

### TASK-033: "Today" flag on news articles

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Medium |

**Description:** A news article whose published date is today, in the display timezone (`SECBRIEF_DISPLAY_TZ`), shows a "Today" tag next to its time on the landing page, `/news` and search results.

**Motivation:** The owner wants to see at a glance which headlines are new today.

**Impact:** `web/app.py` (new `is_today` filter), `_macros.html` (`news_item`), `app.css` only if the tag needs a fit or contrast change, tests. UI only; no data or API change.

**Dependencies:** TASK-027, TASK-028.

**Risks:** "Today" is a calendar date, so a story from 23:30 yesterday is not flagged at 00:10. Mitigation: documented; the rule uses the same timezone as the times shown on the page.

**Acceptance Criteria:**
- [x] An article published today (display timezone) shows a "Today" tag in the compact and full layouts; an older article does not.
- [x] The date boundary follows `SECBRIEF_DISPLAY_TZ` (a test with 23:30 UTC and Australia/Sydney).
- [x] No horizontal scroll at 375 px; both themes; the tag meets the contrast tests.
- [x] Full test suite, ruff and mypy pass.

**Implementation Notes:**
- New Jinja filter `is_today` in `web/app.py` (same `tz` as `local_time`: the article's published instant converted to `SECBRIEF_DISPLAY_TZ`, compared with today's date there). `news_item` in `_macros.html` renders `<span class="tag">Today</span>` using the existing `.tag` style: in the compact (dashboard) layout it sits in the left-hand source span so the time stays right-aligned; in the full layout (`/news`, search) it follows the time. No CSS change was needed.
- Tests (`tests/test_web_news.py`): flagged vs not on the dashboard and `/news`; the boundary with `display_tz` Australia/Sydney (one minute after local midnight is flagged, one minute before is not).
- **Browser check (local copy, Playwright, display zone Australia/Brisbane):** dashboard at 1280 px and 375 px (no horizontal scroll, all tags inside the viewport, a deliberately long title wraps), `/news` at 1100 px in the light theme; today's three stories flagged, yesterday's and older not; the time shown matches the flag. Dark theme checked on the dashboard.
- Full suite 814 passed (one test deselected, see next point), ruff, mypy and Bandit clean. **One existing test fails independently of this task:** `tests/test_sources.py::test_lookup_records_each_attempt_and_a_failure_keeps_the_last_success` fails the same way on the committed code (HEAD `d67dca2`); it uses a fixed 2026-12-12 clock and appears to depend on the real date (it passed in CI on 2026-12-13). **Fixed 2026-12-16 after it failed CI and blocked the image build:** the cause was the test, not the product. Connectors stamp records with the real clock while the test drove the service with a fake clock fixed at 2026-12-12, so once real time passed the fake "two days later" the record looked fresh and was not refetched. The test now starts its fake clock at the real now. Other test files also use fixed 2026-12-12 clocks; they pass today but could rot the same way (see Design-v3 draft DC3-20).

---

### TASK-034: KEV due-date countdown and EPSS/CVSS cues

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Medium |

**Description:** KEV rows show "overdue" or "due in N days" next to CISA's due date, plus the EPSS score and, where the CVE is cached, the CVSS score. The copy calls the date CISA's recommended remediation date (set for US federal agencies) and a guide only.

**Motivation:** The due date is a plain date today; a countdown and risk cues help patch coordinators decide what to look at first.

**Impact:** `_macros.html` (`kev_table`), `index.html`, `storage/datasets.py` (`kev_since` left joins, no schema change), `routes_cve.py` and `cve.html` (`kev_due_date`, additive), `app.css`, tests.

**Dependencies:** TASK-024, TASK-029 (shared colour rules).

**Risks:** Wider KEV table on a phone. Mitigation: 375 px check; the table already scrolls inside a focusable region.

**Acceptance Criteria:**
- [x] Overdue, due soon, future and missing due dates each render correctly and are not conveyed by colour alone.
- [x] EPSS and CVSS show when known and "n/a" when not, on `/exploited`; no upstream call is made. (Changed from the first draft: the landing panel does not show them; see notes.)
- [x] The API summary gains `kev_due_date` without removing or renaming a field.
- [x] Existing dashboard and `/exploited` tests still pass; browser check at desktop and 375 px.

**Implementation Notes:**
- **Due status:** `due_status()` in `web/app.py` compares CISA's due date with today's date in the display timezone (same rule as the news "Today" flag). Overdue (red, "N days overdue"), due within 7 days or today (orange, "Due in N days" / "Due today") and later (blue). Overdue and soon carry a "!" glyph and every state is worded, so colour is not the only cue. Shown through a shared `due_cell` macro on `/exploited`, the landing panel and the CVE page ("Remediation due (CISA, US federal agencies)", with the date kept). Copy says the date is CISA's deadline for US federal agencies and a guide only. An entry with no due date shows n/a and no chip; old entries show large counts (Log4j: 1818 days overdue), which is accurate.
- **Data:** `Datasets.kev_since` adds `epss_score` (left join `epss_latest`) and `cvss_score` (highest `base_score` across the CNA and NVD rows in `cve_metric`; None until the CVE has been opened). No schema change, no upstream call. `/api/v1/cve/summary` gains `kev_due_date` (additive). The `/api/v1/kev` payload is unchanged.
- **Deviation from the plan (layout):** in the half-width landing panel five columns scrolled sideways, which the earlier landing work avoids on purpose. The landing table stays at three columns with the due chip under the CVE id ("CVE / due (CISA)"), so it shows at every width; EPSS and CVSS are on `/exploited` only (a link says so). On phones the existing rule still hides the added-date column, and headers in that panel now wrap so nothing scrolls (281 of 281 px at 375 px).
- **Landing balance (owner request):** the chips made the KEV panel taller than five headlines, so `HEADLINES` went from 5 to 8 to match the eight KEV rows; both panels measure 729 px at 1280 px. On phones the page is longer by three headlines.
- **Tests:** `due_status` wording and boundaries; `/exploited` rows for overdue, soon, later and no due date with EPSS and the highest CVSS; landing and CVE page chip and the summary field; the dashboard headlines test now expects 8.
- **Browser check (local copy with live KEV, EPSS and news data, Playwright):** landing at 1280 px dark and light, `/exploited` at 1280 px, landing at 375 px (no horizontal scroll), the Log4j CVE page; red, orange and blue chips read correctly in both themes. A stale cached stylesheet briefly hid the new colours; a reload cleared it (static files are cached by the browser).
- **Wording change (owner request, 2026-12-16):** the CVE page label is now "Recommended remediation date (CISA)" and the footnotes call the date "CISA's recommended remediation date", with a note that CISA sets it for US federal agencies, because this is a personal system and the date is guidance, not an obligation. Chips and column headings are unchanged.
- Full suite 817 passed (the one date-dependent test noted under TASK-033 deselected), ruff, mypy, Bandit clean.

---
- **Follow-up 2026-12-16 (owner feedback, "news stories must count dynamically from the KEV panel's size"):** a fixed 8 headlines still left the panels uneven when KEV rows wrapped. `HEADLINES` is now 12 (the most the panel can show); the first 8 are visible without JavaScript and the other 4 carry `hidden`. `/static/balance.js` (new, no inline script) measures both panels on a wide screen and hides headlines from the end until the news panel is no taller than the KEV panel (minimum 3), then restores equal heights. It re-runs on resize and font load. Stacked layouts (under 62 rem) keep the plain 8. Browser-verified at 1000, 1280 and 1920 px (7 headlines, panels equal, no scrolling) and 375 px (8, no horizontal scroll). Test updated. Not verified: very slow font loads on the Pi (the script re-runs on font load).

---

### TASK-035: `/exploited` filters as shareable URLs

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Medium |

**Description:** `/exploited` and `/api/v1/kev` accept `vendor` (one value, comma-separated), `ransomware=1`, `due=soon|overdue` and `since=YYYY-MM-DD`, from a plain GET form, so a filtered view is a shareable URL. `since` also answers "what changed since my last visit" with nothing stored. No CSV (Design-v2 section 4.4).

**Motivation:** Engineers only care about the vendors they run.

**Impact:** `routes_exploited.py`, `storage/datasets.py`, `exploited.html`, tests.

**Dependencies:** TASK-024, TASK-034.

**Risks:** Unvalidated parameters. Mitigation: parsed or enumerated values, length caps, HTTP 400 as `/news` does.

**Acceptance Criteria:**
- [x] Each filter and combinations return the expected rows; invalid values return 400 with a clear message.
- [x] Parameters are echoed safely (escaped) and the form works without JavaScript.
- [x] Browser check at desktop and 375 px; full suite, ruff, mypy, Bandit pass.

**Implementation Notes:**
- **Filters:** `vendor` (one value, comma-separated, up to 10 names of 60 characters; case-insensitive "contains" on the vendor column, `%` and `_` treated as text), `ransomware=1` (known ransomware use), `due=overdue|soon` (soon is within `SOON_DAYS` = 7 of today in the display timezone, the same rule as the chip; entries with no due date match neither), `since=YYYY-MM-DD` (replaces the default window; not in the future, at most 365 days back). Filters combine with AND and apply to both KEV tables (`kev_since` and `kev_older_newly_exploited`); EPSS movers are unchanged. One validator, `kev_filters()` in `routes_exploited.py`, serves the page and `/api/v1/kev`; anything invalid returns 400 with a clear message (`days` together with `since` is also rejected).
- **Deviation from the plan:** vendor is a single comma-separated value rather than a repeated parameter, so the form can show and edit it without JavaScript.
- **API:** `/api/v1/kev` accepts the same parameters; the response gains `filters` (`vendors`, `ransomware`, `due`) and the items are unchanged. `since` also sets `days` and `since` in the response.
- **Page:** a plain GET form (vendor, due date, added since, ransomware) on the existing news filter styling; heading changes to "Added to KEV since DATE" when `since` is used; entry count; empty-result message with a clear-filters link; filtered pages are `noindex`. New CSS only for the date input and the checkbox row.
- **Structure:** the due helper moved to `web/due.py`; `SOON_DAYS` lives in `storage/datasets.py` so the data layer does not import from the web layer.
- **Tests:** each filter and the combinations, wildcard text, `since` replacing the window, form state and empty messages, escaping of echoed values, nine invalid inputs on both the page and the API, API echo and unchanged item keys, `noindex` only when filtered.
- **Browser check (local copy, live KEV data, Playwright):** the form submitted for real (vendor `microsoft, cisco`, overdue, since 2026-12-01 returned 5 entries with state kept and a clear link), the 400 page for a bad value, 375 px in the light theme with no horizontal scroll, desktop in the dark theme.
- Full suite 833 passed (the one date-dependent test from TASK-033 still deselected), ruff, mypy, Bandit clean.

---
- **Follow-up 2026-12-16 (owner feedback, "known ransomware use only shows recent"):** the page filters narrowed the same two windowed tables, so `ransomware=1`, `vendor=` or `due=` only searched the last 30 days. Now a vendor, ransomware or due filter **with no "Added since" date searches the whole catalogue** (newest first, capped at 500 rows with a stated message); the "Older CVEs newly exploited" table is hidden in that view because it describes the window. With a date (or with no filter) the page behaves as before. `/api/v1/kev` is unchanged: it keeps its documented `days` window (up to 365) or `since`. Tests: 3 added, 1 updated.

---

### TASK-036: "My platforms" filter on the CVE page

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Medium |

**Description:** `/cve/{id}?platform=windows,redhat` shows only those platform families and collapses the rest, with a visible "Show all platforms" control. Stateless: no new browser storage.

**Motivation:** A CVE covered by every family shows about 65 rows.

**Impact:** `partials/platforms.html`, `routes_cve.py`, tests.

**Dependencies:** TASK-009 to TASK-012 (platform data), TASK-016.

**Risks:** The progressive (htmx) and no-JavaScript paths could diverge. Mitigation: test both.

**Acceptance Criteria:**
- [x] Known families filter the view; unknown families are rejected or ignored with a clear rule (decided in the approach note); empty means all.
- [x] Both the htmx section and the `?wait=1` page honour the filter.
- [x] Browser check; full suite, ruff, mypy pass.

**Implementation Notes:**
- `platform_filter` dependency in `routes_cve.py` (shared by `/cve/{id}` and `/cve/{id}/section/platforms`): accepts `platform=windows,redhat` or the parameter repeated (as the form sends it); values are the seven family ids plus `other`; case-insensitive; empty means all; **an unknown value is a 400** (decision per the Design-v3 draft, DC3-10, consistent with the other filters). Returned in page order.
- `partials/platforms.html`: a "Show platforms" form (a checkbox per family that has something to show, GET, works without JavaScript) sits under the section heading when more than one family is present. Families not chosen are **omitted**, with one line listing them ("Hidden by your choice: ...") and a "Show all platforms" link. Collapsing by omission, not by `<details>`, avoids rendering every family twice. Vendor text sections (Microsoft, Red Hat) follow their family.
- `cve.html`: the HTMX request and the "Load without waiting" link carry the choice; a filtered page is `noindex,follow` so the sitemap's canonical CVE pages stay the only indexed form. No new browser storage; no data or JSON API change.
- `app.css`: `.platform-filter` (wraps on phones; 44 px tall touch rows).
- Tests (`tests/test_web_cve.py`, 9): families shown and hidden, vendor text follows family, repeated parameter and form state, unfiltered page, five invalid values on both routes, progressive load and no-JavaScript link keep the choice, `noindex` only when filtered.
- **Browser-verified (Playwright, local copy):** real form submit at 1280 px (Windows and Red Hat shown, five hidden and listed, boxes stay ticked) and at 375 px (no horizontal scroll, form wraps). Not verified: screen reader announcement of the form.


---

### TASK-037: Trending CVEs panel

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** A panel on `/exploited` lists CVEs cited by two or more distinct news sources in the last 7 days, ignoring roundup items that cite more than three CVEs (D-09), with their KEV flag and EPSS.

**Motivation:** It surfaces what is being discussed before it reaches KEV.

**Impact:** a query in `storage/datasets.py` or the news store, `exploited.html`, tests. An additive index migration only if `news_item_cve(cve_id)` is not indexed.

**Dependencies:** TASK-015, TASK-024.

**Risks:** Query cost on the Pi. Mitigation: check the index first; the window is 7 days.

**Acceptance Criteria:**
- [x] The two-source threshold, the roundup exclusion and the 7-day window are each tested.
- [x] KEV and EPSS cues show; the panel has an honest empty state.
- [x] Browser check; full suite, ruff, mypy pass.

**Implementation Notes:**
- `Datasets.trending_cves()` (`storage/datasets.py`): recent `news_item` rows (7 days, `ix_news_item_published_at`), joined to `news_item_cve` on its `(item_id, cve_id)` key, a per-item CVE count subquery (items citing more than `MAX_CVES_FOR_GROUPING` = 3 are roundups and ignored, D-09), `HAVING count(distinct source) >= 2`, left joins to `kev` and `epss_latest`. Ordered by source count, then KEV, then EPSS. Top 10, plus a second small query for the source names. **No new index and no migration:** the `news_item_cve` primary key already serves the join. Measured on the local copy (real synced news): 14 ms.
- **Interpretation to confirm (Design-v3 draft DC3-11):** the "Vendor" category (the MSRC per-CVE feed, about 6,000 items) is **not counted** as a source. It lists every Microsoft CVE, so counting it would make any Patch Tuesday CVE with one news story look trending. If vendor advisory feeds are added later (DC3-22) they would need the same decision.
- `/exploited` gains a "Trending in the news" panel between the KEV tables and EPSS movers: CVE, source count, source names, "In KEV" tag or "Not in KEV", EPSS (two decimals, matching the KEV table), in a keyboard-reachable scroll region; honest empty state. The KEV filters do not apply to it (the filter note still says "both KEV tables").
- Tests (`tests/test_web_exploited.py`, 6): two-source threshold (a repeat from one source does not count), roundup exclusion, the 7-day window, vendor feed not counted, three-CVE stories do count, KEV flag, EPSS and ordering, empty state, unaffected by KEV filters.
- **Browser-verified (Playwright, local copy):** five real trending CVEs at 1280 px; at 375 px the page has no horizontal scroll and the table scrolls inside its focusable region. Not verified: screen reader output of the table.

**Change after completion (owner decision 2026-12-17, for Design-v4 as DC4-03):** the `/exploited` vendor, ransomware and due filters now also narrow "Trending in the news" and "EPSS movers" to matching KEV CVEs (only KEV entries have a vendor, ransomware flag or due date, so other CVEs drop out while a filter is on); an empty result says "None match the filters." The `since` filter keeps the fixed 7 day windows. Reason: a vendor filter that matched nothing still showed unrelated trending CVEs. Code: `Datasets.trending_cves` and `epss_movers` take the same filter arguments as `kev_since` (`_kev_only`); `routes_exploited.py` passes them; `exploited.html` wording. Tests: `test_kev_filters_narrow_trending_to_matching_kev_cves` and `..._epss_movers_...` replace `test_trending_is_unaffected_by_kev_filters`. Browser: the reported URL (`?vendor=mearki&due=&since=`) shows "None match the filters." in both panels, no overflow, console clean.

---

### TASK-038: Weekly summary page

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Low |

**Description:** A new `/weekly` HTML page (renamed from `/briefing`, which clashed with the home page's "Briefing" label; owner decision 2026-12-16) with print styling: KEV additions this week, ransomware and overdue counts, top vendors, EPSS movers, trending CVEs and the latest ACSC alerts. On screen and print only (no PDF or file export). A short in-memory cache keeps the Pi light.

**Motivation:** One page for managers to read or print.

**Impact:** a new route and `briefing.html`, `app.css` (print), `routes_seo.py` (`PAGES`), navigation, tests. The route is not in Design-v2 section 13.1; TASK-030 is the precedent for adding a page here.

**Dependencies:** TASK-034, TASK-035, TASK-037.

**Risks:** Close to the "report export" non-goal. Mitigation: HTML only, no generated file.

**Acceptance Criteria:**
- [x] Each block shows stored data only and has an honest empty state; no upstream call.
- [x] The print stylesheet is readable in both themes; browser check at desktop and 375 px.
- [x] Full suite, ruff, mypy pass.

**Implementation Notes:**
- **Owner decisions (2026-12-16):** the page is "Weekly summary" at `/weekly` (the home page stays "Briefing"), and an on-screen printable page with no file output is within the Design-v2 section 4.4 "report export" boundary.
- `routes_weekly.py` (new): `build()` reads stored data only: the last 7 days of KEV additions (`kev_since`), counts of known ransomware use, past the CISA date and due within 7 days (via `due_status`, in the display timezone, over **this week's additions**, which the page says), the top 5 vendors, `epss_movers` (10), `trending_cves`, and the newest 5 stories from the `acsc-alerts` feed. No upstream call. The result is cached in memory for 5 minutes (`CACHE_TTL_S`), per process.
- `weekly.html`: at-a-glance strip (reuses the TASK-029 `verdict` style), then Added to KEV (newest 25, with a link to `/exploited?since=` for the rest), Top vendors, Rising EPSS scores, Trending in the news and Latest ACSC alerts, each with an honest empty state and the stale-data notices used on `/exploited`.
- Wiring: nav link "Weekly" (the long label would not fit), `PAGES` in `routes_seo.py` (sitemap), page description. The page is indexable (no filter parameters).
- **Print stylesheet (`app.css`, `@media print`):** forces light colours whatever the chosen theme, hides the header, footer, nav and theme toggle, drops card backgrounds and shadows, keeps rows and cards from splitting across pages, and lets tables overflow-free. It applies to every page, not only this one.
- Also fixed: the shared KEV table showed "Vite Vite" when vendor equals product; it now matches the home page (shows it once).
- **Platform section corrections, found on live CVEs (CVE-2026-140097, CVE-2026-136858), done in this batch:** (1) a family whose sources all answered, with no release rows and no vendor text, now folds into one "No affected or fixed releases are recorded for: ..." line with a "Sources checked" list, instead of one empty card each (the filter offers only the families that still show; naming a folded family in `?platform=` still shows its card). (2) "has no entry for this CVE" is no longer said: it was wrong where the vendor holds something that is not a release row. Wording is now "records no affected or fixed releases", and where Red Hat or Microsoft published guidance it says so and points at the text below. (3) Source links to per-CVE pages that only exist when the vendor holds data (Amazon, SUSE, Photon, Ubuntu) are omitted when no rows came from them: they returned 404. (4) Fold copy tells the reader a vendor page can still mention a CVE without recording releases, and keeps the Alpine and Amazon "fixed versions only" notes.
- **Checked, not a throttling or backfill fault:** Debian, Alpine and Amazon are bulk mirrors synced daily into the local DB, so nothing is fetched or throttled per CVE. For both CVEs the mirrors and the upstream files hold no rows. What the vendor pages showed is not release data: Debian records "NOT-FOR-US: JetBrains" (CVE-2026-136858) and an intent-to-package bug (CVE-2026-140097); Alpine's page is an NVD version-range match, not a fix. Capturing those is a new data source, so it is logged as DC3-23 in the v3 draft, not built.
- Tests (`tests/test_web_weekly.py`, 9, plus the sitemap test): week window and counts, vendor ranking, movers, trending and ACSC, empty states, the 25-row cap and link, cache hit and expiry with no upstream call, navigation, print rules, vendor dedupe.
- **Browser-verified (Playwright, local copy with real synced data):** 1280 px (13 additions, counts, five sections, nav marks "Weekly" current), print emulation (white paper, no header or footer, full-page render clean) and 375 px (no horizontal scroll). **Not verified:** a physical printer or the browser's print preview pagination. **Known cost:** on a 375 px phone the extra nav link wraps to a second row, so the header grows from 171 to 211 px.

---



---

### TASK-039: Shared test clock fixture

| Field | Detail |
|---|---|
| Category | Technical Debt |
| Status | Complete |
| Priority | Medium |

**Description:** Replace the fixed "now" of 2026-12-12 in `test_distro.py`, `test_news.py`, `test_msrc.py`, `test_cve_connectors.py`, `test_linux_families.py`, `test_keyword.py` and `test_redhat.py` with one shared pytest fixture that supplies a controllable clock, so no test mixes a fixed date with the real clock (Design-v3 §15, DC3-32).

**Motivation:** `test_sources.py` failed CI from about 2026-12-14 for exactly this reason (DC3-20). New v3 tests (sync windows, staleness, weekly deltas) depend on time and need the fixture from the start.

**Impact:** Tests only. No product code change.

**Dependencies:** None. Done first so later tasks use it.

**Risks:** Masking a genuine real-clock dependency in product code. Mitigation: the fixture patches the application's clock seam only; any test that still needs the real clock says so explicitly.

**Acceptance Criteria:**
- [x] One shared fixture (in `conftest.py`) provides "now"; the seven files above use it.
- [x] No test file contains a hard-coded "now" date compared with a real-clock timestamp (checked by a grep in CI or a test).
- [x] Full suite, ruff and mypy pass.

**Implementation Notes (status updated 2026-12-17; built and committed 2026-12-16, commit `7edb7df`):** `tests/helpers.py` has `FIXED_NOW` (2026-12-12 UTC) and a `Clock` class; `tests/conftest.py` provides the `clock` fixture; the seven named test files use them. `tests/test_clock_hygiene.py` fails on `datetime(2026`, `2026-12-12` or `datetime.now(` in those files unless a `# real-clock:` marker is on the line or the line above (one such use remains in `test_keyword.py`, now removed with the live keyword tests). Full suite, ruff and mypy passed at the time.

---

### TASK-040: Local NVD mirror and `nvd_sync`

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | High |

**Description:** Build the local NVD mirror (Design-v3 §7.12, §8.6, §9; N3-01): migration creating `nvd_cve`, `nvd_fts` and `nvd_sync_state`; the `nvd_sync` scheduled job (resumable backfill by `startIndex`, then incremental `lastMod` windows of ≤ 120 days every `SECBRIEF_NVD_SYNC_HOURS`, backfill-start rule, 1-hour overlap, 3 retries at 30/60/120 s); the NVD reserve rule in the rate limiter (§7.2: sync leaves ≥ 2 slots without a key, ≥ 25 with); the heavy-job lock for bulk jobs (§7.7); the `nvd_sync` row on `/sources` and in `/api/v1/sources/status` with the `building` state (§7.14). The v2 keyword path keeps working during this task.

**Motivation:** Search must not depend on a live, rate-limited NVD call (DC3-13).

**Impact:** Migration 1 (§9.4), `connectors/nvd`, scheduler, rate limiter, `/sources`, config (`SECBRIEF_NVD_SYNC_HOURS`), README and Compose, `tests/test_docs.py`.

**Dependencies:** TASK-039.

**Risks:** Pi memory and SQLite write-lock contention during the backfill; NVD response variability. Mitigation: one transaction per page with pause; lock released between pages; 256 MiB ceiling measured on the Pi (P-06); page size reducible.

**Acceptance Criteria:**
- [x] Migration 1 is additive and reversible; no existing table altered.
- [x] Backfill resumes from `next_start_index` after a restart or failure (tested).
- [x] Incremental runs split any gap into windows of ≤ 120 days, oldest first; the first incremental window starts at `backfill_started_at − 1 h` (tested, including a gap > 120 days).
- [x] The sync never leaves fewer than 2 (no key) / 25 (key) NVD slots in a window; a lookup started during a backfill is never delayed by the sync (integration test).
- [x] No two heavy jobs run concurrently (integration test).
- [x] Rejected records are stored with `is_rejected = 1` and are not in `nvd_fts`.
- [x] Pages over 50 MB, or failing count or id validation, are refused and counted as failures.
- [x] `/sources` and `/api/v1/sources/status` show `nvd_sync` with state (`never` / `building` N of M / `ok` / `failing` / `stale` after 24 h), records held, mode, last success, attempt and error.
- [x] Live contract tests added: one NVD CVE list page (small `resultsPerPage`) and one `lastMod` window.
- [x] **Pi verification (P-06, P-07, P-08), recorded 2026-12-16 (see notes; peak memory accepted by the owner above the 256 MiB design ceiling, DC4-01; page times measured after the backfill only):** full backfill on a Pi 4 without a key; record duration, process `VmHWM`, database size, cached CVE page time and `/search` time during and after; peak ≤ 256 MiB and duration ≤ 60 minutes, or the shortfall and the chosen page size reported to the owner before TASK-041 starts.
- [x] README: new setting, the mirror, and first-start expectations. Full suite, ruff, mypy, Bandit pass.

**Implementation Notes:**
*Complete 2026-12-16: code verified locally and on a Raspberry Pi 4. Pi results below; one accepted deviation (peak memory above the 256 MiB design ceiling, DC4-01).*
- **Built:** migration `0009_nvd_mirror` (`nvd_cve`, `nvd_fts` external-content FTS5, `nvd_sync_state` single row; downgrade drops only these); `connectors/nvd_list.py` (page parser and `NvdListConnector`, 50 MB cap via `get_limited`); `storage/nvd_mirror.py` (one transaction per page, FTS5 `'delete'` of the old values before a replace, skipped for a row that was rejected because it is not in the index); `services/nvd_sync.py` (backfill, incremental windows, retries at 30/60/120 s, waits for a request slot instead of failing); `Budget.try_acquire(reserve)` / `retry_after(reserve)` and `UpstreamClient(reserve=)`; a second NVD client sharing the lookup budget with reserve 2 (no key) or 25 (key); `Scheduler.heavy_lock` and `Job.heavy`; `SECBRIEF_NVD_SYNC_HOURS` (1 to 24, default 6); the `nvd_sync` row on `/sources` and `/api/v1/sources/status` (additive `records_held`, `total_results`, `mode`); `.tag-building` style.
- **Heavy-job lock:** `epss_sync`, `debian_sync`, `alpine_sync` and `amazon_sync` are `heavy=True` and hold the lock for the whole run (dataset lock first, then heavy lock, so `epss_prune` is still serialised against `epss_sync`). `nvd_sync` is not `heavy` at job level: it takes the same lock itself around each page, so a bulk job waits at most one page (tested).
- **Deviations from the wording of the design, all inside its intent:**
  1. **Window length 119 days, not 120.** NVD rejects a range over 120 days and the boundary is not documented as inclusive or exclusive, so the sync stays one day inside it. Not confirmed against the live API.
  2. **Page validation uses the requested page size.** NVD's `resultsPerPage` field is the number of records in that response, so comparing against it proves nothing. The expected count is `min(requested, totalResults - startIndex)`.
  3. **Health state during a backfill:** `building` normally, but `failing` if the latest run failed (otherwise a backfill that never progresses would read as healthy). `building` does not count towards "needs attention".
  4. **Backfill and incremental are separate runs.** The run that finishes the backfill ends there; the first incremental run follows at the next interval (or start-up), and covers the crawl period through the backfill-start rule.
  5. **A failed backfill run resumes at the next scheduled run (up to `SECBRIEF_NVD_SYNC_HOURS`) or at start-up**, as the design says. Within one run a page gets three retries. If a faster resume is wanted that is a design change.
  6. Revision numbers: this is `0009`. TASK-041's keyword-table drop ("migration 3") will be `0010` and TASK-043's CNA table ("migration 2") `0011`, because Alembic is linear and the sequence runs 041 before 043.
  7. `/about` wording about the local copy is left to TASK-041, because search does not use the mirror until then. README states that plainly.
- **Outside this task, at the owner's direction (2026-12-16):** the Debian tracker download timeout is raised from 10 s to 120 s (`DEBIAN_TIMEOUT_S`, response wait and each read) after prod showed `debian-tracker: timed out after 10.0s`. **If Debian still fails, the agreed fallback is the tracker's own source data (`data/CVE/list` in the Salsa security-tracker repository); that changes the fetch and parse approach and needs Design-v4 first.** Prod also showed `alpine_sync` failing with `database is locked`; the heavy-job lock addresses overlapping bulk writers, but this is unconfirmed until it runs in prod.
- **Tests:** `tests/test_nvd_mirror.py` (30): reserve budget, parser (metric choice, rejected, no English description, malformed pages, short last page, oversized page), store and FTS integrity (including `integrity-check`), backfill, resume after failure, retry schedule, incremental windows including a 300-day gap, failed window keeps progress, reserve never breached and lookups not delayed, heavy jobs never overlap, a bulk job waits at most one page, `register_jobs`, migration down, setting range, health states and the JSON fields. Also: `tests/test_distro.py` (Debian timeout), `tests/test_docs.py` (new setting), `tests/test_storage.py` (table set, head `0009`), `tests/test_keyword.py` (the 0008 downgrade test now steps down from 0009 first). Live contract tests added in `tests/contract/test_nvd_list_live.py` (one list page, one `lastMod` window): **collected but not run** (they call the real NVD API and run in the weekly `contract.yml`).
- **Results:** full suite, ruff, ruff format, mypy strict and Bandit pass: 910 passed, 36 contract tests deselected (2026-12-16). Browser-verified (Playwright, local copy with a scratch database and the scheduler off, so no live NVD call): the `nvd_sync` row on `/sources` in `never`, `building` and `ok` at 1280 px and 375 px, light and dark. `failing` and `stale` are covered by tests only.
- **Docs:** README updated: the setting, a "The local NVD copy" section (about 40 minutes without a key, resumable, visible on Sources, not yet searched until TASK-041), first-start, disk (2 GB), memory (not yet measured on a Pi), data freshness and API-key notes. Compose passes `SECBRIEF_NVD_SYNC_HOURS`.
- **Not verified:** any call to the real NVD API (page shape, the 119-day window, real page sizes and timings); memory and duration on the Pi; disk size of the mirror (the 0.4 to 0.6 GB in the README is the design's estimate).
- **Open (owner):** run the Pi verification: full no-key backfill on a Pi 4, record duration, process `VmHWM`, database size, cached CVE page time and `/search` time during and after. Peak must be at most 256 MiB and duration at most 60 minutes. If not, reduce `PAGE_SIZE` in `connectors/nvd_list.py` (1,000, then 500) and report before TASK-041 starts. Record the outcome here, set P-06 to P-08 resolved, and mark this task Complete.

**Pi verification results (owner, Raspberry Pi 4, no API key, image `:edge`, 2026-12-16):**
- **Backfill duration (P-06/P-08):** started 13:10:32 UTC, finished by 13:49 UTC (database last written 13:49): about **39 minutes**, target at most 60. Final state `incremental`, 448,021 of 448,021 records, no error.
- **Peak memory (P-06):** process `VmHWM` **315,676 kB (308 MiB)** at the end, and unchanged after the last 48,000 records. This **exceeds the 256 MiB design ceiling**. Owner decision: keep 2,000 records per page and accept any peak up to the 512 MB overall budget (recorded as DC4-01 in `Docs/Pending-Design-Changes-v4.md`). The peak includes the other jobs in the same process (Debian peaked at 202 MB earlier), so it is not NVD pages alone.
- **Database size (P-08):** `secbrief.db` **559,632,384 bytes (534 MiB)** in total after the backfill. README figures updated from estimates to this measurement.
- **Page timings (P-07), measured on the LAN address after the backfill:** cached `/cve/CVE-2021-44228` **0.078 to 0.107 s** (three runs, all HTTP 200; target at most 0.5 s). `/search?q=apache` 0.18 to 0.27 s (old path, page shell only: the NVD section loads separately; re-measure after TASK-041). Earlier readings over the public URL (2.67 s and 0.87 s) went through Cloudflare and the home link and are not a test of the target. **Not measured: page times while the backfill was still running.**
- **Memory after the backfill:** `VmRSS` 285,272 kB (279 MiB) against the 315,676 kB high-water mark, so the process keeps most of the memory it used (Python frees to its allocator, not always to the system). A restart resets both. If steady-state memory stays near 280 MiB after a restart and a quiet day, look at the allocator (`MALLOC_ARENA_MAX`, `MALLOC_TRIM_THRESHOLD_`) before release. `docker stats` shows `0B / 0B` on this Pi because memory cgroup accounting is off, so no container memory limit is enforced.
- The `/search` figure is the old path (still the live NVD keyword section) until TASK-041.
- **Alpine lock error (owner, 2026-12-17):** the `database is locked` error has not returned since the heavy-job lock was deployed, so that fix is confirmed.

---

### TASK-041: Search switch-over and retirement of the live keyword path

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | High |

**Description:** Point all keyword and product search at the mirror and remove the live path (Design-v3 §7.9, §7.10, §7.14, §13; N3-02, N3-06, N3-09). `/search` renders its groups in one response (Stored CVEs, News, All CVEs (NVD index); the KEV group is added by TASK-042); NVD index group: newest first, contains 100, shows 10, total stated, rejected excluded, de-duplicated against Stored CVEs, disclosure text, "Search index last updated", "Index still building (N of M)" with partial results, stale notice after 24 h. `/api/v1/keyword` and `/api/v1/keyword/summary` read the mirror with the shapes in §13.2 and the shared `index` object. Watchlist: no per-keyword refresh calls; building rule; one-time silent re-baseline with `index_baseline_at`; stale notice on the keyword section. Remove `/search/section/nvd`, the keyword cache and its tables (migration 3), `keyword_prune`, the keyword sub-budget, back-off and per-IP keyword counting; retire `SECBRIEF_KEYWORD_CACHE_TTL_HOURS` and `SECBRIEF_KEYWORD_QUERIES_PER_HOUR` (ignored with one start-up warning each; README "Retired settings").

**Motivation:** Removes the "busy" state and the quota attack surface (DC3-13, DC3-15, DC3-30).

**Impact:** Search service, `/search` template, keyword API, rate limiter, scheduler, watchlist JS (Node tests), config, README, Compose, `tests/test_docs.py`, migration 3. Supersedes the NVD-calling parts of TASK-022.

**Dependencies:** TASK-040 (including its Pi verification).

**Risks:** Watched keywords flood with "new" ids at switch-over; partial index read as complete. Mitigation: re-baseline rule; building rule and visible N of M.

**Acceptance Criteria:**
- [x] No search, keyword or watchlist path makes an upstream call (test asserts no NVD request).
- [x] Group counts, ordering, de-duplication, rejected exclusion and disclosure as Design-v3 FR-06 and §7.10.
- [x] Building, ok and stale states render as FR-19 on `/search`, the watchlist and JSON responses (tested with a partly built and a stale index).
- [x] Watchlist: building suspends highlighting; first complete read re-baselines silently; v2 files without `index_baseline_at` import (Node tests).
- [x] Migration 3 drops the keyword tables; downgrade recreates them empty (tested).
- [x] `/search/section/nvd` returns 404; retired settings log one warning each and are absent from Compose; `tests/test_docs.py` covers the retired list.
- [x] Search server time ≤ 500 ms on the Pi with a complete index (recorded; steady state 0.2 to 0.45 s; the first search of a never-searched word takes 0.5 to 1.4 s, accepted by the owner 2026-12-17).
- [x] Browser check at desktop and 375 px, both themes. Full suite, ruff, mypy, Bandit pass.

*Complete 2026-12-17: built, committed, deployed and verified on the Pi. One accepted deviation: the first search of a never-searched word can exceed 500 ms (cold database pages on the HDD).*

**Implementation Notes (2026-12-17):**
- **Built:** `services/nvd_search.py` (new): `index_status` (the one never / building / ok / failing / stale rule, now also used by `/sources`), `index_info` (the shared `index` object), `api_status`, `search_nvd` (FTS5 `MATCH` on `nvd_fts` joined to `nvd_cve`, newest first, total, excluded ids, rejected never indexed), `keyword_ids`. `/search` renders the new "All CVEs (NVD index)" group in the page (newest 100, first 10 shown, disclosure, last-updated line, building and stale notices, de-duplicated against Stored CVEs). `/api/v1/keyword` and `/api/v1/keyword/summary` read the index with the Design-v3 §13.2 shapes. Watchlist: `indexReady`, building rule, one-time silent re-baseline via `index_baseline_at`; per-visit refresh calls and `staleKeywords` removed. Migration `0010_retire_keyword_cache`. `/about` states the local NVD copy (Appendix A). README: retired-settings paragraph, keyword rows removed, search wording.
- **Retired:** `/search/section/nvd` (404), `?wait=1`, the keyword service, store, NVD keyword connector, `keyword_prune`, the keyword sub-budget, back-off and per-IP keyword limit, `SECBRIEF_KEYWORD_CACHE_TTL_HOURS` and `SECBRIEF_KEYWORD_QUERIES_PER_HOUR` (ignored; one start-up warning each; absent from Compose). The retired source files and four recorded keyword fixtures are deleted by the owner (`git rm`, listed in the session): they are unreferenced.
- **Deviations and choices:**
  1. The keyword API keeps the unreleased v2 keys `results`, `problem` (always null) and `source_url` beside the Design-v3 fields (Design-v3 §16.4: no field removed). Say if they should be dropped.
  2. Summary `cached` is true once the index holds any record; `retrieved_at` carries the index's last success time.
  3. A summary for 20 keywords runs 20 index queries. Measured on a synthetic 448,000-row table on x86: 0.2 ms for a rare word, 50 to 75 ms for a word in a third of the rows. A Pi 4 is several times slower, so a worst-case summary of broad words could take seconds; the 500 ms target is for one `/search`.
  4. Watchlist status text still says "No changes since you last looked" while the index is building; the keyword table and the notice say why nothing is flagged.
- **Tests:** `tests/test_nvd_search.py` (26 new: search function, exclusion, rejected, index states, the page in ok, building, stale and ineligible cases, escaping, no upstream call, both endpoints, retired settings and their warning); `tests/test_keyword.py` cut to eligibility and migrations, plus a 0010 up and down test; `tests/test_docs.py` (retired list); `tests/test_sources.py` (About statement); `tests/test_storage.py` (head 0010); Node: 45 tests including the building rule, silent re-baseline and import of v2 files without `index_baseline_at`. The mock NVD keyword handler and its fixtures were removed from `tests/helpers.py`.
- **Results (final, after the retired files were deleted and the 120 s timeout change, 2026-12-17):** full suite **900 passed**, 35 contract tests deselected (one fewer: the keyword contract test was deleted); ruff, ruff format, mypy (125 files) clean; Bandit 0 issues; Node 45 passed.
- **Browser (Playwright, scratch instances on a seeded mirror, scheduler off):** `/search` in ok, building and stale states; light and dark at 1280 px; 375 px no overflow; no inline scripts; markup in a description shown escaped; `/watchlist`: an old-style keyword re-baselined silently (24 matches, none flagged), then two removed ids flagged "2 new" with links, and a building index flagged nothing, left `seen_ids` untouched and showed "Search index still building (24 of 400,000 records)". Console clean after reloading scripts.
- **Also changed (owner request 2026-12-17, outside the task):** scheduled pulls now wait up to 120 s (`SCHEDULED_TIMEOUT_S` in `connectors/client.py`): KEV, EPSS bulk, lifecycle, Alpine, Amazon, Debian and `nvd_sync`. Every per-CVE lookup source (CVE.org, NVD, MSRC, Ubuntu, Red Hat, SUSE, Photon, EPSS fallback) now waits the same 14 s (`LOOKUP_TIMEOUT_S`; owner request 2026-12-17 after Ubuntu timed out at 10 s on most lookups), the most the 15 s uncached-lookup deadline allows; a longer wait needs that deadline (`UNCACHED_DEADLINE_S`, Design-v1 §4.2) changed, a design decision. News feeds keep 10 s because they are polled one after another. Test: `test_scheduled_pulls_wait_up_to_120_s_...` in `tests/test_distro.py`. **Pi check (owner, 2026-12-17, new image):** a forced Debian run (run 265) got its HTTP 200 about 13 s after starting, which the old 10 s limit would have refused (runs on 15 December timed out at 10.0 s), and finished `ok` in 3 min 53 s with 27 rows changed.
- **Found on the way (deploy risk):** scripts and styles have no version in their URL, so a returning visitor's browser can keep an old `watchlist-core.js` while loading the new `watchlist.js`; the module then fails ("does not provide an export named"). The same cause as the stale CSS on the public site. A content hash on static URLs would fix both; not done, needs owner approval.
- **Pi search timing (owner, 2026-12-17, LAN address, real 448,021-record index, database on an HDD volume):** `/search?q=apache` 3.45 s, 0.35 s, 0.30 s; `/search?q=windows` (broad) 4.06 s, 0.44 s, 0.44 s. Warm runs meet the 500 ms target; the first request of each word did not (3.4 to 4.1 s), probably cold database pages on the HDD, not yet confirmed. Two untouched words afterwards: `openssl` 1.37 s then 0.21 s; `chromium` 0.52 s then 0.33 s. So the 3 to 4 s was mostly the first request after the restart; a never-searched word costs about 0.5 to 1.4 s the first time (cold database pages on the HDD) and 0.2 to 0.45 s after. Steady state meets 500 ms; a first search for a new word can exceed it. The owner accepted this on 2026-12-17.
- **Pi:** the new image ran migration 0010 and search is live; Alpine's `database is locked` error has not returned since the heavy-job lock (owner, 2026-12-17).

---

### TASK-042: Known exploited (KEV) group in search

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** Add the "Known exploited (KEV)" group to `/search` (Design-v3 FR-06, §7.10; N3-03): case-insensitive contains on vendor, product, vulnerability name and notes, all words of an alternative matching within the row, `%`/`_` literal, contains 25, shows 5, newest additions first, with vendor, product and due chip; collapsible group treatment as R3-04.

**Motivation:** KEV (~1,800 rows) is always loaded but was never searched (DC3-14).

**Impact:** Search service and template; `/api/v1/search` group (TASK-046 exposes it).

**Dependencies:** TASK-041.

**Bundle:** B (search groups), step 1 of 3. See Section 4, "Bundles for the Design-v3 remainder".

**Risks:** None significant.

**Acceptance Criteria:**
- [x] Matching rules, limits and ordering as §7.10, including literal `%` and `_` (tested).
- [x] Group works without JavaScript and survives the open/closed rule.
- [x] Full suite, ruff, mypy pass.

*Complete 2026-12-17 (Bundle B), pending the owner's commit.*

**Implementation Notes (2026-12-17):**
- **Built:** `Datasets.search_kev` (`storage/datasets.py`): per alternative every word must be contained (case-insensitive, `autoescape=True` so `%` and `_` are literal) in `vendor + product + name + notes`; alternatives ORed; newest `date_added` first; contains 25, total counted. `/search` has the "Known exploited (KEV)" group between Stored CVEs and News (FR-06 order): CVE link, due chip, vendor, product, name, date added; 5 shown and "Show N more"; a "Known exploited" jump link; a flat empty state. Plain `<details>`, so it works without JavaScript.
- **Gap found and decided by the owner (2026-12-17):** Design-v3 FR-06 and §7.10 match on the vulnerability name, but the `kev` table never stored it. Added a nullable `kev.name` column (migration `0011_kev_name`, additive, downgrade drops it), filled from CISA `vulnerabilityName` by `parse_kev` and updated by the next sync that downloads the catalogue. Recorded as **DC4-05** in `Docs/Pending-Design-Changes-v4.md`. The first sync after deploy reports about 1,800 rows changed once.
- **Tests:** KEV matching on vendor, product, name and notes; every word within one row; literal `_`; 25 held and 5 shown, newest first; group order and jump link; empty state; migration 0011 up and down (rows kept); `name` filled by `parse_kev` and re-filled by `upsert_kev`.
- **Browser (Playwright, scratch copy on a real KEV download, all 1,850 rows named):** `log4j` shows 2 KEV rows with names, due chips and highlighting at 1280 px dark; `screenconnect` shows 4.

---

### TASK-043: CNA affected products and CVE summary wording

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** Parse the CNA container's `affected[]` from the CVE.org record into `cve_cna_affected` (migration 2, which also adds `lifecycle.extended_end` for TASK-049) and show it on the CVE page as "Affected products (from the CNA)" with source line, readable version ranges, raw `versionType`, the ≤ 500-row cap note and the fallback "The CNA did not list affected products." Add `cna_affected[]` and `cna_affected_truncated` to `/api/v1/cve/{id}`. Update the verdict strip: "No OS packages recorded" linked to the platforms section when there are no OS rows, and an affected-products count linked to its section (Design-v3 FR-02, FR-17, §7.3, §9; N3-04, N3-08). ADP containers are not read.

**Motivation:** Application-level CVEs (Vite, TeamCity) show nothing affected today; "Platforms: None listed" reads as safe (DC3-24, DC3-28).

**Impact:** CVE.org connector, storage, CVE page template and verdict strip, JSON API, copy (§4.5).

**Dependencies:** TASK-041 (migration order).

**Bundle:** C (CVE page data), step 1 of 2 (its migration adds the column TASK-049 fills). See Section 4, "Bundles for the Design-v3 remainder".

**Risks:** CNAs fill fields unevenly. Mitigation: show as stated; fallback text; fixtures from several CNAs.

**Acceptance Criteria:**
- [x] Rows replaced per CVE in the record's transaction; package-name form, missing `versions[]`, `lessThan`, `lessThanOrEqual` and > 500 entries handled (fixtures from at least five different CNAs, including CVE-2026-140097 and CVE-2026-136858).
- [x] Section heading, attribution and "not remediation advice" wording per §4.5.
- [x] Verdict strip wording per N3-08.
- [x] JSON fields additive; existing fields unchanged.
- [x] Browser check at desktop and 375 px. Full suite, ruff, mypy pass.

*Complete 2026-12-17 (Bundle C): built and tested, pending the owner's commit.*

**Implementation Notes (2026-12-17):**
- **Built:** migration `0012_cna_affected` (table `cve_cna_affected` as Design-v3 §9 with indexes on `(cve_id)` and `(lower(vendor), lower(product))`; `cve.cna_affected_truncated`; `lifecycle.extended_end` for TASK-049). `connectors/cveorg.py` `parse_affected` (CNA container only, never ADP; one row per `versions[]` element or one row with the default status; text trimmed, control characters removed, capped at 200 characters; `collectionURL` kept only if https; stops at 500 rows and flags it), `CnaAffected` in `connectors/records.py`. `LookupService._store_canonical` replaces the rows in the record's transaction; `CveView.cna_affected`, `cna_affected_truncated` and `cna_products`. CVE page: new section 5 "Affected products (from the CNA)" (attribution and "not remediation advice" sentence, table with vendor, product or package plus https collection link, readable version range, raw `versionType`, status, 10 rows then "Show N more", truncation notice, fallback "The CNA did not list affected products.", source line); Weaknesses and References renumber to 6 and 7 with the jump list. Verdict strip: "No OS packages recorded" linked to the platforms section replaces "None listed"; new "Affected products" cell (distinct vendor and product pairs, "+" when truncated, "Not listed by the CNA" when empty). `/api/v1/cve/{id}` gains `cna_affected[]` and `cna_affected_truncated`; no existing field changed.
- **Gaps and choices:** DC4-07 (the `cve.cna_affected_truncated` column; owner choice) and DC4-08 (rendering details) in `Docs/Pending-Design-Changes-v4.md`. `reflect_tables` now ignores SQLAlchemy's "unsupported reflection of expression-based index" warning (the `lower()` index).
- **Known limit (design, §7.3):** no bulk back-fill. A CVE cached before this release shows "The CNA did not list affected products." until its next CVE.org refresh (up to 24 h after it is next viewed).
- **Fixtures:** two real records added unmodified (`CVE-2026-140097` GitHub_M, `CVE-2026-136858` JetBrains), recorded 2026-12-17; six CNAs in all (apache, microsoft, redhat, sap, GitHub_M, JetBrains). The over-500 case uses a generated record (no real one recorded).
- **Tests:** `tests/test_cna_affected.py` (26: real-record parsing for six CNAs, ADP ignored, cap at exactly 500 and over, row-versus-entry counting, cleaning and https rule, malformed input, replace-not-append, flag set and cleared, cascade delete, page wording, ranges, show-more, fallback, truncation, strip, numbering and jump list, hostile text and a tampered `javascript:` URL, JSON shape); migration 0012 up and down in `tests/test_storage.py`.
- **Browser (Playwright, scratch copy, live CVE.org fetches):** CVE-2026-136858 at 1280 px dark (section 5, strip "1 listed by the CNA", jump list 1 to 7, no overflow); CVE-2024-6387 at 375 px light (17 rows, package-name form with collection links, "Show 7 more" opens, no page overflow, table scrolls inside its own region).
- **Results (Bundle C, 2026-12-17):** full suite **988 passed**, 35 contract tests deselected (two tests needed updating for the new section and table: the section-order test in `test_web_cve.py` and the 0009 downgrade table set in `test_nvd_mirror.py`; both fixed and re-run with the other affected files); ruff, ruff format and mypy (131 files) clean; Bandit 0 issues.

---

### TASK-044: Product alias mechanism

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** Implement aliases (Design-v3 §7.13, §11.2; N3-05): `config/aliases.yaml` format (`version`, `groups` with `id`, `terms`, `source`, optional `note`, `/data`-only `disable`), safe loading, validation at start-up (invalid stops the app), size and count limits, the **merge** rule for `/data/aliases.yaml` by group `id`, single-group-per-term rule, expansion to ≤ 8 alternatives applied to all four search groups, the keyword API and watched keywords, and "Also searched: …" on the page and in JSON. Ship the file with the four Appendix B example groups only; the full set is TASK-045.

**Motivation:** Naming mismatches defeat any text match (DC3-25).

**Impact:** Config loader, search service, templates, keyword API, README section "Product aliases".

**Dependencies:** TASK-041, TASK-042.

**Bundle:** B (search groups), step 2 of 3. See Section 4, "Bundles for the Design-v3 remainder".

**Risks:** Over-broad expansion. Mitigation: term rules, cap of 8 alternatives, visible "Also searched".

**Acceptance Criteria:**
- [x] Validation, merge, replace-by-id, disable and conflict rules tested; invalid file stops start-up with a clear log line.
- [x] Expansion is whole-word, case-insensitive, capped at 8, query as typed first (tested).
- [x] "Also searched" shown on `/search` and in `/api/v1/keyword` (and `/api/v1/search` once TASK-046 lands).
- [x] README documents the format, merge rule and restart requirement. Full suite, ruff, mypy pass.

*Complete 2026-12-17 (Bundle B), pending the owner's commit.*

**Implementation Notes (2026-12-17):**
- **Built:** `secbrief/aliases.py` (loader, validation, merge, `expand_query`), shipped `config/aliases.yaml` (the four Appendix B groups, each `source` URL fetched and confirmed to mention both names), `fts_match` in `news/text.py` (alternatives become `("a" "b") OR ("c")`), `aliases` arguments on `search_cves`, `search_nvd`, `keyword_ids` and `NewsStore.list_items`, KEV search, `app.state.aliases` loaded in the lifespan (an invalid file stops start-up; checked: exit 3 with `aliases.yaml group #1: 'id' must be lower-case letters, digits and hyphens`). "Also searched: ..." on `/search`, `also_searched` in `/api/v1/keyword` and `/api/v1/search`. `/news?q=` expands too, so "See all N matching stories" agrees with the group count. README "Product aliases" section; "completely replace" wording corrected (aliases merge).
- **Choices the design leaves open (recorded as DC4-06):** the "single common English word" rule is a short built-in list (a `shortcut:` in the code; TASK-045's verification is the real backstop); one substitution per alternative, groups are never combined, the longest matching term of a group is replaced; a `disable` for an unknown id is ignored; editing `aliases.yaml` changes which CVEs a watched keyword matches, so the Watchlist can show them as new once.
- **Tests:** `tests/test_aliases.py` (25: every validation rule, all problems reported together, merge, replace, disable, term conflict, invalid file stops start-up, whole-word, case, longest term, cap 8, as-typed first); search tests for alias results in all groups, `/news`, and `/api/v1/keyword`.

---

### TASK-045: Alias data set

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Medium |

**Description:** Compile the shipped alias groups against Design-v3 Appendix B: every vendor in the CISA KEV catalogue at compile time, plus operating systems, hypervisors, firewalls and VPNs, switching/routing/wireless, storage/backup/hyperconverged, identity platforms, remote-access and IT-management tools, collaboration and email servers, web and application servers. Each group cites a public `source` URL and passes the verification rule (at least one term matches a CVE; expansion does not more than double any term's NVD index count without owner agreement).

**Motivation:** Owner request: known aliases pre-populated for all major platforms and hardware.

**Impact:** `config/aliases.yaml` only, plus a test that runs the verification rule against fixtures.

**Dependencies:** TASK-044; complete mirror for verification.

**Bundle:** D (data and documentation), step 1 of 2; needs the owner's review of the list. See Section 4, "Bundles for the Design-v3 remainder".

**Risks:** Inaccurate or speculative aliases. Mitigation: source URL per group; owner review before shipping.

**Acceptance Criteria:**
- [x] Every group meets one Appendix B criterion and carries a working `source` URL (checked at compile time).
- [x] Verification rule results recorded in Implementation Notes (groups failing it removed or listed for the owner).
- [x] **Owner has reviewed and approved the list** before it merges to `master`.

*Complete 2026-12-17 (Bundle D), pending the owner's commit.*

**Implementation Notes (2026-12-17):**
- **Owner approval (2026-12-17):** the owner reviewed the proposed list and review file and said "looks good". Taken as approval of all 122 groups as proposed: no groups struck, the more-than-doubling growth accepted for every flagged group, the weak-link groups kept, and `nutanix-ahv` (a design example that matches no CVE yet) kept.
- **How it was compiled:** six research agents (operating systems and hypervisors; firewalls and networking; storage, backup and identity; IT management, mail and web servers; two halves of the 310 KEV vendors) each fetched a public page per group and returned JSON. My scripts (kept outside the repo) then merged them (same id or shared term merged, loader-validated), fetched every source URL and required HTTP 200 and every term on a page of the group, then applied the Appendix B verification rule to a snapshot of the complete local NVD copy (448,754 records) and the KEV catalogue (1,850 rows).
- **Result:** 145 candidates (4 existing) merged to 127 groups; 1 dropped by the loader (`redhat-sso-keycloak`: source field not an https URL); 1 dropped at the source check (`mitel-mivoice-connect`: source returns 403 to an automated fetch and no other page shows both names); 4 held out because no term matches any CVE (`ping-pingds`, `entra-domain-services`, `datto-rmm`, `ivanti-standalone-sentry`). **122 groups proposed** in `config/aliases.yaml` (29 KB of the 256 KB limit).
- **KEV coverage:** all 310 vendors reviewed: 244 have no alias relationship (listed in the review file as "reviewed, none"), the rest are covered by a group or were skipped with a reason (for example a rename with no page showing both names).
- **Verification rule:** 121 of 122 groups match at least one CVE. `nutanix-ahv` (one of the design's four example groups) matches none in either source and is kept pending the owner's decision. **105 groups have at least one term whose NVD count more than doubles when the group is applied.** Median growth for a flagged term was 4.3 times; the largest additions are `apple-macos` (macos 5,608 to 9,238), `adobe-experience-manager` (aem 42 to 1,439), `oracle-solaris`, `apache-http-server` and `linux-kvm` (kernel-based virtual machine 2 to 774; "kvm" terms may also match KVM-switch CVEs). A rename always does this to the rarer name, so the owner is asked to agree to the growth as a class and to strike any group they do not want.
- **For the owner:** the full review file (every group with criterion, source, per-term counts and weak-link notes, plus the dropped, held-out and reviewed-none lists) is in the session scratchpad: `/tmp/claude-1000/s/609971579782/scratchpad/alias-work/REVIEW.md`. Weak links flagged there include spelling variants rather than renames (`nextjs`, `vite`, `argo-cd`), sources that are only Wikipedia or a mirror, vendor-wide groups (`bomgar-beyondtrust`, `fortra-helpsystems`, `delinea-thycotic`) and short terms (`ftd`, `fmc`, `dsm`, `aem`, `rdp`).
- **Also changed:** file size limit 64 KB to 256 KB (DC4-09); `tests/test_alias_data.py` (`verify_group` is the Appendix B rule, also used by the compile script, plus checks on the shipped file); README wording.
- **Not covered:** the research agents' reading of pages is checked by my text search for the terms, not for whether the relationship is current; the rule is checked on this machine's copy of the NVD data, not the Pi's. A larger alias set can make a returning visitor's Watchlist show extra CVEs as new once (DC4-06).
- **Results:** ruff, ruff format, mypy (132 files) and Bandit clean. Full suite: 989 passed, 6 failed (35 contract tests deselected). One was mine (the old test that the shipped file held exactly the four examples; now checks they are present). The other five (`test_web_exploited` x4, `test_web_news` x1) failed because the run started at 23:57 UTC and crossed UTC midnight, so tests that compare a fixed clock with the real date broke; both files pass in full (101 passed) when re-run. Not a Bundle D change, but a real flake whenever the suite runs across UTC midnight.
- **CodeQL alert #7** (`tests/test_cna_affected.py`, incomplete URL substring check on the text "CVE.org"): a false positive in a test, fixed anyway by parsing the link and comparing its host (`www.cve.org`).
- **Browser:** after restarting the scratch copy, "netscaler" (also searches netscaler adc, citrix adc; 185 NVD results) at 1280 px and "freenas" (also searches truenas core) at 375 px with no horizontal overflow; console clean.

---

### TASK-046: Search match highlighting and `/api/v1/search`

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Low |

**Description:** Escape-then-mark highlighting of matched terms (after alias expansion) in all search groups (Design-v3 §7.1, §10; N3-14), `<mark>` colours meeting AA in both themes, and the new read-only `GET /api/v1/search?q=` endpoint with the response in §13.2 (plain text, no markup, same limits as the page).

**Motivation:** Deferred from FR-06 (DC3-19).

**Impact:** Search rendering, CSS, JSON API, robots disallow already covers `/api/`.

**Dependencies:** TASK-042, TASK-044.

**Bundle:** B (search groups), step 3 of 3. See Section 4, "Bundles for the Design-v3 remainder".

**Risks:** Highlighting as an injection vector. Mitigation: operate on escaped text only; hostile-input tests.

**Acceptance Criteria:**
- [x] Hostile descriptions and queries (HTML, entities, partial tags) render escaped, with only `<mark>` added (tested).
- [x] Contrast tests cover `<mark>` in both themes.
- [x] `/api/v1/search` matches §13.2 and returns 400 over 200 characters; included in the ZAP run (TASK-020; run 2026-12-17, no alerts above Low).
- [x] Full suite, ruff, mypy pass.

*Built and tested 2026-12-17 (Bundle B), pending the owner's commit. Status was In progress until the `/api/v1/search` ZAP run, which TASK-020 did on 2026-12-17 (see its notes): Complete.*

**Implementation Notes (2026-12-17):**
- **Built:** `web/highlight.py`: the `highlight` Jinja filter escapes first, then one regex pass over the escaped text that skips whole entities (`&amp;`, `&#39;`) and wraps whole-word term matches in `<mark>`, so the only markup added is `<mark>`. Terms are every word of every alias alternative, longest first. Used for descriptions, vendor, product, name and news headlines and descriptions (`/news` is unchanged). `mark` CSS is `--text` on 30% `--orange` over `--card`, no padding (padding made "Log4j2" read as "Log4j 2"). `routes_search.py` now has one `gather()` shared by the page and the new `GET /api/v1/search?q=` (§13.2 shape, plain text, 400 for empty or over 200 characters; a query that is a CVE id is answered from Stored CVEs, else from the NVD copy by id).
- **Tests:** hostile description with `<script>`, `&amp;`, `&lt;`, `&#39;` and queries `amp`, `lt`, `t`, `b`, `x`, `q`: the shown text equals the escaped text once `<mark>` is removed, and nothing but `mark` is added; a direct check that no entity is split; contrast in both palettes (AA 4.5:1); API shape, plain text, 400 cases, ineligible keyword, alias terms, CVE id from stored and from the NVD copy.
- **Results (Bundle B, 2026-12-17):** full suite **951 passed**, 35 contract tests deselected (the one failure in the full run, a stale `name`-less KEV row helper in `tests/test_datasets.py`, was fixed and its file re-run); ruff, ruff format and mypy (129 files) clean; Bandit 0 issues.
- **Browser (Playwright):** 1280 px dark (`log4j`: group order, jump links, KEV chips, highlighting); 375 px light (`screenconnect`: no horizontal overflow, "Also searched" line, mark dark on tinted background); a query containing `<b>`, `&amp;` and quotes rendered as text with no `<b>` or `<script>` in the page and the keyword-rule note shown; `/api/v1/search?q=ahv` and `/api/v1/keyword?q=screenconnect` returned the expected JSON. Console clean apart from the `favicon.ico` 404 that already existed.

---

### TASK-047: CSP `form-action 'self'`

| Field | Detail |
|---|---|
| Category | Security |
| Status | Complete |
| Priority | Medium |

**Description:** Add `form-action 'self'` to the Content-Security-Policy (Design-v3 §10; N3-13) and update the header tests.

**Motivation:** ZAP and CodeQL medium finding; the CSP string is fixed by design (DC3-19). Owner deferred it from v1.0.0 under Design-v2 (TASK-020, 2026-12-13); Design-v3 now includes it.

**Impact:** Security header middleware, tests.

**Dependencies:** None.

**Bundle:** A (small and independent), step 1 of 4. See Section 4, "Bundles for the Design-v3 remainder".

**Risks:** A same-origin form breaking. Mitigation: every form is a same-origin GET; browser check of each form.

**Acceptance Criteria:**
- [x] Header equals the §10 string exactly (tested).
- [x] Header search, `/news`, `/exploited` and CVE platform forms work in a browser.
- [x] ZAP no longer reports the missing directive (recorded in TASK-020). *(2026-12-17: the baseline scan of seven targets raised no `form-action` warning and 0 FAIL.)*

**Implementation Notes (2026-12-17):**
- **Built:** `form-action 'self'` appended to the CSP in `src/secbrief/web/security.py`. The old header test compared the response with `SECURITY_HEADERS` itself, so `tests/test_web.py` now also asserts the literal Design-v3 §10 string.
- **Browser (Playwright, Chromium):** submitted the header search, `/news` filters, `/exploited` filters and the CVE platform filter (CVE-2021-44228): each navigated normally. The watchlist keyword form is handled by script and does not navigate. Console showed no errors or CSP violations for the whole session.
- **Open:** the last criterion (ZAP no longer reports the missing directive) is a TASK-020 scan and stays unticked here.

---

### TASK-048: Theme "System" option

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Low |

**Description:** Extend the theme control to Dark (default) → Light → System (Design-v3 §7.1, §9.5; N3-12). Stored values `dark`/`light`/`system`; absent or invalid = dark; System follows `prefers-color-scheme` and reacts to OS changes; accessible name states the current choice.

**Motivation:** Deferred from TASK-028 (DC3-19).

**Impact:** `static/theme.js`, header button, tests (Node and contrast).

**Dependencies:** None.

**Bundle:** A (small and independent), step 4 of 4 (header, with TASK-051). See Section 4, "Bundles for the Design-v3 remainder".

**Risks:** Flash of the wrong theme. Mitigation: script stays in `<head>` before first paint.

**Acceptance Criteria:**
- [x] Three states cycle and persist; invalid stored values fall back to dark (Node tests).
- [x] System follows an OS change without reload (browser check).
- [x] No inline script or style; contrast tests pass in both palettes.

**Implementation Notes (2026-12-17):**
- **Built:** `theme.js` (still one classic script in `<head>`, now in a closure so it adds no globals) resolves Dark, Light or System into `data-theme="dark|light"`; the CSS keeps its two palettes and the print and contrast tests needed no change. Button cycles Dark, Light, System; `aria-pressed` is gone, `aria-label` reads "Theme: Dark" and so on, and a visually hidden `role="status"` span is filled on click only. Three inline icons (moon, sun, half circle) are switched by `data-state`.
- **Tests:** new `tests/js/theme.test.mjs` (6 tests, run through the existing `*.test.mjs` glob) loads `theme.js` in `node:vm` with fake document, storage (including one that throws) and `matchMedia`; plus a CSS test that exactly two palettes exist and no `prefers-color-scheme` block.
- **Browser (Chromium):** cycle Dark, Light, System, Dark with the right label, icon, stored value and announcement text; System survived a reload and followed `emulateMedia` dark then light with no reload; no inline script or style.
- **Open:** the flash-of-wrong-theme risk is covered by keeping the script in `<head>`; I did not capture a first-paint trace. A browser that had cached the old `theme.js` showed a mismatched label until the file was reloaded, so visitors may need one reload after deploy.

---

### TASK-049: Extended-support lines in EOL notices

| Field | Detail |
|---|---|
| Category | Feature |
| Status | Complete |
| Priority | Low |

**Description:** Store endoflife.date's extended-support end date per release in `lifecycle.extended_end` (column from TASK-043's migration) and add the line "Extended security support (Ubuntu Pro (ESM) / SUSE LTSS) available to subscribers until <date>" to the EOL notice for Ubuntu and SLES (Design-v3 FR-04, §7.4; N3-15). EOL verdict unchanged; overrides never set the field. Resolve P-09 first.

**Motivation:** Supported customers saw only "end of life" (DC3-19; Design-v2 known limitation).

**Impact:** Lifecycle connector, storage, platform section template.

**Dependencies:** TASK-043.

**Bundle:** C (CVE page data), step 2 of 2. See Section 4, "Bundles for the Design-v3 remainder".

**Risks:** Field absent or shaped differently (P-09). Mitigation: confirm against live responses before fixtures; report a different shape to the owner.

**Acceptance Criteria:**
- [x] P-09 resolved and recorded in Implementation Notes.
- [x] Line shown only where a date exists; verdict, banner state and source link unchanged (tested).
- [x] Full suite, ruff, mypy pass.

*Complete 2026-12-17 (Bundle C): built and tested, pending the owner's commit.*

**Implementation Notes (2026-12-17):**
- **P-09 resolved (live check of `https://endoflife.date/api/v1/products/{slug}`, 2026-12-17):** the field is `eoesFrom` on each release (label "Expanded Security Maintenance" for Ubuntu, "Long Term Service Pack Support" for SLES). Ubuntu: 8 of 45 releases carry a date, the rest are `null` (22.04: 2032-04-21 with `eolFrom` 2027-06-01); SLES: all 26 carry a date (15.6: 2028-12-31 with `eolFrom` 2025-12-31). The date is always later than `eolFrom`. The recorded `ubuntu.json` and `sles.json` fixtures already hold the field, so no new fixture was needed. Debian and RHEL also publish it but have no programme line in v3.
- **Built:** `parse_product` stores `extended_end` (date or null); `LifecycleStore._COLS` includes it so the next daily sync fills existing rows; override rows never carry it. `EXTENDED_SUPPORT` in `services/platforms.py` maps Ubuntu to "Ubuntu Pro (ESM)" and SUSE Linux Enterprise Server to "SUSE LTSS". `platforms_for_cve` adds `extended_programme` only when the date exists, is today or later, the product is mapped and the row came from endoflife.date. The EOL notice for an affected platform adds "Extended security support (<programme>) available to subscribers until <date>."; the not-affected neutral line and supported releases get nothing. `is_eol`, the banner text and class and the lifecycle source link are unchanged (tested by removing the sentence and comparing).
- **Owner choice (2026-12-17):** a past `eoesFrom` shows no line (DC4-08). Seen in real data: Ubuntu 16.04 (2026-04-02).
- **Tests:** `parse_product` on real Ubuntu and SLES data and on non-date values; re-sync updates the column; programme only for a future or same-day date; unmapped product (Debian) and override rows get none; seven web tests including the same output through `?wait=1` and the HTMX section, and the JSON `platforms` gaining the two fields without changing old ones.
- **Browser (Playwright, scratch copy, real Ubuntu and SLES lifecycle data with two explicit dates):** Ubuntu 18.04 and SLES 15.4 show the exact line inside the End of life notice; Ubuntu 16.04 (date passed) shows none.
- **Results (Bundle C, 2026-12-17):** full suite **988 passed**, 35 contract tests deselected (two tests needed updating for the new section and table: the section-order test in `test_web_cve.py` and the 0009 downgrade table set in `test_nvd_mirror.py`; both fixed and re-run with the other affected files); ruff, ruff format and mypy (131 files) clean; Bandit 0 issues.

---

### TASK-050: Weekly summary — change against the previous week

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Low |

**Description:** Show KEV additions and known-ransomware counts beside the previous 7 days ("13 added, 9 the week before"); due and overdue counts carry no comparison; "No KEV data for the previous week" when KEV has never synced (Design-v3 FR-20, §8.7; N3-10). Stored data only; existing 5-minute cache.

**Motivation:** Week-on-week context (DC3-29).

**Impact:** `routes_weekly.py`, `weekly.html`, tests.

**Dependencies:** TASK-039.

**Bundle:** A (small and independent), step 2 of 4. See Section 4, "Bundles for the Design-v3 remainder".

**Risks:** None significant.

**Acceptance Criteria:**
- [x] Previous-week windows use the display time zone and are tested at week boundaries with the shared clock.
- [x] Empty-history wording shown when KEV is unsynced.
- [x] Print and 375 px checks still pass.

**Implementation Notes (2026-12-17):**
- **Owner decision (2026-12-17):** both windows are exactly 7 dates in the display time zone. This week is the 7 dates ending today; the week before is the 7 dates before that. The old window was `date_added >= today minus 7` on **UTC** dates, which covered 8 dates, so this week's count can drop by the oldest day, and the "All of them on the exploited page" link now starts at today minus 6.
- **Built:** `routes_weekly.build()` makes one `kev_since` call (limit 5,000, about 14 days of additions against a catalogue of about 1,800 rows) and splits it in Python. New `_now()` seam lets tests drive the clock. `weekly.html` adds a `<dd class="delta">` under "Added to KEV" and "Known ransomware use" ("9 the week before"); the past-date and due-soon tiles have none. If KEV has never synced the line reads "No KEV data for the previous week"; a synced KEV with an empty previous week reads "0 the week before".
- **Tests (3 new in `tests/test_web_weekly.py`, one updated):** day 0 and 6 in this week, 7 and 13 in the previous week, 14 in neither; `Australia/Sydney` display zone where the date has already rolled over; the two wordings. The cap test's `since` changed from today minus 7 to today minus 6.
- **Browser:** `/weekly` at 375 px and 1280 px showed the delta lines with real KEV data (32 added, 14 the week before; 1 ransomware, 3 before) and the unsynced wording; no horizontal overflow; print media hides the header and the delta text is dark on white.

---

### TASK-051: Phone header navigation

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Medium |

**Description:** Below 600 px, collapse the navigation into a native `<details>` menu whose summary reads "Menu — <current page>"; search box and theme control stay visible; current-page marker kept; at 600 px and wider the navigation renders as today (Design-v3 §7.1, §5.2; N3-11).

**Motivation:** The header wraps to 211 px at 375 px since the Weekly link was added (DC3-31).

**Impact:** `base.html`, `app.css`, tests.

**Dependencies:** None.

**Bundle:** A (small and independent), step 3 of 4 (header, with TASK-048). See Section 4, "Bundles for the Design-v3 remainder".

**Risks:** Screen-reader announcement of the menu. Mitigation: native elements; manual screen-reader check in TASK-020.

**Acceptance Criteria:**
- [x] At 375 px the header is ≤ 171 px tall in both themes (measured in a real browser).
- [x] Menu opens and closes by keyboard and without JavaScript; `aria-current="page"` preserved.
- [x] Desktop layout unchanged at 1280 px. No inline script or style.

**Implementation Notes (2026-12-17):** reviewed in plan mode by three design reviewers (UX, visual, accessibility) before building.
- **Built:** `base.html` wraps the existing `<nav aria-label="Main">` in `<details class="nav-menu">` with a `<summary>` reading "Menu: <page>" (plain "Menu" on pages not in the navigation, such as `/search`, CVE pages and errors). The link list is built once from a list, so the `aria-current` condition and the summary text share one rule. Below 600 px (`37.5rem`) row 1 is brand, menu, theme and row 2 is search; the open list is an absolute overlay under the header with 44 px items. From 600 px the summary is hidden and the links show, using `::details-content` inside `@supports`; a browser without it keeps a visible Menu button at every width. A global `details { margin-top }` rule had to be cancelled for `.nav-menu`.
- **Measured (Chromium):** header 122.6 px at 375 px and at 320 px (dark and light); 170.8 px at 600 px (same as the old layout in that band); 70.6 px at 1280 px. Enter opens the menu, Space closes it, focus stays on the summary, the open list does not change header height, `aria-current` stays on Weekly. At 320 px the label truncates with an ellipsis.
- **Deviations from Design-v3 §7.1 (for Design-v4):** the label uses a colon ("Menu: Weekly") not a dash (owner rule against em dashes). The built header has five links, not the seven §7.1 lists; the owner chose on 2026-12-17 to keep five (Sources and About stay in the footer).
- **Not verified:** the menu uses no script, but I did not run with JavaScript disabled. `::details-content` was checked in Chromium only. Whether screen readers announce the hidden summary at desktop width is for the TASK-020 manual pass; the fallback is two nav copies. At 320 px the search box is 6 px wider than the viewport; that rule was not changed here and I did not compare it with the old build.
- **Carried, not made worse:** DOM order is brand, menu, search, theme while phones show theme before search (an existing tab-order mismatch, now two swapped items instead of three).

---

### TASK-052: Backup and rebuild documentation

| Field | Detail |
|---|---|
| Category | Technical Debt |
| Status | Complete |
| Priority | Medium |

**Description:** Update the README with the Design-v3 §11.1 rule and procedures: what in `/data` is rebuildable and what is owner-authored (`feeds.yaml`, `lifecycle-overrides.yaml`, `aliases.yaml`); watchlist lives in the browser (use export); copy-the-volume backup; uid-10001 restore; rebuild by deleting `secbrief.db*`; expected rebuild time (P-08 figure from TASK-040). Also the rollback note in §16.5 (run the downgrade with the current image before deploying an older one).

**Motivation:** The mirror grows the volume and the design was silent (DC3-27).

**Impact:** README only.

**Dependencies:** TASK-040 (measured figures), TASK-044 (aliases file).

**Bundle:** D (data and documentation), step 2 of 2. See Section 4, "Bundles for the Design-v3 remainder".

**Risks:** Untested procedure. Mitigation: each procedure run once and recorded.

**Acceptance Criteria:**
- [x] Backup, restore, rebuild and rollback procedures documented and each tested once (recorded in Implementation Notes).
- [x] `tests/test_docs.py` still passes.

*Complete 2026-12-17 (Bundle D), pending the owner's commit.*

**Implementation Notes (2026-12-17):**
- **Built:** README "Backup and restore" rewritten as five subsections: What can be rebuilt (§11.1: every database table rebuildable; owner-authored are `feeds.yaml`, `lifecycle-overrides.yaml`, `aliases.yaml`; watchlist and theme in the browser), Back up (three routes), Restore, Rebuild from scratch, Rolling back to an older version (§16.5, with a revisions table 0009 to 0012). "Upgrading" no longer says migrations are one-way. `tests/test_docs.py` requires the new headings and the key terms.
- **Figures used:** rebuild about 40 minutes without an NVD key (39 minutes on the Pi 4, P-08 in TASK-040; my x86 scratch copy took about the same), plus about 5 minutes for the other datasets on a PC; database 534 MiB.
- **How each procedure was tested:** in an isolated Docker project (`sbtest`, its own volume, port 18080, image built from this tree), with the README commands as written; project, containers and volume were removed afterwards and no other volume or container on the machine was touched.
  - Back up, route 1 (online backup): copy out gave `secbrief.db` at revision 0012 holding the planted marker row; the config-file loop copied only `aliases.yaml` (the files that did not exist were skipped).
  - Back up, route 2 (stop and copy the volume): `secbrief.db` and `aliases.yaml` copied out.
  - Restore: `docker compose down -v`, then the documented restore command into the fresh volume as uid 10001, then `up -d`: `/healthz` 200, marker row present, `aliases.yaml` present, revision 0012, files owned by the app user. (`docker compose start` fails on a volume that was removed, so the README says `up -d`.) The restore was run on the route 2 folder; a route 1 folder has the same shape (`secbrief.db` plus config files) but was not separately restored.
  - Rebuild: stop, delete `secbrief.db*` with the documented one-off container, start: marker row gone, `aliases.yaml` kept, fresh database created, `/api/v1/keyword` reported `status: building` (index state `never` for the first two minutes, then the backfill starts). I did not wait for the full 40-minute download; that figure is the Pi measurement above.
  - Rollback: the older image (`ghcr.io/bbultitude/secbrief:edge`, head 0008) on the 0012 database exited with code 3 and `Can't locate revision identified by '0012'`; the documented downgrade run with the current image reached 0008 (NVD copy and CNA tables dropped); the older image then started and `/healthz` returned ok; the current image then started and migrated forward to 0012.
- **Not covered:** the arm64 build and a real Pi were not used (x86 Docker only); the restore of a route 1 folder; a rebuild run to completion.

---

### TASK-053: Retry a failed daily job sooner than its next slot

| Field | Detail |
|---|---|
| Category | Reliability |
| Status | Complete |
| Priority | Medium |

**Description:** Added by the owner 2026-12-16 (not part of Design-v3; to be carried into Design-v4). When a scheduled job whose interval is one day or longer fails, the scheduler retries it after 15 minutes, then 1 hour, then 3 hours, then waits for the normal interval. A retry is recorded as an ordinary `sync_run` row and takes the same dataset and heavy-job locks as any run. A success ends the streak. Jobs with a shorter interval (news poll, KEV, `nvd_sync`) are not retried this way: they already run again within hours, and `nvd_sync` has its own page retries (Design-v3 §7.12).

**Motivation:** Today a failed job waits out its whole interval, so one transient failure (for example a SQLite `database is locked` error or a slow upstream) leaves a daily data set a day older, and two in a row leave it two days older.

**Impact:** `src/secbrief/scheduler/runner.py` and `tests/test_scheduler.py`. No schema change, no new setting.

**Dependencies:** TASK-040 (heavy-job lock). Runs before TASK-041.

**Risks:** A permanently broken source is called three extra times a day. Mitigation: the streak is capped at three retries. The retry count is held in memory, so a restart resets it; start-up already runs any overdue job once.

**Acceptance Criteria:**
- [x] A failed job with an interval of one day or longer is retried after 15 minutes, 1 hour and 3 hours, then not again until its normal slot (tested with an injected clock and a fake sleep).
- [x] A success at any point resets the streak; a later failure starts again at 15 minutes.
- [x] Jobs with an interval under one day are never retried this way.
- [x] A retry takes the dataset lock and, for heavy jobs, the heavy-job lock, so it cannot overlap another run.
- [x] Each retry appears as its own `sync_run` row.
- [x] Full suite, ruff and mypy pass.

**Implementation Notes (2026-12-16):**
- **Built:** `Scheduler._scheduled(name, attempt)` is now what the clock runs. It calls `run()` (which now returns its status) and, on failure for a job with an interval of at least one day (`RETRY_MIN_INTERVAL`), queues a one-off `DateTrigger` job `"<name>:retry"` after `RETRY_DELAYS` (15 min, 1 h, 3 h) with the next attempt number. A success removes any pending retry. The attempt count is held in memory only.
- **Not changed:** the `sync_run` schema, the settings, and any job's own interval. A retry that succeeds does not move the normal slot, so the job may run again at its usual time.
- **Tests (4, `tests/test_scheduler.py`):** the 15 min, 1 h, 3 h schedule and the stop after three retries; a success clears the streak and the pending retry; jobs under one day are not retried; a retry shares the dataset and heavy-job locks. The schedule test uses a started scheduler on a 2099 clock because an un-started APScheduler ignores `replace_existing`.
- **Results:** 915 passed, 36 contract tests deselected, ruff, ruff format, mypy (126 files) clean; Bandit no issues.
- **Open:** first real evidence is a daily job failing on the Pi and its retry appearing on `/sources`. Not in Design-v3: carry into Design-v4.

### TASK-054: Ponytail audit fixes

| Field | Detail |
|---|---|
| Category | Reliability and Performance |
| Status | Complete |
| Priority | Medium |

**Description:** Added at the owner's request on 2026-12-17 (not part of Design-v3). The ponytail audit of the whole repository found three small code problems, fixed here with no schema change, no new setting and no change to Design-v3 behaviour: (1) `search_cves` re-read the whole database layout on every search; (2) the lookup service's back-off map `_attempts` was never pruned; (3) the CVE page read the whole stored record twice before deciding whether anything was due.

**Motivation:** (1) costs 84 ms per search on a developer machine, paid on every `/search` and `/api/v1/search` request, and the Pi is slower. (2) is a slow memory leak: each distinct CVE ID asked for adds an entry that is never removed. (3) is a second set of about eight queries per CVE page.

**Impact:** `src/secbrief/services/search.py`, `src/secbrief/services/lookup.py`, `src/secbrief/web/routes_cve.py`; one test each in `tests/test_search.py`, `tests/test_lookup.py` and `tests/test_web_cve.py`.

**Dependencies:** None.

**Risks:** The new `_load` reads the record before calling `due`; the rate-limit order (a miss is counted only when something is due) and the error mapping are unchanged. The back-off map keeps its name and type because three tests clear it directly.

**Acceptance Criteria:**
- [x] A search runs no schema-reflection statements (a statement-listener test fails on the old code and passes now); results are identical to the old query for exact-ID and free-text searches.
- [x] A lookup attempt older than the five-minute back-off is dropped when the next one is recorded; a newer one is kept.
- [x] A cached CVE page reads the stored record once (a call-counting test fails on the old code and passes now).
- [x] Full test suite, ruff, ruff format, mypy and Bandit pass.

**Implementation Notes (2026-12-17):**
- **search_cves:** the exact-ID lookup is now one plain SQL statement instead of a reflected table; the `select` and `reflect_tables` imports are gone. Timed against the scratch copy with the full NVD list (median of 30): old 81.5 ms, new 0.5 ms for "windows"; 86.0 and 1.1 ms for an ID; 83.6 and 0.5 ms for "meraki". Results were identical in all three. Not measured on the Pi: the 0.3 to 0.5 s warm search times there should drop by a similar amount, to be confirmed on the next Pi check.
- **LookupService:** `_note_attempt` drops entries older than `RETRY_AFTER` before adding the new one, used at both write sites. `# shortcut:` comment: it scans the whole map per insert, which holds only the last five minutes of attempts.
- **routes_cve `_load`:** reads the view once, passes it to `due`, and re-reads only after a refresh. `cve_api` shares it.
- **Not changed:** audit finding 1 (every visitor shares one rate limit behind the proxy) is a setting on the Pi, not code: add `SECBRIEF_CLIENT_IP_HEADER=CF-Connecting-IP` and `SECBRIEF_TRUSTED_PROXIES=<the address cloudflared connects from>` to the `docker run` (README "How client IPs are decided"). Audit finding 4 (NVD "stale" after a fixed 24 hours although the interval can be 24) is a design question, recorded as DC4-15; the owner chose to leave it for v1.0.0.
- **Pages checked on a real server (scheduler off, scratch copy):** `/search?q=meraki`, `/search?q=windows`, `/cve/CVE-2024-6387`, `/api/v1/cve/CVE-2024-6387` all 200 with the same content; an ID typed into search still redirects (303).
- **Results:** 999 passed, 35 contract tests deselected (12 min, not across UTC midnight); ruff, ruff format, mypy (132 files) clean; Bandit no issues. The three new tests were seen to fail on the old code first.

---

### TASK-055: Search: results first, plain labels

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Medium |

**Description:** Added at the owner's request on 2026-12-17 (not part of Design-v3; recorded as DC4-16). Groups with matches now come first, so the first screen shows results; empty groups have no box.

**Motivation:** The design audit of 2026-12-17 (real browser, 1280 px and 375 px) found pages that lead a person to a wrong conclusion. The plan was checked by three independent reviewers (UX and content, visual and interaction, accessibility and feasibility) before it was built.

**Impact:** `src/secbrief/web/templates/search.html`, `src/secbrief/services/nvd_search.py` (`in_kev` on each NVD row), `static/app.css`; `tests/test_search.py`, `tests/test_nvd_search.py`.

**Dependencies:** None.

**Risks:** Rendering changes only; no schema change, no new setting, and no JSON API field changes.

**Acceptance Criteria:**
- [x] Order of groups with matches: Known exploited, Full CVE records, News, then the NVD CVE list; groups with no match are named in one line and have no heading or box.
- [x] A text that matches nothing, with a complete and fresh NVD index, shows a next-step block; while the index is building or stale only the existing notice shows.
- [x] Jump chips follow the page order, link only to groups with results, and are omitted when fewer than two would link.
- [x] NVD rows show a severity badge and a "Known exploited" tag; `/api/v1/search` is unchanged.
- [x] Real-browser check at 1366 px and 375 px, light and dark; no horizontal scroll.

**Implementation Notes (2026-12-17):**
- Owner choices: the stored-CVE group is "Full CVE records"; exploited first.
- Labels: "Known exploited (n)", "Full CVE records (n)", "NVD CVE list (n)" (its line gains "newest first"); the four-sentence page lede is now one sentence (the CVE ID tip), and each group has a one-line description.
- `search_nvd` adds `EXISTS (SELECT 1 FROM kev ...) AS in_kev`; the API maps keys explicitly, so the JSON is unchanged (a test checks it).
- Seen on a real server: "meraki" now opens on its 19 NVD matches (the three empty boxes are gone); on a 375 px phone the first screen shows results.
- Tests: new ones for order, the empty-groups line, the no-result block (and its hedge), chips, labels, and the NVD badge and tag; about 20 pinned assertions in `test_search.py` and `test_nvd_search.py` moved to the new wording.

---

### TASK-056: Exploited tables: real CVSS, find the riskiest rows

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Medium |

**Description:** Added at the owner's request on 2026-12-17 (not part of Design-v3; recorded as DC4-16). The CVSS column falls back to the NVD copy's score, and EPSS of 50% or more is marked in words.

**Motivation:** The design audit of 2026-12-17 (real browser, 1280 px and 375 px) found pages that lead a person to a wrong conclusion. The plan was checked by three independent reviewers (UX and content, visual and interaction, accessibility and feasibility) before it was built.

**Impact:** `src/secbrief/storage/datasets.py` (`kev_since`), `templates/_macros.html`, `exploited.html`, `weekly.html`, `index.html`, `static/app.css`; `tests/test_web_exploited.py`.

**Dependencies:** None.

**Risks:** Rendering changes only; no schema change, no new setting, and no JSON API field changes.

**Acceptance Criteria:**
- [x] CVSS is the highest cached score, else the NVD copy's score, else "Not scored"; the "until the CVE has been opened" footnote is gone.
- [x] EPSS of 0.5 or more shows a "High chance" tag (not at 0.49) on the KEV, trending and EPSS movers tables.
- [x] CVE links in the home, Exploited and Weekly tables use one size (the `mono` class is dropped).
- [x] Real-browser check of `/exploited`.

**Implementation Notes (2026-12-17):**
- `kev_since` joins `nvd_cve` and uses `coalesce(max cached score, nvd_cve.cvss_score)`. On the scratch copy every row now shows a score (before, about half read "n/a"). Callers: the Exploited page and API, Weekly, home; the API picks explicit keys, so no JSON field changes.
- New macros `epss_cell` and `high_chance` in `_macros.html`; the tag is orange and carries words, so it is not colour alone. "High chance" avoids a clash with the severity word "High".
- Tests: mirror fallback, cached score beats the mirror, "Not scored", the 0.50 and 0.49 boundary in two tables; three pinned assertions updated.

---

### TASK-057: CVE page: one clear line per platform, meaningful tiles

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Medium |

**Description:** Added at the owner's request on 2026-12-17 (not part of Design-v3; recorded as DC4-16). Each platform release is one badge-and-name line, repeats are dropped, and the summary tiles say what the numbers mean.

**Motivation:** The design audit of 2026-12-17 (real browser, 1280 px and 375 px) found pages that lead a person to a wrong conclusion. The plan was checked by three independent reviewers (UX and content, visual and interaction, accessibility and feasibility) before it was built.

**Impact:** `templates/partials/platforms.html`, `templates/cve.html`, `templates/_macros.html`, new `src/secbrief/web/cvss.py`, `app.py` (filter), `static/app.css`; `tests/test_cvss_plain.py` and the platform tests in `test_web_lifecycle.py`, `test_distro.py`, `test_redhat.py`, `test_linux_families.py`, `test_msrc.py`, `test_web_cve.py`.

**Dependencies:** None.

**Risks:** Rendering changes only; no schema change, no new setting, and no JSON API field changes.

**Acceptance Criteria:**
- [x] Status is a badge with words (Affected, Under investigation, Will not fix, Unknown, Fixed, Not affected); rows are ordered by status; families with rows come before empty ones.
- [x] Not-affected rows are one compact line each and stay visible (not folded).
- [x] "Release identifier" shows only when the name does not already contain it; a Debian "Packages" line that repeats a remediation line is dropped; other sources keep their text.
- [x] The Platforms tile shows a count per status; the EPSS tile says "chance of exploitation in the next 30 days" with a "High chance" tag at 50% or more.
- [x] Each CVSS vector has a plain-English line (v2, v3.x including scope changed, v4.0 including other systems); an unreadable vector shows none.
- [x] Real-browser check of CVE-2024-6387 at 1366 px, 375 px, light and dark.

**Implementation Notes (2026-12-17):**
- Reviewer findings built in: no fold for "not affected" rows (a closed `<details>` hides rows from a reader and does not print); the tile never says "none affected" (a fixed row was affected, and will-not-fix still is).
- `v.platforms` is unchanged (the JSON API serialises it); all changes are in Jinja. The Debian duplicate rule matches the exact string `"<package>: fixed in <version>"`, so Ubuntu, Red Hat, Alpine and Amazon text is never hidden.
- CVE-2024-6387 page height 15,700 px to 13,700 px on the scratch copy; 28 not-affected rows are now one line each.
- `cvss_plain` is a table-driven decoder that returns nothing on any unknown, missing or repeated base metric; 16 cases in `tests/test_cvss_plain.py`.
- About 15 pinned platform assertions moved to the badge wording.

---

### TASK-058: Errors, jump-link affordance, small items

| Field | Detail |
|---|---|
| Category | UI |
| Status | Complete |
| Priority | Medium |

**Description:** Added at the owner's request on 2026-12-17 (not part of Design-v3; recorded as DC4-16). Error pages say what to do, and in-page jump lists look like links.

**Motivation:** The design audit of 2026-12-17 (real browser, 1280 px and 375 px) found pages that lead a person to a wrong conclusion. The plan was checked by three independent reviewers (UX and content, visual and interaction, accessibility and feasibility) before it was built.

**Impact:** `templates/error.html`, `static/app.css`; `tests/test_web.py`.

**Dependencies:** None.

**Risks:** Rendering changes only; no schema change, no new setting, and no JSON API field changes.

**Acceptance Criteria:**
- [x] The eyebrow follows the status (400 "Check what you entered", 404 "Page not found", 429 "Slow down"); 400 and 404 give a next step; the framework's bare "Not Found" detail is hidden; `errors.py` and the API JSON are unchanged.
- [x] `nav.jump` links (Search chips, CVE "On this page") are link-coloured and underlined; the header navigation is unchanged.
- [x] Real-browser check of a 404 page at 375 px.

**Implementation Notes (2026-12-17):**
- The jump rule targets `nav.jump a` (Search's nav is not a direct child of `main`, so the old `main > nav.jump a` rule never reached it). The tag colour classes `.tag.vs-high` and `.tag.vs-kev` were raised in specificity after the browser check showed the base `.tag` colour overriding them.
- Not done: the date picker's display format follows the visitor's browser setting. Also left as is: the home page headlines (mostly breach news) and the "Unknown" ransomware column.

---

---

## 4. Sequencing

| Order | Task | Rationale | Depends on |
|---|---|---|---|
| 1 | TASK-001 | Base for all work | — |
| 2 | TASK-002 | Persistence needed by every feature | 001 |
| 3 | TASK-003 | Container and security boundary established early | 001 |
| 4 | TASK-004 | Supply-chain checks active before feature code grows | 001, 003 |
| 5 | TASK-005 | Shared connector, budget and scheduler mechanics | 002 |
| 6 | TASK-006 | Security controls in place before any upstream content is rendered | 001, 002 |
| 7 | TASK-007 | Core lookup; establishes the connector pattern | 005, 006 |
| 8 | TASK-008 | Highest-value prioritisation data | 007 |
| 9 | TASK-009 | Required by all remediation connectors for EOL and appliance flags | 007 |
| 10 | TASK-010 | Windows is a primary platform | 007, 009 |
| 11 | TASK-011 | Primary Linux platforms | 007, 009 |
| 12 | TASK-014 | News is independent of remediation connectors; can start after 006 | 005, 006 |
| 13 | TASK-015 | UI for the ingester | 014 |
| 14 | TASK-012 | Secondary Linux family | 007, 009 |
| 15 | TASK-013 | Remaining families | 007, 009 |
| 16 | TASK-016 | Needs both CVE and news data | 007, 014 |
| 17 | TASK-017 | Needs KEV, EOL and remediation data for change detection | 008, 009, 010 |
| 18 | TASK-018 | Needs source and feed health data | 005, 014 |
| 19 | TASK-019 | Documents the finished configuration surface | 003–018 |
| 20 | TASK-026 | Small, independent; restores news coverage | 014, 018, 019 |
| 21 | TASK-024 | Small; completes the dashboard | 008, 015 |
| 22 | TASK-025 | Functional platform-section changes before the visual pass | 009–013 |
| 23 | TASK-022 | Largest new feature; adds a public upstream path, so it lands before the release security checks | 007, 016, 017 |
| 24 | TASK-021 | Single visual design pass once all functionality exists | 001–019, 022, 024–026 |
| 25 | TASK-027 | Landing, nav and search layout from the design review | 021, 022, 024 |
| 26 | TASK-028 | Dark default and theme toggle; needs the new header | 021, 027 |
| 27 | TASK-029 | Review follow-ups; separable | 025, 027, 028 |
| 28 | TASK-030 | Search-engine configuration for the public site | 019, 027 |
| 29 | TASK-031 | Collapsible search result groups in one column | 016, 022, 027, 028 |
| 30 | TASK-032 | Code scanning clean-up so the image job passes | 004, 030, 031 |
| 31 | TASK-033 | Today flag on news (small, independent) | 027 |
| 32 | TASK-034 | KEV due countdown, EPSS and CVSS cues | 033 |
| 33 | TASK-035 | /exploited filters | 034 |
| 34 | TASK-036 | CVE page platform filter | 016 |
| 35 | TASK-037 | Trending CVEs panel | 015, 024 |
| 36 | TASK-038 | Weekly summary page | 034, 035, 037 |
| 37 | TASK-039 | Shared test clock first; later tasks rely on it | — |
| 38 | TASK-040 | Mirror; beside the v2 keyword path; Pi verification gates the switch-over | 039 |
| 38a | TASK-053 | Retry a failed daily job sooner; added by the owner while the Pi backfill runs | 040 |
| 39 | TASK-041 | Switch search, keyword API and watchlist to the mirror; retire the live path | 040 |
| 40 | TASK-042 | KEV group (small; completes the search groups) | 041 |
| 41 | TASK-043 | CNA affected products and summary wording (migration 2) | 041 |
| 42 | TASK-044 | Alias mechanism over all groups | 041, 042 |
| 43 | TASK-045 | Alias data set; owner review | 044 |
| 44 | TASK-046 | Highlighting and JSON search once groups and aliases exist | 042, 044 |
| 45 | TASK-047 | CSP `form-action` (independent) | — |
| 46 | TASK-048 | Theme System option (independent) | — |
| 47 | TASK-049 | Extended-support lines (needs migration 2) | 043 |
| 48 | TASK-050 | Weekly deltas | 039 |
| 49 | TASK-051 | Phone header menu (independent) | — |
| 50 | TASK-052 | Backup and rebuild documentation with measured figures | 040, 044 |
| 50a | TASK-054 | Ponytail audit fixes (search schema re-read, lookup back-off map, double record read); before the tag | 052 |
| 50b | TASK-055 | Search: results first, plain labels (design audit); before the tag | 054 |
| 50c | TASK-056 | Exploited tables: real CVSS, High chance EPSS tag; before the tag | 054 |
| 50d | TASK-057 | CVE page: one line per platform, meaningful tiles, plain CVSS; before the tag | 054 |
| 50e | TASK-058 | Errors, jump-link affordance, small items; before the tag | 054 |
| 51 | TASK-020 | Release gate (`v1.0.0` = **Design-v3** scope) | All |

### Bundles for the Design-v3 remainder (owner request, 2026-12-17)

The 11 remaining Design-v3 tasks are small and overlap in files, so they are planned, built, tested and committed in four bundles. A bundle is one plan-mode session, one full test run and one commit. Each task keeps its own acceptance criteria, its own Implementation Notes and its own status, and is ticked off individually. The order of the numbered table above still holds inside each bundle. If a gap needs an architectural decision, work stops on the affected task only (Handoff §9); the rest of the bundle continues if it does not depend on it.

| Bundle | Tasks (in build order) | Why together | Shared files | Owner input needed |
|---|---|---|---|---|
| **A. Small and independent** | 047, 050, 051, 048 | No dependency on unfinished work. 051 and 048 both change the header, so they share one browser pass. 047 is one header string; 050 is one route and template. | `web/security.py` or the header middleware (047); `routes_weekly.py`, `weekly.html` (050); `base.html`, `app.css`, `static/theme.js` (051, 048); header and Node tests | None. Per the UI rule, the design agents review the plan in plan mode before building |
| **B. Search groups** | 042, 044, 046 | Same files. Aliases (044) apply to every group including KEV (042); highlighting (046) marks the alias-expanded terms. Building them in order touches the search code once. | `services/search.py`, `services/nvd_search.py`, `routes_search.py`, `search.html`, `routes_keyword.py`, `app.css` (`<mark>`), config loader, README "Product aliases" | The `aliases.yaml` format is fixed by Design-v3 §7.13; none expected |
| **C. CVE page data** | 043, 049 | 043's migration 2 adds `lifecycle.extended_end`, which 049 fills. Both change the CVE page and platform section templates. | `connectors/cveorg.py`, `storage` and migration 2, `cve.html`, platform partials, `connectors/lifecycle.py` | None |
| **D. Data and documentation** | 045, 052 | 045 compiles `config/aliases.yaml` once the mechanism (B) exists and the full mirror is available for the verification rule. 052 documents `aliases.yaml` and the measured rebuild figures. | `config/aliases.yaml`, one fixture test; `README.md` | **Review of the alias list (045)** before it ships. Measured rebuild time is already recorded (TASK-040) |

**Order of bundles:** A, then B, then C, then D, then TASK-020 (release gate). A and C do not depend on B, so A and C can swap or run in either order; D must follow B. Bundle D cannot be shortened, because the alias list needs the owner's review.

**Per-bundle checks (the same as for single tasks):** full test suite, ruff, ruff format, mypy, Bandit, Node tests; real-browser checks for every UI change (both themes and 375 px for A; search page for B; a CVE page with CNA data for C); one commit message per bundle listing each task id.

**Parallelisation:**
- Design-v3: work in the bundles above. TASK-047, TASK-048 and TASK-051 are independent and may run at any time. TASK-050 may run any time after TASK-039. TASK-041 must not start until TASK-040's Pi verification is recorded.
- TASK-014 and TASK-015 can run in parallel with TASK-008 to TASK-013 once TASK-006 is complete.
- TASK-011, TASK-012 and TASK-013 are independent of each other.
- TASK-026, TASK-024 and TASK-025 are independent of each other and may run in any order or in parallel; TASK-022 may run in parallel with them but must finish before TASK-021.

---

## 5. Risks & Mitigations

| Risk | Impact | Likelihood | Mitigation |
|---|---|---|---|
| An upstream source cannot meet the design (P-01) | Partial coverage | Medium | Stop and report to the user; never substitute an unapproved source; record in Implementation Notes |
| Seed feeds fail validation (P-02) | Fewer news sources | Medium | Ship them disabled and report to the user for a replacement decision |
| Pi resource budgets exceeded | Unusable on target hardware | Low–Medium | Streaming parsers, bounded retention, profiling in TASK-020 |
| Scope creep during build | Delays; drift from design | Medium | Claude Code implements approved tasks only; new ideas go back to Improvements.md for approval |
| NVD quota exhaustion from public keyword search (TASK-022) | Degraded CVE lookups | Medium | Cache, coalescing, per-IP limit, keyword sub-budget (Design-v2 §7.2, §7.10) |
| Watchlist v1→v2 migration loses visitor data (TASK-022) | Visitor loses watchlist | Low | Non-destructive migration with verified write; Node tests |
| NVD keyword behaviour differs from P-05 assumption | Rework of result retrieval | Low–Medium | Confirm before recording fixtures; report to the user before proceeding |
| Architectural gap discovered during build | Rework | Low | Raise with the user; resolve through Design-v2.md, never by editing Design-v1.md |
| Security regression | Exposure of the public instance | Low | Security tasks first; CI gates; header and sanitisation tests |
| Pi load during the NVD backfill (TASK-040) | Slow pages or failed lookups for up to an hour | Medium | Reserve rule, per-page transactions, heavy-job lock, 256 MiB ceiling measured on the Pi; page size reducible (P-06) |
| Watched keywords flood at switch-over (TASK-041) | Misleading watchlist | Low | One-time silent re-baseline; building rule |
| Inaccurate aliases (TASK-045) | Irrelevant search results | Medium | Appendix B criteria; source URL per group; owner review before merge |
| endoflife.date extended-support data differs from P-09 assumption (TASK-049) | Rework | Low | Confirm live first; report to the owner before proceeding |

---

## 6. Operating Notes

- **Approval:** No task may be implemented until this document is approved by the user. Tasks added later require separate approval.
- **Design authority:** Design-v3.md is the active design (approved and locked 2026-12-16); Design-v2.md and Design-v1.md are historical references. Conflicts between this document and the active design are resolved in favour of the design and reported to the user.
- **Placeholders:**
  - P-01 (endpoint contracts) is resolved within each connector task: 007, 008, 009, 010, 011, 012 and 013.
  - P-02 (feed URLs) is resolved in TASK-014.
  - P-03 (Photon OS lifecycle) is resolved in TASK-009.
  - P-01 to P-03 are resolved. Design-v2 adds P-04 (Pi measurements, resolved in TASK-020) and P-05 (NVD keyword ordering and page size, resolved in TASK-022).
- **Pending design changes:** `Docs/Pending-Design-Changes.md` is closed by Design-v2 and `Docs/Pending-Design-Changes-v3.md` by Design-v3. New gaps found after Design-v3 is approved go in `Docs/Pending-Design-Changes-v4.md`; approved design documents are never edited.
- **Design-v3 placeholders:** P-06, P-07 and P-08 are resolved in TASK-040; P-09 in TASK-049. P-05 is retired with the keyword path.
- **Task closure:** Completed tasks are closed with `/close-task TASK-XXX` ("criteria met" or "override: [reason]") and moved to `Improvements-Archive.md`.
- **Implementation Notes:** Claude Code records decisions, deviations and placeholder outcomes in each task's Implementation Notes before the task is marked Complete.

---

## 7. Implementation Snapshot (written by Claude Code, 2026-12-12)

> **Strategist note (2026-12-12):** sections 1, 2 and 4 to 6 were refreshed for Design-v2. The open decisions and proposed tasks in 7.4 are now resolved: TASK-022, TASK-024, TASK-025 and TASK-026 are in section 3; TASK-023 is declined; items 18, 23, 37 and 39 are decided in Design-v2 (§7.6, §7.4, §10, Appendix A). The text below is Claude Code's original snapshot, kept unchanged.

> Sections 1 to 6 are owned by Claude Projects and were **not** rewritten. Two statements in them are
> out of date and should be refreshed when this file is next revised: Section 1 *Approval status*
> (the user has treated this file as a live tracking document, with no approval gate, since the start of
> the build) and Section 2 *Summary of Current State* (it still describes an empty repository, and the
> design placeholders P-01, P-02 and P-03 are all resolved). Everything below reflects the repository as
> committed on 2026-12-12.

### 7.1 Task status

| Task | Status | Open acceptance criteria |
|---|---|---|
| TASK-001 to TASK-002 | Complete | none |
| TASK-003 Container and Compose | **In progress** | arm64 image build (needs CI or hardware); memory budget on a real Pi (TASK-020) |
| TASK-004 CI/CD pipeline | **In progress** | first live GitHub Actions results for the PR checks, the `master` multi-arch build + Trivy + `:edge` push, and the `vX.Y.Z` tag release (needs the user to report the run results) |
| TASK-005 to TASK-019 | Complete | none |
| TASK-020 v1.0.0 and Pi verification | Not started | all four (Pi measurements, ZAP and security scans, outcomes recorded (already written up in the task notes), tag and GHCR publish) |
| TASK-021 Visual design pass | Not started | all six; chosen direction is recorded in the task |

### 7.2 What exists

- **Sources (13):** CVE.org, NVD, EPSS (per-CVE fallback), MSRC, Ubuntu, Red Hat, SUSE and Photon OS per CVE; CISA KEV, EPSS bulk, endoflife.date, Debian Security Tracker, Alpine secdb and Amazon Linux ALAS as scheduled datasets; 16 seed news feeds (14 enabled).
- **Pages:** `/`, `/cve/{id}`, `/search`, `/news`, `/exploited`, `/watchlist`, `/sources`, `/about`. **JSON:** `/api/v1/cve/{id}`, `/api/v1/cve/summary`, `/api/v1/kev`, `/api/v1/news`, `/api/v1/sources/status`, `/healthz`.
- **Storage:** SQLite (WAL, FTS5), migrations `0001` to `0007`; additive tables beyond Design-v1 §8 are listed in the pending-changes file (section A1).
- **Quality gates (all green):** 659 tests, 31 live contract tests, ruff, mypy strict, Bandit, pip-audit, actionlint (local). Each user-facing task was also checked in a real browser at desktop and 375 px widths.

### 7.3 Where the build departs from, or goes beyond, Design-v1

All of it, with the reasoning and the suggested wording for Design-v2, is in
**`Docs/Pending-Design-Changes.md`** (45 items, grouped by theme, with a section map and measured
facts). In short: seven additive tables and two column or constraint changes (migrations 0002 to 0007), three access patterns
that differ from §6.4 (Photon per CVE; Debian, Alpine and Amazon as mirror tables), chunked bulk
commits, self-imposed request budgets and two longer or slower upstream timeouts, scope limits for
SUSE and Red Hat, and several as-built behaviours the design does not yet describe.

### 7.4 Open decisions and proposed new tasks (not approved, not tracked above)

Drafts in the same format as the tasks above are in `Docs/Pending-Design-Changes.md` section D:

| Proposed | What | Why it is waiting |
|---|---|---|
| TASK-022 | Product and keyword search with NVD, plus keyword watching in the watchlist | Search finds nothing for products such as Meraki, Nutanix or AHV today because it only covers stored CVEs and news; adds a new data source behaviour and a cache table |
| TASK-023 | Password-protected admin page for `feeds.yaml` and `lifecycle-overrides.yaml` | Contradicts Design-v1 §9 and §3.4 (no admin UI, no accounts, no cookies) |
| TASK-024 | Dashboard "latest KEV additions" panel from Design-v1 §12.1 | No approved task covers it |

Also waiting on the user: replacement feeds for the two disabled seeds (MSRC Blog, CSO Online Australia),
whether to show Red Hat extended-update streams, `defusedxml` as a runtime dependency, and whether the
About page should state licences in words (items 18, 23, 37 and 39).

### 7.5 Known limitations carried into the release

- Raspberry Pi behaviour is unverified (TASK-020); all measurements are from an x86-64 container.
- Ubuntu and SUSE answer slowly when cold (17-50 s and 4-27 s seen), so their sections can show "Source unavailable" on a first visit; a later visit succeeds.
- Alpine and Amazon Linux list fixes only: a missing row means "no entry", not "not affected".
- Lifecycle banners do not account for Ubuntu Pro (ESM) or SUSE LTSS support.
- A CVE covered by every family shows about 65 platform rows on one page until TASK-021 groups them by family.
- The watchlist and the star need JavaScript and live in one browser only (export and import move them).