# SecBrief

Self-hosted, single-container web app for infrastructure engineers:

- **CVE remediation lookup**: enter a CVE ID and get severity, exploitation status (CISA KEV, FIRST EPSS), end-of-life warnings and the **vendor-published** remediation for Windows and six Linux families (Debian family, Red Hat family, SUSE, Photon OS, Alpine, Amazon Linux). Nothing is generated or inferred; where a vendor has published nothing, the page says so and links to the source.
- **Security news**: de-duplicated headlines from trusted RSS feeds (Australian focus, PKI and certificate coverage), grouped when several outlets cover the same story.
- **Exploited / Now Critical**: recent KEV additions, old CVEs that have newly become exploited, and big EPSS movers.
- **Search** across known exploited CVEs, full CVE records, news and the local NVD list, and a **browser-local watchlist** that shows what changed since you last looked.
- **Sources status**: whether every upstream source and feed is working.

No LLM, no accounts, no cookies, no analytics, no server-side personal data. It connects to no private infrastructure. Designed for a Raspberry Pi (arm64) or any x86-64 Docker host. Open source (MIT).

> **Status:** v1.0.0. Architecture: [`Docs/Design-v3.md`](Docs/Design-v3.md).

## Contents

[Quick start](#quick-start) · [Never publish port 8080](#never-publish-port-8080) · [Configuration](#configuration) · [API keys](#api-keys) · [Putting it on the internet](#putting-it-on-the-internet) · [Customising feeds and lifecycle data](#customising-feeds-and-lifecycle-data) · [Backup and restore](#backup-and-restore) · [Raspberry Pi](#raspberry-pi) · [Operating](#operating) · [Pages and API](#pages-and-api) · [Development](#development) · [Licence](#licence)

## Quick start

You need a 64-bit Linux host with [Docker Engine and the Compose plugin](https://docs.docker.com/engine/install/).

```bash
git clone https://github.com/BBultitude/SecBrief.git
cd SecBrief
docker compose up -d --build
```

Open <http://127.0.0.1:8080>. Compose binds the port to the host's loopback address only, so the site is reachable from that machine (or through an SSH tunnel: `ssh -L 8080:127.0.0.1:8080 yourhost`).

**First start.** The scheduler runs every background job once, staggered 30 seconds apart, so the data fills in over about five minutes: lifecycle dates, CISA KEV and EPSS, the Debian, Alpine and Amazon Linux databases, then news. Until a job has run, its pages say "not yet synced" or show no data. The local copy of the NVD CVE list is a larger download and takes longer: about 40 minutes without an NVD API key (see [The local NVD copy](#the-local-nvd-copy)). Watch progress on the **Sources** page (`/sources`). CVE pages work immediately: they fetch from the upstream sources when you open them.

Check it is healthy:

```bash
docker compose ps                      # STATUS should say "healthy"
curl -s http://127.0.0.1:8080/healthz  # {"status":"ok"}
docker compose logs -f secbrief        # one JSON object per line
```

Stop with `docker compose down` (your data stays in the `secbrief-data` volume).

## Never publish port 8080

SecBrief speaks plain HTTP and has no TLS, authentication or administrative interface of its own. **Never publish port 8080 to the internet or to an untrusted network.** The Compose file binds `127.0.0.1:8080:8080` on purpose; do not change it to `8080:8080` or `0.0.0.0:8080`. Put a TLS-terminating edge in front instead (see [Putting it on the internet](#putting-it-on-the-internet)). If the origin were reachable directly, edge protections (WAF, DDoS, rate limits) would be bypassed and the client-IP header could be spoofed.

## Configuration

Settings are environment variables. With Docker Compose, put them in your shell or in a file called `.env` next to `docker-compose.yml`:

```bash
# .env
SECBRIEF_NVD_API_KEY=your-key-here
SECBRIEF_DISPLAY_TZ=Australia/Brisbane
```

then run `docker compose up -d` again to apply them. An empty value means "use the default". Values are validated when the app starts: a bad value (for example `SECBRIEF_RATE_LIMIT_PER_MIN=abc`) stops it with a clear error in `docker compose logs secbrief`, and Compose keeps restarting it until you fix the setting.

| Variable | Default | Purpose |
|---|---|---|
| `SECBRIEF_PORT` | `8080` | Listen port inside the container. Fixed by the image; only change it when running without Docker. |
| `SECBRIEF_HOST` | `127.0.0.1` | Bind address. The image sets `0.0.0.0` so Docker can reach it; Compose still publishes only on the host's loopback. Only change it when running without Docker. |
| `SECBRIEF_DATA_DIR` | `/data` | Database and your override files. The image mounts the `secbrief-data` volume here; do not change it with Docker. |
| `SECBRIEF_NEWS_RETENTION_DAYS` | `360` | Days of news kept; older items are purged daily. |
| `SECBRIEF_NEWS_POLL_MINUTES` | `30` | How often each news feed is checked. |
| `SECBRIEF_NEWS_GROUP_SIMILARITY` | `0.6` | How similar two headlines from different outlets must be (0 to 1, exclusive of 0) to be grouped as "Also covered by". Lower groups more. |
| `SECBRIEF_CVE_CACHE_TTL_HOURS` | `24` | How long a stored CVE record is considered fresh before it is refreshed from the sources. |
| `SECBRIEF_NVD_SYNC_HOURS` | `6` | Hours between updates of the local copy of the NVD CVE list (a whole number from 2 to 24: NVD asks for updates no more than once every two hours). See [The local NVD copy](#the-local-nvd-copy). |
| `SECBRIEF_KEV_WINDOW_DAYS` | `30` | Window for the "added to KEV recently" list on the Exploited page. |
| `SECBRIEF_EPSS_MOVER_THRESHOLD` | `0.1` | Minimum EPSS change that counts as a "mover" and as a watchlist change (0 to 1, exclusive of 0). |
| `SECBRIEF_RATE_LIMIT_PER_MIN` | `60` | Per-client-IP request limit (health checks and static files are exempt). |
| `SECBRIEF_LOOKUP_MISS_LIMIT_PER_MIN` | `10` | Per-client-IP limit on lookups that need an upstream call (cached pages do not count). |
| `SECBRIEF_CLIENT_IP_HEADER` | *(empty)* | Header carrying the real client IP behind a proxy (`CF-Connecting-IP`, `X-Forwarded-For`). Empty means use the connection's address. |
| `SECBRIEF_TRUSTED_PROXIES` | *(empty)* | Comma-separated IPs or CIDRs of your proxy. The client-IP header is honoured only for connections from these addresses. |
| `SECBRIEF_PUBLIC_URL` | *(empty)* | The site's own address with no path, for example `https://security.example.com`. It switches on search-engine indexing: canonical links, `robots.txt` and `sitemap.xml`. Empty keeps every page out of search engines (the safe default for local and test copies). |
| `SECBRIEF_DISPLAY_TZ` | `UTC` | Time zone for displayed times, an IANA name such as `Australia/Brisbane`. Stored times are always UTC. |
| `SECBRIEF_LOG_LEVEL` | `INFO` | Logging verbosity: `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL`. |
| `SECBRIEF_NVD_API_KEY` | *(empty)* | Optional NVD API key (see [API keys](#api-keys)). Sent as a header only; never logged or shown. |

**Retired settings.** `SECBRIEF_KEYWORD_CACHE_TTL_HOURS` and `SECBRIEF_KEYWORD_QUERIES_PER_HOUR` belonged to the live NVD keyword search, which the local NVD copy replaced. They are ignored. If either is still set, SecBrief logs one warning for it at start-up; remove it from your configuration.

### The local NVD copy

SecBrief keeps a local copy of the NVD CVE list (identifiers, descriptions, dates, status and CVSS scores) so that product searches never depend on a live NVD call. On first start it downloads the whole list in the background: expect about 40 minutes without an NVD API key (measured on a Raspberry Pi 4: 39 minutes; NVD allows 5 requests per 30 seconds, and SecBrief always leaves some of that allowance free for CVE lookups). The site stays usable throughout, and the progress shows on the **Sources** page as "building" with the number of records held. If a download is interrupted it resumes where it stopped. Afterwards the copy is refreshed every `SECBRIEF_NVD_SYNC_HOURS` hours. On a Raspberry Pi 4 the whole database measured 534 MiB (0.56 GB) after the first full download. Search, the keyword API and the watchlist read this copy, so a product search makes no call to NVD and has no "busy" state. While the first download is running, search results are partial and the page says so; if updates stop for more than 24 hours the page says that too.

## API keys

| Source | Key | How to get it | Without it |
|---|---|---|---|
| NVD | Optional and free | [Request an API key](https://nvd.nist.gov/developers/request-an-api-key) (email-verified), then set `SECBRIEF_NVD_API_KEY` | NVD allows 5 requests per 30 seconds instead of 50. SecBrief respects that limit itself, so busy periods show "Source busy" with cached data rather than errors. With a key the first download of the local NVD copy should take minutes rather than about 40. |
| Every other source | Not needed | n/a | n/a |

No GitHub token is needed. Keys are only ever sent to the NVD host, never written to logs (they are redacted) and never rendered in a page.

## Putting it on the internet

Only do this behind a TLS-terminating edge; see [Never publish port 8080](#never-publish-port-8080). SecBrief ships **no proxy, tunnel or TLS configuration**; the notes below describe how to set up your own.

### Reference setup: Cloudflare Tunnel

A [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) makes only outbound connections from your host, so no inbound port is opened at all.

1. Run `cloudflared` yourself, as a host service or as a separate container on the same Docker network, and route your public hostname to `http://secbrief:8080` (container on the same network) or `http://127.0.0.1:8080` (host service).
2. In Cloudflare, set the [minimum TLS version](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/) to 1.3, turn on Always Use HTTPS and [HSTS](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/http-strict-transport-security/) (SecBrief does not send HSTS; the edge does), enable the [WAF managed rules](https://developers.cloudflare.com/waf/managed-rules/), and optionally add a [rate-limiting rule](https://developers.cloudflare.com/waf/rate-limiting-rules/) on `/cve/*` and `/api/*`.
3. Tell SecBrief to trust Cloudflare's client-IP header, only from your tunnel:
   ```bash
   SECBRIEF_CLIENT_IP_HEADER=CF-Connecting-IP
   SECBRIEF_TRUSTED_PROXIES=172.18.0.0/16   # the address or network cloudflared connects from
   ```
   Find that address with `docker network inspect` (for a container) or use `127.0.0.1` (for a host service).

### Any other reverse proxy (Caddy, Nginx, Traefik, ...)

Terminate TLS at the proxy and forward to `127.0.0.1:8080` (or the container on a private network). Then set `SECBRIEF_CLIENT_IP_HEADER=X-Forwarded-For` and put the proxy's address in `SECBRIEF_TRUSTED_PROXIES`.

### How client IPs are decided

By default SecBrief uses the connection's own address. The client-IP header is read **only** when the connection comes from an address in `SECBRIEF_TRUSTED_PROXIES`; otherwise it is ignored, so a visitor cannot spoof an address if the origin is ever reached directly. For headers with several entries (`X-Forwarded-For`), the right-most entry that is not itself a trusted proxy is used. The IP is used only for rate limiting and appears in no page.

### Search engines

Set `SECBRIEF_PUBLIC_URL` to the address people use (for example `https://security.example.com`) and recreate the container. SecBrief then:

- adds a canonical link, a description and social-card tags to each page, with a per-page title;
- serves `/robots.txt` (pointing at the sitemap) and `/sitemap.xml` (the main pages plus the CVE pages of recently exploited vulnerabilities);
- keeps search results, the watchlist, source status, error pages and the JSON API out of the index.

With the variable empty, every page carries `noindex` and `/robots.txt` disallows everything, so a local or test copy never reaches a search engine. After setting it, submit `/sitemap.xml` in Google Search Console and Bing Webmaster Tools. Crawlers that follow a CVE link fetch it from the upstream sources like any visitor (limited by the lookup rate limits above); if that load is a concern, rate-limit `/cve/*` at your edge.

### Browser security headers

SecBrief sets a strict Content-Security-Policy (`default-src 'self'`, no inline scripts, no external assets), `X-Content-Type-Options`, `Referrer-Policy` and `Permissions-Policy` on every response. Everything the pages load comes from the site itself.

## Customising feeds and lifecycle data

The `secbrief-data` volume (mounted at `/data`) holds the database and three optional files you can add. `feeds.yaml` and `lifecycle-overrides.yaml` each **completely replace** the file shipped in the repository (`config/feeds.yaml`, `config/lifecycle-overrides.yaml`). `aliases.yaml` is **merged** into the shipped `config/aliases.yaml` (see below). A file that fails validation stops the app from starting and the log lists every problem, so a typo can never be half-applied.

### News feeds: `/data/feeds.yaml`

```yaml
feeds:
  - {id: krebsonsecurity, name: Krebs on Security, url: "https://krebsonsecurity.com/feed/", region: Global, category: News}
  - {id: my-vendor, name: My Vendor Advisories, url: "https://vendor.example.com/advisories.xml", region: AU, category: Vendor, enabled: false}
```

- `id`: lower-case letters, digits and hyphens; unique. `name` and `category` are free text (up to 100 and 40 characters). `region` is `AU` or `Global`. `url` must be `https`. `enabled` defaults to `true`.
- Outbound requests are restricted to the hosts of your enabled feeds, and redirects are followed only within them, so use each feed's final `https` address. Anything else is refused and shown as a failing feed on `/sources`.
- A feed you remove from the file is disabled, not deleted; stored articles stay until retention removes them.
- Restart to apply (`docker compose restart`); the feed list takes effect immediately at start-up.

### Lifecycle data: `/data/lifecycle-overrides.yaml`

End-of-life dates come from [endoflife.date](https://endoflife.date/). Use this file only to supply dates for a product or release it does not cover:

```yaml
overrides:
  - product: photon          # the endoflife.date product slug (see src/secbrief/services/platforms.py)
    release: "6.0"           # always quoted: 6.0 unquoted would become the number 6
    support_end: 2031-01-31
    security_end: 2031-01-31
    source_url: https://example.vendor.com/lifecycle   # required: the vendor's https lifecycle page
```

An override is used **only where endoflife.date has no data** for that product and release; if endoflife.date later gains it, the synced data takes over. Every entry needs a vendor `source_url`. Changes apply at the next daily lifecycle sync (restart if you want it sooner and the job is overdue).

### Product aliases: `/data/aliases.yaml`

Some products are known by more than one name (ConnectWise Control and ScreenConnect, Azure AD and Entra ID). An alias group tells search that its terms mean the same thing: a search containing one term also searches the others, in all four result groups and in `/api/v1/keyword`, and the page says "Also searched: ...". The shipped `config/aliases.yaml` holds the starter groups; your file adds to them.

```yaml
version: 1
groups:
  - id: my-product                 # lower-case letters, digits and hyphens, up to 64
    terms: ["my product", "old product name"]
    source: "https://vendor.example.com/rename-notice"   # required: a public https page showing the link
    note: "Renamed in 2024"        # optional, up to 200 characters
  - id: connectwise-screenconnect
    disable: true                  # removes the shipped group with this id
```

- **Merge rule:** a group in your file with the same `id` as a shipped group replaces it; `disable: true` removes a shipped group; any other group is added. This differs from the other two files, which replace the shipped file entirely.
- **Terms:** 2 to 8 per group, each 2 to 64 characters, up to 4 words, letters, digits, spaces and `. - _` only. They are compared in lower case as whole words. A term may be in one group only (after merging). A single everyday word on its own (for example `exchange` or `control`) is refused as too broad; use a qualified form such as `exchange server`.
- **Limits:** 256 KB per file, 2,000 groups after merging, at most 8 search alternatives per query.
- **Effect on watched keywords:** editing aliases changes which CVEs a watched keyword matches, so the Watchlist may show some CVEs as new once after you restart.
- Restart to apply. An invalid file stops the app from starting and the log names each problem.

### Putting a file into the volume

```bash
docker compose cp ./feeds.yaml secbrief:/data/feeds.yaml
docker compose restart
```

To go back to the shipped file, delete yours (the container's root file system is read-only, so use a one-off container):

```bash
docker compose run --rm --no-deps --entrypoint python secbrief -c "import os; os.remove('/data/feeds.yaml')"
docker compose restart
```

Alternatively, bind-mount a host directory at `/data` instead of the named volume; it must be writable by uid 10001 (the app's user).

## Backup and restore

### What can be rebuilt

Every table in the database (`secbrief.db`, with its `-wal` and `-shm` files) is rebuilt from public sources, so losing it costs time, not data. Only three files in the volume are written by you: `feeds.yaml`, `lifecycle-overrides.yaml` and `aliases.yaml` (all optional). Your watchlist and theme are not on the server at all; they live in your browser, so export the watchlist from the Watchlist page.

A full rebuild costs one download of the local NVD copy (about 40 minutes without an NVD API key: 39 minutes measured on a Raspberry Pi 4; minutes with a key) plus about 5 minutes on a PC for the other datasets (longer on a Pi). The finished database measured 534 MiB (0.56 GB) on that Pi. Cached CVE pages refill as people open them.

### Back up

Pick one. All three were tested.

1. **While running** (consistent; uses SQLite's online backup). Copy the database and any config files you have into `./secbrief-backup/`:

   ```bash
   mkdir -p secbrief-backup
   docker compose exec secbrief python -c "from pathlib import Path; from secbrief.storage.db import make_engine, backup; backup(make_engine(Path('/data')), Path('/data/backup.db'))"
   docker compose cp secbrief:/data/backup.db ./secbrief-backup/secbrief.db
   docker compose exec secbrief python -c "import os; os.remove('/data/backup.db')"
   for f in feeds.yaml lifecycle-overrides.yaml aliases.yaml; do
     docker compose cp "secbrief:/data/$f" ./secbrief-backup/ 2>/dev/null
   done
   ```

   A file you never created is simply skipped.

2. **Stop and copy the whole volume** (the simplest; the app is down while you copy):

   ```bash
   docker compose stop
   docker compose cp secbrief:/data ./secbrief-backup
   docker compose start
   ```

3. **Config files only**, accepting a rebuild on restore: the loop in option 1, without the database.

### Restore

Stop the app and copy the files in *as the app's own user* so they have the right owner (`docker compose cp` would leave them owned by your host user, unwritable by the app, and `chown` is not available because the container drops all capabilities). `./secbrief-backup` is the folder from the previous section:

```bash
docker compose stop
docker compose run --rm --no-deps -v "$PWD/secbrief-backup:/restore:ro" --entrypoint python secbrief -c "
import glob, os, shutil
for f in glob.glob('/data/secbrief.db*'):
    os.remove(f)
for name in ('secbrief.db', 'feeds.yaml', 'lifecycle-overrides.yaml', 'aliases.yaml'):
    if os.path.exists('/restore/' + name):
        shutil.copyfile('/restore/' + name, '/data/' + name)"
docker compose up -d
```

On a brand-new volume (for example after `docker compose down -v`) `docker compose up -d` is the right last step; on an existing one it also works. The backup folder must be readable by other users on the host (for example mode `0755` with files `0644`). With only config files in the folder, the restore keeps them and the app rebuilds the database.

### Rebuild from scratch

To throw the database away and start clean (keeping your config files):

```bash
docker compose stop
docker compose run --rm --no-deps --entrypoint python secbrief -c "
import glob, os
for f in glob.glob('/data/secbrief.db*'):
    os.remove(f)"
docker compose start
```

The app creates a fresh database at start-up. `/sources` and `/search` show the NVD copy as building until the first download finishes (see the times above); the other pages work meanwhile.

### Rolling back to an older version

An older image cannot start against a database that a newer image has migrated: it stops with `Can't locate revision identified by '0012'`. Either restore a backup taken before the upgrade, or run the downgrade with the **current** image first, then start the older one:

```bash
docker compose stop
docker compose run --rm --no-deps --entrypoint python secbrief -c "
from pathlib import Path
import secbrief.storage.db as db
from alembic import command
from alembic.config import Config
cfg = Config()
cfg.set_main_option('script_location', str(Path(db.__file__).parent / 'migrations'))
with db.make_engine(Path('/data')).begin() as conn:
    cfg.attributes['connection'] = conn
    command.downgrade(cfg, '0008')"
```

Replace `0008` with the revision your older image knows. List it with `docker run --rm --entrypoint ls <old-image> /app/src/secbrief/storage/migrations/versions`; the highest number is its revision. Going back past a revision removes what it added:

| Revision | Added | Downgrading below it |
|---|---|---|
| 0012 | CNA affected products, extended-support dates | drops the CNA table and its columns (refetched on the next CVE lookup) |
| 0011 | CISA vulnerability name on KEV entries | drops the column (refilled at the next KEV sync) |
| 0010 | retired the live keyword cache | recreates the old keyword tables, empty |
| 0009 | the local NVD copy | drops it: search then has nothing to read, and the older version searches NVD live |

Downgrading is safe to run on a copy first: back up (above), then try it. The same procedure ran end to end: the older image refused the new database, the downgrade reached `0008`, the older image started healthy, and the current image migrated forward again.

**Upgrading:** take a backup, then `git pull && docker compose up -d --build`. Database migrations run automatically at start-up. They can be reversed with the procedure above, but what they added is dropped, so keep the backup if you may want to go back.

## Raspberry Pi

SecBrief targets a Raspberry Pi 4 or 5 running a **64-bit** OS (the image is built for `linux/arm64` and `linux/amd64`; the arm64 image is built by CI and has been run and measured on a Raspberry Pi 4 Model B, with the figures below).

- **Use an SSD (USB or NVMe), not an SD card.** The database is written continuously (news polling, daily bulk syncs of several hundred thousand rows) and SD cards wear out. Mount the SSD and keep the Docker data directory (or the `/data` bind mount) on it.
- Memory: measured on x86-64, the container idles at roughly 75-100 MiB and peaks near 200 MiB during the largest daily sync (the Debian Security Tracker). The design budget is 512 MB. On a Raspberry Pi 4 the first download of the local NVD copy peaked at 308 MiB (process high-water mark), inside that budget.
- Disk: allow at least 2 GB free (the local NVD copy adds roughly half a gigabyte).
- The first full sync downloads a few tens of MB and writes several hundred thousand rows; on a Pi expect it to take longer than the five minutes seen on a PC.

## Operating

- **Logs:** JSON, one object per line, on stdout: `docker compose logs -f secbrief`. Rotation is up to your Docker logging configuration. The app does not log client IP addresses (access logging is off); it keeps them in memory only to apply the rate limits.
- **Health:** `/healthz` (process and database check, used by the container healthcheck) and the **Sources** page `/sources` (also JSON at `/api/v1/sources/status`) show whether each source, dataset and feed is working, with the last success and last error.
- **Data freshness:** KEV every 6 hours; the local NVD copy every `SECBRIEF_NVD_SYNC_HOURS` hours (6 by default); EPSS, lifecycle data and the Debian, Alpine and Amazon Linux databases daily; news every `SECBRIEF_NEWS_POLL_MINUTES`. CVE records are refreshed when opened after `SECBRIEF_CVE_CACHE_TTL_HOURS`. If a source is down the site shows the last good data marked stale.
- **Single worker:** by design there is exactly one application process (it owns the scheduler and the database writes). Do not run several replicas against one volume.

### Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| Container keeps restarting | A setting or config file is invalid: `docker compose logs secbrief` names it (for example `SECBRIEF_... must be an integer` or `feeds.yaml feed #1: 'url' must be an absolute https URL`). |
| A section says "Source unavailable" | The source timed out or errored. Ubuntu and SUSE are slow when their cache is cold (up to 10 s and 14 s allowed); reload after a few minutes. See `/sources`. |
| "Source busy" | A request budget was used up (NVD allows only 5 requests per 30 seconds without a key). Cached data is shown; add an NVD key to raise the limit. |
| Everything shows "not yet synced" | The first sync is still running (about five minutes, longer on a Pi). Check `/sources`. |
| 429 "Too many requests" | You hit a rate limit. Behind a proxy, make sure `SECBRIEF_CLIENT_IP_HEADER` and `SECBRIEF_TRUSTED_PROXIES` are set, otherwise every visitor looks like the proxy and shares one limit. |
| A custom feed always fails | Its host is not in your enabled feed list, or it redirects to another host, or it is not `https`. Use the final address. |

## Pages and API

| Page | Purpose |
|---|---|
| `/` | Briefing: latest KEV additions and security news; the header search opens a CVE by ID or searches |
| `/cve/{id}` | CVE detail: severity, exploitation, platforms and remediation, references |
| `/search?q=` | Search in four groups: known exploited (KEV), full CVE records (already opened on this site), news, and the NVD CVE list (the local NVD copy, see [The local NVD copy](#the-local-nvd-copy)). Groups with matches come first and the rest are named in one line; product aliases apply to each. A CVE ID redirects to that CVE |
| `/news` | News with region, category, source and text filters |
| `/exploited` | Exploited / Now Critical |
| `/weekly` | The last 7 days on one printable page: KEV additions and related signals, with the change since last week |
| `/watchlist` | Your browser-local watchlist |
| `/sources`, `/about` | Source health; sources, terms and attribution |
| `/robots.txt`, `/sitemap.xml` | Search-engine files (see [Search engines](#search-engines)) |

Read-only JSON, no authentication: `GET /api/v1/cve/{id}`, `/api/v1/cve/summary?ids=` (up to 50 ids), `/api/v1/kev?days=`, `/api/v1/news`, `/api/v1/search?q=` (the same four groups as the page), `/api/v1/keyword?q=` (the newest matches in the local NVD copy), `/api/v1/keyword/summary?k=` (up to 20 keywords), `/api/v1/sources/status`, and `GET /healthz`. Errors use `{"error": "...", "detail": "..."}` with 400 (invalid input), 404, 429 (with `Retry-After`) or 503.

## Development

```bash
uv sync                      # install runtime + dev dependencies
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest                # includes the watchlist JavaScript tests (needs Node 20+) and the documentation checks
uv run pytest -m contract    # live checks against the real upstream services (also run weekly in CI)
```

The documentation is tested: `tests/test_docs.py` fails if the environment-variable table here, the code and `docker-compose.yml` drift apart, so update the table whenever you add a setting. Dependencies are pinned with hashes; after changing them re-export `requirements.txt` and `requirements-dev.txt` as described in their headers.

The design and the approved task plan live in [`Docs/`](Docs/) and [`IMPROVEMENTS.md`](IMPROVEMENTS.md).

## Licence

MIT, see [LICENSE](LICENSE). Data comes from third-party sources under their own terms; see the in-app **About** page (`/about`) for the list, the NVD notice and the CVE trademark attribution. SecBrief aggregates vendor-published information: always confirm against the linked vendor source before acting.
