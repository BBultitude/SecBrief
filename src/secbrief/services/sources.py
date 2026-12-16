"""Source and feed health for the status page and API (Design-v1 FR-13).

Three kinds of rows: per-CVE sources (queried on lookup; health from `cve_source`), scheduled
datasets (health from `sync_run`) and news feeds (health from `news_source`). Statuses:

- ok: the latest attempt succeeded and, for scheduled work, is not overdue
- degraded: the latest attempt failed but the source succeeded recently
- failing: no recent success and the latest attempt failed
- stale: the last run succeeded but is overdue (more than two intervals old)
- never: no attempt recorded yet;  disabled: a feed switched off in feeds.yaml
- building: the NVD search index is still doing its first full load (not a fault)
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Engine, text

from secbrief.news.store import NEWS_POLL_JOB
from secbrief.storage.alpine import ALPINE_JOB
from secbrief.storage.amazon import AMAZON_JOB
from secbrief.storage.datasets import EPSS_JOB, KEV_JOB
from secbrief.storage.debian import DEBIAN_JOB
from secbrief.storage.lifecycle import LIFECYCLE_JOB
from secbrief.storage.nvd_mirror import NVD_SYNC_JOB, NvdMirrorStore

NVD_STALE_AFTER = timedelta(hours=24)  # four missed runs at the default interval (Design-v3 §7.14)
RECENT = timedelta(hours=24)  # how recent a success must be for "degraded" rather than "failing"
OVERDUE_FACTOR = 2
ATTENTION = frozenset({"degraded", "failing", "stale"})

# source id (in cve_source) -> (label, homepage)
PER_CVE: dict[str, tuple[str, str]] = {
    "cve.org": ("CVE.org (CVE Services)", "https://www.cve.org/"),
    "nvd": ("NVD", "https://nvd.nist.gov/"),
    "epss": ("FIRST EPSS (per-CVE fallback)", "https://www.first.org/epss/"),
    "msrc": ("Microsoft MSRC", "https://msrc.microsoft.com/update-guide"),
    "ubuntu": ("Ubuntu Security", "https://ubuntu.com/security/cves"),
    "redhat": ("Red Hat Security Data", "https://access.redhat.com/security/data"),
    "suse": ("SUSE Security", "https://www.suse.com/support/security/"),
    "photon": (
        "Photon OS Security Advisories",
        "https://github.com/vmware/photon/wiki/Security-Advisories",
    ),
}
# sync_run job -> (label, homepage, interval)
DATASETS: dict[str, tuple[str, str, timedelta]] = {
    KEV_JOB: (
        "CISA KEV catalogue",
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        timedelta(hours=6),
    ),
    EPSS_JOB: ("FIRST EPSS scores", "https://www.first.org/epss/", timedelta(days=1)),
    LIFECYCLE_JOB: ("endoflife.date lifecycles", "https://endoflife.date/", timedelta(days=1)),
    DEBIAN_JOB: (
        "Debian Security Tracker",
        "https://security-tracker.debian.org/tracker/",
        timedelta(days=1),
    ),
    ALPINE_JOB: ("Alpine security database", "https://secdb.alpinelinux.org/", timedelta(days=1)),
    AMAZON_JOB: ("Amazon Linux advisories", "https://alas.aws.amazon.com/", timedelta(days=1)),
}


@dataclass(frozen=True)
class SourceStatus:
    id: str
    kind: str  # 'source' | 'dataset' | 'feed'
    label: str
    url: str | None
    status: str
    last_success_at: datetime | None
    last_attempt_at: datetime | None
    last_error: str | None
    detail: str = ""  # e.g. region/category for a feed, the interval for a dataset
    extra: tuple[tuple[str, Any], ...] = ()  # additive JSON fields (the NVD index row)

    @property
    def needs_attention(self) -> bool:
        return self.status in ATTENTION


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _classify(
    latest_ok: bool, last_success: datetime | None, now: datetime, window: timedelta
) -> str:
    """Status from the latest attempt and the last success, for a given 'recent' window."""
    recent = last_success is not None and now - last_success <= window
    if latest_ok:
        return "ok" if recent or last_success is None else "stale"
    return "degraded" if recent else "failing"


def per_cve_sources(engine: Engine, now: datetime) -> list[SourceStatus]:
    out: list[SourceStatus] = []
    with engine.connect() as c:
        for sid, (label, url) in PER_CVE.items():
            agg = c.execute(
                text(
                    "SELECT count(*), max(retrieved_at), max(coalesce(attempted_at, retrieved_at)) "
                    "FROM cve_source WHERE source_id = :s"
                ),
                {"s": sid},
            ).one()
            if agg[0] == 0:
                out.append(SourceStatus(sid, "source", label, url, "never", None, None, None))
                continue
            latest = c.execute(
                text(
                    "SELECT status FROM cve_source WHERE source_id = :s "
                    "ORDER BY coalesce(attempted_at, retrieved_at) DESC LIMIT 1"
                ),
                {"s": sid},
            ).scalar()
            error = c.execute(
                text(
                    "SELECT error FROM cve_source WHERE source_id = :s AND status = 'error' "
                    "ORDER BY coalesce(attempted_at, retrieved_at) DESC LIMIT 1"
                ),
                {"s": sid},
            ).scalar()
            # A later success clears the error: "Ok" beside an old error reads as a fault.
            if latest == "ok":
                error = None
            if error == "busy":  # stored by the lookup service when a request budget ran out
                error = "Request budget exhausted; cached data was shown instead"
            last_success = _dt(agg[1])
            status = _classify(latest == "ok", last_success, now, RECENT)
            if status == "stale":  # nothing scheduled to be overdue for a per-CVE source
                status = "ok"
            out.append(
                SourceStatus(sid, "source", label, url, status, last_success, _dt(agg[2]), error)
            )
    return out


def datasets(engine: Engine, now: datetime, news_poll: timedelta) -> list[SourceStatus]:
    jobs = {**DATASETS, NEWS_POLL_JOB: ("News feed polling", "/news", news_poll)}
    out: list[SourceStatus] = []
    with engine.connect() as c:
        for job, (label, url, interval) in jobs.items():
            rows = c.execute(
                text(
                    "SELECT status, finished_at, error FROM sync_run "
                    "WHERE job = :j AND status != 'running' ORDER BY run_id DESC LIMIT 30"
                ),
                {"j": job},
            ).all()
            detail = f"every {_every(interval)}"
            if not rows:
                out.append(
                    SourceStatus(job, "dataset", label, url, "never", None, None, None, detail)
                )
                continue
            ok = next((r for r in rows if r.status == "ok"), None)
            last_success = _dt(ok.finished_at) if ok else None
            # Only the latest attempt's error: once a run succeeds the old failure is not repeated.
            error = rows[0].error if rows[0].status != "ok" else None
            status = _classify(rows[0].status == "ok", last_success, now, interval * OVERDUE_FACTOR)
            out.append(
                SourceStatus(
                    job,
                    "dataset",
                    label,
                    url,
                    status,
                    last_success,
                    _dt(rows[0].finished_at),
                    error,
                    detail,
                )
            )
    return out


def nvd_mirror(engine: Engine, now: datetime) -> SourceStatus:
    """The local NVD search index (Design-v3 §7.14): never / building / ok / failing / stale."""
    st = NvdMirrorStore(engine).state()
    last_success, last_attempt = _dt(st.last_success_at), _dt(st.last_attempt_at)
    if last_attempt is None:
        status = "never"
    elif st.mode == "backfill":
        status = "failing" if st.last_error else "building"
    elif last_success is None or now - last_success > NVD_STALE_AFTER:
        status = "stale"
    else:
        status = "failing" if st.last_error else "ok"
    if status == "never":
        detail = "waiting for the first run"
    elif st.mode == "backfill":
        total = f"{st.total_results:,}" if st.total_results else "?"
        detail = f"{st.records_held:,} of {total} records"
    else:
        detail = f"{st.records_held:,} records, incremental"
    return SourceStatus(
        NVD_SYNC_JOB,
        "dataset",
        "NVD CVE list (search index)",
        "https://nvd.nist.gov/developers/vulnerabilities",
        status,
        last_success,
        last_attempt,
        st.last_error,
        detail,
        (
            ("records_held", st.records_held),
            ("total_results", st.total_results),
            ("mode", st.mode),
        ),
    )


def _every(interval: timedelta) -> str:
    minutes = int(interval.total_seconds() // 60)
    return (
        f"{minutes // 1440} day(s)"
        if minutes % 1440 == 0
        else (f"{minutes // 60} hour(s)" if minutes % 60 == 0 else f"{minutes} minutes")
    )


def feeds(engine: Engine, now: datetime, news_poll: timedelta) -> list[SourceStatus]:
    out: list[SourceStatus] = []
    with engine.connect() as c:
        rows = c.execute(
            text(
                "SELECT source_id, name, feed_url, region, category, enabled, last_success_at, "
                "consecutive_failures, last_error FROM news_source ORDER BY enabled DESC, name"
            )
        ).all()
    for r in rows:
        last_success = _dt(r.last_success_at)
        detail = f"{r.region} · {r.category}"
        if not r.enabled:
            status = "disabled"
        elif (
            r.consecutive_failures > 0
        ):  # the 24 h rule of Design-v1 §6.5 splits failing from degraded
            status = "degraded" if last_success and now - last_success < RECENT else "failing"
        elif last_success is None:
            status = "never"
        else:
            status = "stale" if now - last_success > news_poll * OVERDUE_FACTOR else "ok"
        out.append(
            SourceStatus(
                r.source_id,
                "feed",
                r.name,
                r.feed_url,
                status,
                last_success,
                None,
                r.last_error,
                detail,
            )
        )
    return out


def collect(
    engine: Engine, news_poll_minutes: int, now: datetime | None = None
) -> list[SourceStatus]:
    now = now or datetime.now(UTC)
    poll = timedelta(minutes=news_poll_minutes)
    return [
        *per_cve_sources(engine, now),
        *datasets(engine, now, poll),
        nvd_mirror(engine, now),
        *feeds(engine, now, poll),
    ]


def as_json(rows: list[SourceStatus], now: datetime) -> dict[str, Any]:
    def iso(d: datetime | None) -> str | None:
        return d.strftime("%Y-%m-%dT%H:%M:%SZ") if d else None

    return {
        "checked_at": iso(now),
        "needs_attention": sum(r.needs_attention for r in rows),
        "sources": [
            {
                "id": r.id,
                "kind": r.kind,
                "name": r.label,
                "url": r.url if r.url and r.url.startswith("https://") else None,
                "status": r.status,
                "last_success_at": iso(r.last_success_at),
                "last_attempt_at": iso(r.last_attempt_at),
                "last_error": r.last_error,
                "detail": r.detail or None,
                **dict(r.extra),
            }
            for r in rows
        ],
    }
