from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from helpers import Upstream, epss_gz, kev_entry, kev_json
from sqlalchemy import Engine, text

import secbrief.services.jobs as jobs
from secbrief.connectors.cveorg import CveOrgConnector
from secbrief.connectors.debian import DebianTrackerConnector
from secbrief.connectors.epss import EpssBulkConnector
from secbrief.connectors.kev import KevConnector
from secbrief.connectors.lifecycle import LifecycleConnector
from secbrief.connectors.nvd import NvdConnector
from secbrief.scheduler.runner import Scheduler
from secbrief.services.jobs import prefetch_new_kev, register_jobs
from secbrief.services.lookup import LookupService
from secbrief.storage.datasets import Datasets
from secbrief.storage.db import open_db
from secbrief.storage.debian import DebianStore
from secbrief.storage.lifecycle import LifecycleStore

TODAY = datetime.now(UTC).date()
RECENT = TODAY.isoformat()
OLD = (TODAY - timedelta(days=400)).isoformat()


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


@pytest.fixture
def up() -> Upstream:
    return Upstream()


def lookup_for(engine: Engine, up: Upstream) -> LookupService:
    t = httpx.MockTransport(up)
    return LookupService(
        engine,
        CveOrgConnector(CveOrgConnector.build_client(transport=t)),
        [NvdConnector(NvdConnector.build_client(transport=t))],
    )


def kev_rows(*entries: tuple[str, str]) -> list[dict[str, str | None]]:
    from secbrief.connectors.kev import parse_kev

    return parse_kev({"vulnerabilities": [kev_entry(c, d) for c, d in entries]})


async def test_prefetch_only_recent_new_entries_and_tolerates_failures(
    engine: Engine, up: Upstream
) -> None:
    ds = Datasets(engine)
    ids = [("CVE-2021-44228", RECENT), ("CVE-2026-120011", OLD), ("CVE-2099-99999", RECENT)]
    ds.upsert_kev(kev_rows(*ids), min_rows=1)
    lookup = lookup_for(engine, up)
    done = await prefetch_new_kev(lookup, ds, [c for c, _ in ids], window_days=30)
    assert (
        done == 1
    )  # CVE-2099 does not exist (skipped, not fatal); CVE-2026-120011 is outside the window
    assert lookup.view("CVE-2021-44228") is not None and lookup.view("CVE-2026-120011") is None
    assert (
        up.calls["cve.org"] == 2
    )  # log4shell + the nonexistent one; the old entry was never fetched


async def test_prefetch_ignores_entries_that_were_not_new(engine: Engine, up: Upstream) -> None:
    ds = Datasets(engine)
    ds.upsert_kev(kev_rows(("CVE-2021-44228", RECENT)), min_rows=1)
    assert await prefetch_new_kev(lookup_for(engine, up), ds, [], window_days=30) == 0
    assert not up.calls


async def test_prefetch_is_capped_per_sync(
    engine: Engine, up: Upstream, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds = Datasets(engine)
    ids = ["CVE-2021-44228", "CVE-2026-120011", "CVE-2016-1000014"]
    ds.upsert_kev(kev_rows(*[(i, RECENT) for i in ids]), min_rows=1)
    monkeypatch.setattr(jobs, "PREFETCH_CAP", 2)
    assert await prefetch_new_kev(lookup_for(engine, up), ds, ids, window_days=30) == 2


async def test_scheduled_jobs_end_to_end(engine: Engine, up: Upstream) -> None:
    ds = Datasets(engine)
    t = httpx.MockTransport(up)
    lookup = lookup_for(engine, up)
    sched = Scheduler(engine)
    register_jobs(
        sched,
        KevConnector(KevConnector.build_client(transport=t), ds),
        EpssBulkConnector(EpssBulkConnector.build_client(transport=t), ds),
        LifecycleConnector(
            LifecycleConnector.build_client(transport=t),
            LifecycleStore(engine),
            Path("/nonexistent"),
        ),
        DebianTrackerConnector(
            DebianTrackerConnector.build_client(transport=t), DebianStore(engine)
        ),
        ds,
        lookup,
        30,
    )
    up.kev_body = kev_json([kev_entry("CVE-2021-44228", RECENT)])
    up.epss_gz = epss_gz([("CVE-2021-44228", 0.99999, 1.0)])

    await sched.run("kev_sync")
    await sched.run("epss_sync")
    await sched.run("epss_prune")

    with engine.connect() as c:
        runs = {
            r[0]: (r[1], r[2])
            for r in c.execute(text("SELECT job,status,records_changed FROM sync_run"))
        }
    assert (
        runs["kev_sync"] == ("ok", 120)
        and runs["epss_sync"] == ("ok", 1200)
        and runs["epss_prune"][0] == "ok"
    )
    assert lookup.view("CVE-2021-44228") is not None  # prefetched after the KEV sync
    assert ds.last_sync("kev_sync") is not None and ds.last_sync("epss_sync") is not None
    # re-running with unchanged feeds changes nothing (KEV answers 304 via its ETag)
    await sched.run("kev_sync")
    with engine.connect() as c:
        last = c.execute(
            text("SELECT records_changed FROM sync_run WHERE job='kev_sync' ORDER BY run_id DESC")
        ).scalar()
    assert last == 0


async def test_failing_job_is_recorded_not_raised(engine: Engine, up: Upstream) -> None:
    ds = Datasets(engine)
    t = httpx.MockTransport(up)
    sched = Scheduler(engine)
    register_jobs(
        sched,
        KevConnector(KevConnector.build_client(transport=t), ds),
        EpssBulkConnector(EpssBulkConnector.build_client(transport=t), ds),
        LifecycleConnector(
            LifecycleConnector.build_client(transport=t),
            LifecycleStore(engine),
            Path("/nonexistent"),
        ),
        DebianTrackerConnector(
            DebianTrackerConnector.build_client(transport=t), DebianStore(engine)
        ),
        ds,
        lookup_for(engine, up),
        30,
    )
    up.kev_status = 503
    await sched.run("kev_sync")  # must not raise
    with engine.connect() as c:
        row = c.execute(text("SELECT status, error FROM sync_run WHERE job='kev_sync'")).one()
    assert row[0] == "error" and "503" in row[1]
    assert ds.last_sync("kev_sync") is None  # a failure does not count as a sync


def test_job_schedule_matches_the_design(engine: Engine, up: Upstream) -> None:
    ds = Datasets(engine)
    t = httpx.MockTransport(up)
    sched = Scheduler(engine)
    register_jobs(
        sched,
        KevConnector(KevConnector.build_client(transport=t), ds),
        EpssBulkConnector(EpssBulkConnector.build_client(transport=t), ds),
        LifecycleConnector(
            LifecycleConnector.build_client(transport=t),
            LifecycleStore(engine),
            Path("/nonexistent"),
        ),
        DebianTrackerConnector(
            DebianTrackerConnector.build_client(transport=t), DebianStore(engine)
        ),
        ds,
        lookup_for(engine, up),
        30,
    )
    jobs_ = sched._jobs  # noqa: SLF001
    assert jobs_["kev_sync"].interval == timedelta(hours=6)
    assert jobs_["epss_sync"].interval == timedelta(days=1) and jobs_[
        "epss_prune"
    ].interval == timedelta(days=1)
    assert (
        jobs_["epss_sync"].dataset == jobs_["epss_prune"].dataset == "epss"
    )  # never run concurrently


async def test_prefetch_failure_is_best_effort_and_does_not_stop_later_entries(
    engine: Engine, up: Upstream, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy.exc import OperationalError

    ds = Datasets(engine)
    ids = ["CVE-2021-44228", "CVE-2026-120011"]
    ds.upsert_kev(kev_rows(*[(i, RECENT) for i in ids]), min_rows=1)
    lookup = lookup_for(engine, up)
    real = lookup.refresh

    async def flaky(cve_id: str, **kw: bool) -> None:
        if cve_id == "CVE-2021-44228":
            raise OperationalError("INSERT", {}, Exception("database is locked"))
        await real(cve_id, **kw)

    monkeypatch.setattr(lookup, "refresh", flaky)
    assert await prefetch_new_kev(lookup, ds, ids, window_days=30) == 1  # the second still got done
    assert lookup.view("CVE-2026-120011") is not None
