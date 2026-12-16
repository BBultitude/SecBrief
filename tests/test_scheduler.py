import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import Engine, text

from secbrief.scheduler.runner import PRUNE_JOB, RETRY_DELAYS, Job, Scheduler
from secbrief.storage.db import open_db
from secbrief.storage.timeutil import to_utc_iso

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


def runs(engine: Engine) -> list[tuple[str, str, int, str | None]]:
    with engine.connect() as c:
        return [
            (r[0], r[1], r[2], r[3])
            for r in c.execute(
                text("SELECT job, status, records_changed, error FROM sync_run ORDER BY run_id")
            )
        ]


def add_run(engine: Engine, job: str, status: str, when: datetime) -> None:
    ts = to_utc_iso(when)
    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO sync_run(job, started_at, finished_at, status) VALUES (:j, :t, :t, :s)"
            ),
            {"j": job, "t": ts, "s": status},
        )


async def test_every_run_is_recorded_ok_and_error(engine: Engine) -> None:
    async def good() -> int:
        return 7

    async def bad() -> int:
        raise RuntimeError("kaboom")

    s = Scheduler(engine, now=lambda: NOW)
    s.add(Job("good", timedelta(hours=1), good))
    s.add(Job("bad", timedelta(hours=1), bad))
    await s.run("good")
    await s.run("bad")  # must not raise
    assert runs(engine) == [
        ("good", "ok", 7, None),
        ("bad", "error", 0, "RuntimeError: kaboom"),
    ]
    with engine.connect() as c:
        assert (
            c.execute(text("SELECT count(*) FROM sync_run WHERE finished_at IS NULL")).scalar() == 0
        )


async def test_jobs_sharing_a_dataset_never_overlap(engine: Engine) -> None:
    active = peak = 0

    async def work() -> int:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.05)
        active -= 1
        return 0

    s = Scheduler(engine, now=lambda: NOW)
    s.add(Job("kev_sync", timedelta(hours=6), work, dataset="kev"))
    s.add(Job("kev_prefetch", timedelta(hours=6), work, dataset="kev"))
    s.add(Job("other", timedelta(hours=6), work))
    await asyncio.gather(s.run("kev_sync"), s.run("kev_prefetch"))
    assert peak == 1
    await asyncio.gather(s.run("kev_sync"), s.run("other"))
    assert peak == 2  # different datasets may run together


async def test_duplicate_job_name_rejected(engine: Engine) -> None:
    s = Scheduler(engine)
    with pytest.raises(ValueError):
        s.add(Job(PRUNE_JOB, timedelta(days=1), lambda: asyncio.sleep(0, 0)))


async def test_start_schedules_overdue_now_and_fresh_later_with_stagger(engine: Engine) -> None:
    async def noop() -> int:
        return 0

    add_run(engine, "fresh", "ok", NOW - timedelta(hours=1))  # due in 5 h
    add_run(engine, "failed_only", "error", NOW - timedelta(minutes=1))  # errors don't count
    s = Scheduler(engine, stagger_seconds=30, now=lambda: NOW)
    s.add(Job("fresh", timedelta(hours=6), noop))
    s.add(Job("never_ran", timedelta(hours=6), noop))
    s.add(Job("failed_only", timedelta(hours=6), noop))
    s.start()
    try:
        assert s.next_run("fresh") == NOW + timedelta(hours=5) + 30 * timedelta(seconds=1)
        assert s.next_run("never_ran") == NOW + timedelta(seconds=60)
        assert s.next_run("failed_only") == NOW + timedelta(seconds=90)
        assert s.next_run(PRUNE_JOB) == NOW  # first registered, index 0, never ran
    finally:
        s.shutdown()


async def test_overdue_job_runs_once_on_startup(engine: Engine) -> None:
    ran = asyncio.Event()
    count = 0

    async def job() -> int:
        nonlocal count
        count += 1
        ran.set()
        return 1

    s = Scheduler(engine, stagger_seconds=0)  # real clock
    s.add(Job("overdue", timedelta(hours=6), job))
    s.start()
    try:
        await asyncio.wait_for(ran.wait(), 5)
        await asyncio.sleep(0.2)
    finally:
        s.shutdown()
    assert count == 1
    assert ("overdue", "ok", 1, None) in runs(engine)


async def test_interrupted_runs_are_closed_on_startup(engine: Engine) -> None:
    with engine.begin() as c:
        c.execute(
            text("INSERT INTO sync_run(job, started_at, status) VALUES ('x', :t, 'running')"),
            {"t": to_utc_iso(NOW)},
        )
    s = Scheduler(engine, now=lambda: NOW)
    s.start()
    try:
        assert ("x", "interrupted", 0, None) in runs(engine)
    finally:
        s.shutdown()


async def test_sync_history_older_than_30_days_pruned(engine: Engine) -> None:
    add_run(engine, "old", "ok", NOW - timedelta(days=31))
    add_run(engine, "edge", "ok", NOW - timedelta(days=29))
    s = Scheduler(engine, now=lambda: NOW)
    await s.run(PRUNE_JOB)
    jobs = {r[0] for r in runs(engine)}
    assert "old" not in jobs and "edge" in jobs
    assert (PRUNE_JOB, "ok", 1, None) in runs(engine)


# --- TASK-053: a failed daily job is retried sooner than its next slot -------------------------------
def retry_job(s: Scheduler, name: str):  # type: ignore[no-untyped-def]
    return s._aps.get_job(f"{name}:retry")


async def test_a_failed_daily_job_is_retried_at_15_minutes_1_hour_then_3_hours(
    engine: Engine,
) -> None:
    async def bad() -> int:
        raise RuntimeError("database is locked")

    future = datetime(
        2099, 1, 1, tzinfo=UTC
    )  # a started scheduler: nothing may fire during the test
    s = Scheduler(engine, now=lambda: future)
    s.add(Job("alpine_sync", timedelta(days=1), bad))
    s._aps.start()  # only a started scheduler replaces a pending job of the same id
    try:
        for attempt, delay in enumerate(RETRY_DELAYS):
            await s._scheduled("alpine_sync", attempt)
            pending = retry_job(s, "alpine_sync")
            assert pending is not None
            assert pending.trigger.run_date == future + delay
            assert pending.args == ("alpine_sync", attempt + 1)
        await s._scheduled("alpine_sync", len(RETRY_DELAYS))  # the last retry failed too
        assert retry_job(s, "alpine_sync").args == ("alpine_sync", 3)  # nothing newer was queued
        assert [r[1] for r in runs(engine)] == ["error"] * 4
    finally:
        s.shutdown()


async def test_a_success_resets_the_streak_and_drops_the_pending_retry(engine: Engine) -> None:
    ok = False

    async def flaky() -> int:
        if not ok:
            raise RuntimeError("timed out")
        return 1

    s = Scheduler(engine, now=lambda: NOW)
    s.add(Job("debian_sync", timedelta(days=1), flaky))
    await s._scheduled("debian_sync")
    assert retry_job(s, "debian_sync") is not None
    ok = True
    await s._scheduled("debian_sync", 1)
    assert retry_job(s, "debian_sync") is None
    ok = False
    await s._scheduled("debian_sync")  # a new failure starts again at the first delay
    assert retry_job(s, "debian_sync").trigger.run_date == NOW + RETRY_DELAYS[0]


async def test_jobs_that_run_more_often_than_daily_are_not_retried_this_way(
    engine: Engine,
) -> None:
    async def bad() -> int:
        raise RuntimeError("nope")

    s = Scheduler(engine, now=lambda: NOW)
    s.add(Job("news_poll", timedelta(minutes=30), bad))
    s.add(Job("kev_sync", timedelta(hours=6), bad))
    await s._scheduled("news_poll")
    await s._scheduled("kev_sync")
    assert retry_job(s, "news_poll") is None and retry_job(s, "kev_sync") is None


async def test_a_retry_shares_the_dataset_and_heavy_locks_with_other_runs(engine: Engine) -> None:
    active = peak = 0

    async def work() -> int:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.05)
        active -= 1
        return 0

    s = Scheduler(engine, now=lambda: NOW)
    s.add(Job("alpine_sync", timedelta(days=1), work, dataset="alpine", heavy=True))
    s.add(Job("debian_sync", timedelta(days=1), work, dataset="debian", heavy=True))
    await asyncio.gather(s._scheduled("alpine_sync", 1), s._scheduled("debian_sync"))
    assert peak == 1
