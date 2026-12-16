"""In-process job scheduler (Design-v1 §6.7).

Every run is recorded in `sync_run`. Jobs overdue at start-up run once, staggered; jobs that
share a dataset never overlap. Requires a single application process (one Uvicorn worker).
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager, nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import Engine, delete, func, insert, select, update

from secbrief.storage.db import reflect_tables
from secbrief.storage.timeutil import to_utc_iso

log = logging.getLogger("secbrief.scheduler")

JobFunc = Callable[[], Awaitable[int]]
PRUNE_JOB = "sync_run_prune"


@dataclass(frozen=True)
class Job:
    name: str
    interval: timedelta
    func: JobFunc  # returns the number of records changed
    dataset: str | None = None  # jobs sharing a dataset never run concurrently (default: name)
    heavy: bool = False  # bulk jobs hold the shared heavy-job lock for the whole run (§7.7)


class Scheduler:
    def __init__(
        self,
        engine: Engine,
        stagger_seconds: float = 30,
        retention_days: int = 30,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._engine = engine
        self._runs = reflect_tables(engine).tables["sync_run"]
        self._stagger = timedelta(seconds=stagger_seconds)
        self._retention = timedelta(days=retention_days)
        self._now = now
        self._jobs: dict[str, Job] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        # Bulk jobs never overlap: this keeps peak memory and SQLite write-lock time from stacking.
        self.heavy_lock = asyncio.Lock()
        self._aps = AsyncIOScheduler(timezone=UTC)
        self.add(Job(PRUNE_JOB, timedelta(days=1), self._prune))

    def add(self, job: Job) -> None:
        if job.name in self._jobs:
            raise ValueError(f"duplicate job: {job.name}")
        self._jobs[job.name] = job
        self._locks.setdefault(job.dataset or job.name, asyncio.Lock())

    # --- run recording -------------------------------------------------------------------
    def _begin(self, name: str) -> int:
        with self._engine.begin() as c:
            res = c.execute(
                insert(self._runs).values(
                    job=name, started_at=to_utc_iso(self._now()), status="running"
                )
            )
            pk = res.inserted_primary_key
            if pk is None:
                raise RuntimeError("sync_run insert returned no key")
            return int(pk[0])

    def _finish(self, run_id: int, status: str, changed: int, error: str | None) -> None:
        with self._engine.begin() as c:
            c.execute(
                update(self._runs)
                .where(self._runs.c.run_id == run_id)
                .values(
                    finished_at=to_utc_iso(self._now()),
                    status=status,
                    records_changed=changed,
                    error=error,
                )
            )

    async def run(self, name: str) -> None:
        """Run a job now (used by the scheduler and, directly, by tests)."""
        job = self._jobs[name]
        async with self._locks[job.dataset or name], self._heavy(job):
            run_id = await asyncio.to_thread(self._begin, name)
            status, changed, error = "ok", 0, None
            try:
                changed = await job.func()
            except Exception as exc:  # a failing job must never stop the scheduler
                log.exception("job failed: %s", name)
                status, error = "error", f"{type(exc).__name__}: {exc}"[:500]
            await asyncio.to_thread(self._finish, run_id, status, changed, error)

    def _heavy(self, job: Job) -> AbstractAsyncContextManager[Any]:
        return self.heavy_lock if job.heavy else nullcontext()

    # --- maintenance -----------------------------------------------------------------------
    def _prune_sync(self) -> int:
        cutoff = to_utc_iso(self._now() - self._retention)
        with self._engine.begin() as c:
            return c.execute(delete(self._runs).where(self._runs.c.started_at < cutoff)).rowcount

    async def _prune(self) -> int:
        return await asyncio.to_thread(self._prune_sync)

    # --- lifecycle -------------------------------------------------------------------------
    def _last_ok(self, name: str) -> datetime | None:
        with self._engine.connect() as c:
            val = c.execute(
                select(func.max(self._runs.c.finished_at)).where(
                    self._runs.c.job == name, self._runs.c.status == "ok"
                )
            ).scalar()
        return datetime.fromisoformat(val) if val else None

    def _recover_interrupted(self) -> None:
        with self._engine.begin() as c:
            c.execute(
                update(self._runs)
                .where(self._runs.c.status == "running")
                .values(status="interrupted", finished_at=to_utc_iso(self._now()))
            )

    def start(self) -> None:
        """Schedule all jobs (must be called from the running event loop)."""
        self._recover_interrupted()
        now = self._now()
        for index, job in enumerate(self._jobs.values()):
            last = self._last_ok(job.name)
            due = last + job.interval if last else now
            first = max(due, now) + index * self._stagger  # overdue jobs run once, staggered
            self._aps.add_job(
                self.run,
                IntervalTrigger(seconds=job.interval.total_seconds(), start_date=first),
                args=[job.name],
                id=job.name,
                max_instances=1,
                coalesce=True,
                misfire_grace_time=None,
                next_run_time=first,
            )
        self._aps.start()

    def next_run(self, name: str) -> datetime | None:
        aps_job = self._aps.get_job(name)
        return aps_job.next_run_time if aps_job else None

    def shutdown(self) -> None:
        if self._aps.running:
            self._aps.shutdown(wait=False)
