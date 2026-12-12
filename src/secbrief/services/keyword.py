"""Keyword search service (Design-v2 §7.10, §8.5): cache, then sub-budget, then NVD.

Mirrors the CVE lookup rules: one upstream call per keyword at a time (concurrent requests share
it), a keyword that just failed is not retried for five minutes, and a failure serves the stored
hits marked stale. The visitor-facing limits (per-IP uncached limit) are applied by the web layer
before `refresh` is called."""

import asyncio
import logging
import time
import weakref
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from secbrief.connectors.budget import Budget
from secbrief.connectors.errors import SourceBusy, UpstreamError
from secbrief.connectors.nvd_keyword import NvdKeywordConnector
from secbrief.storage.keywords import KeywordStore

log = logging.getLogger("secbrief.keyword")
DEADLINE_S = 15.0  # Design-v2 §5.2: an uncached keyword is bounded by the lookup deadline
BACKOFF_S = 300.0  # as the CVE lookup: a failed source is not retried for five minutes
BUSY, UNAVAILABLE = "busy", "unavailable"


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


@dataclass(frozen=True)
class KeywordView:
    keyword: str
    total_results: int | None
    retrieved_at: datetime | None  # last success; None if the keyword never succeeded
    hits: list[dict[str, Any]] = field(default_factory=list)  # newest first
    problem: str | None = None  # None | "busy" | "unavailable"
    source_url: str = ""

    @property
    def has_data(self) -> bool:
        return self.retrieved_at is not None

    @property
    def stale(self) -> bool:
        return self.problem is not None and self.has_data


class KeywordService:
    def __init__(
        self,
        store: KeywordStore,
        connector: NvdKeywordConnector,
        ttl: timedelta,
        queries_per_hour: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._store, self._conn, self._ttl = store, connector, ttl
        self._budget = Budget(queries_per_hour, 3600, clock)
        self._clock, self._now = clock, now
        self._failed_at: dict[str, float] = {}
        self._locks: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()

    # -- reads ---------------------------------------------------------------------------------
    def stored(
        self, keyword: str, problem: str | None = None, *, touch: bool = False
    ) -> KeywordView:
        """What is stored for a keyword (never calls upstream). `touch` records a request for the
        30-day prune."""
        if touch:
            self._store.touch(keyword, self._now())
        row = self._store.get(keyword)
        url = self._conn.page_url(keyword)
        if row is None:
            return KeywordView(keyword, None, None, [], problem, url)
        hits = [{**h, "published": _dt(h["published_at"])} for h in row["hits"]]
        retrieved = _dt(row["retrieved_at"])
        if problem is None and row["status"] == "error":
            problem = UNAVAILABLE  # the latest attempt failed; any hits are older
        return KeywordView(keyword, row["total_results"], retrieved, hits, problem, url)

    def _fresh(self, row: dict[str, Any] | None) -> bool:
        return bool(
            row
            and row["status"] == "ok"
            and row["retrieved_at"]
            and self._now() - _dt(row["retrieved_at"]) < self._ttl  # type: ignore[operator]
        )

    def _backing_off(self, keyword: str) -> bool:
        failed = self._failed_at.get(keyword)
        return failed is not None and self._clock() - failed < BACKOFF_S

    def needs_refresh(self, keyword: str) -> bool:
        """True when serving this keyword would call NVD (so the per-IP uncached limit applies)."""
        return not self._fresh(self._store.get(keyword)) and not self._backing_off(keyword)

    def summary(self, keywords: list[str]) -> list[dict[str, Any]]:
        """Watchlist summary: stored data only, in the order asked."""
        rows = self._store.cve_ids(keywords)
        out = []
        for kw in keywords:
            row = rows.get(kw)
            has = bool(row and row["retrieved_at"])
            out.append(
                {
                    "keyword": kw,
                    "cached": has,
                    "retrieved_at": row["retrieved_at"] if row else None,
                    "refresh_due": not self._fresh(row),
                    "cve_ids": row["cve_ids"] if row and has else [],
                }
            )
        return out

    # -- refresh -------------------------------------------------------------------------------
    def _lock(self, keyword: str) -> asyncio.Lock:
        lock = self._locks.get(keyword)
        if lock is None:
            lock = self._locks[keyword] = asyncio.Lock()
        return lock

    async def refresh(self, keyword: str) -> KeywordView:
        """Serve the keyword, calling NVD only if it is due. Never raises for upstream trouble:
        the problem is reported on the view, next to whatever is stored. Database work runs in
        threads so a busy SQLite writer cannot block the event loop."""
        async with self._lock(keyword):  # concurrent requests share one upstream call
            row = await asyncio.to_thread(self._store.get, keyword)
            if self._fresh(row):
                return await asyncio.to_thread(self.stored, keyword, touch=True)
            if self._backing_off(keyword):
                return await asyncio.to_thread(self.stored, keyword, UNAVAILABLE, touch=True)
            if not self._budget.try_acquire():  # keyword sub-budget: CVE lookups keep priority
                return await asyncio.to_thread(self.stored, keyword, BUSY, touch=True)
            try:
                result = await asyncio.wait_for(self._conn.fetch(keyword), DEADLINE_S)
            except SourceBusy:  # NVD's own budget: no back-off, the window refills in seconds
                return await asyncio.to_thread(self.stored, keyword, BUSY, touch=True)
            except (UpstreamError, TimeoutError) as exc:
                return await self._failed(keyword, str(exc) or type(exc).__name__)
            except Exception:  # a connector bug must not become a 500
                log.exception("keyword search failed")
                return await self._failed(keyword, "internal error")
            await asyncio.to_thread(self._store.store, result, self._now())
            self._failed_at.pop(keyword, None)
            return await asyncio.to_thread(self.stored, keyword)

    async def _failed(self, keyword: str, error: str) -> KeywordView:
        self._failed_at[keyword] = self._clock()
        await asyncio.to_thread(self._store.record_failure, keyword, error, self._now())
        return await asyncio.to_thread(self.stored, keyword, UNAVAILABLE)
