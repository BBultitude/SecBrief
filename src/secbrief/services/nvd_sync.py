"""`nvd_sync`: keep the local NVD mirror current (Design-v3 §7.12, §8.6).

Backfill pages the whole CVE list by `startIndex`, resumably. Incremental runs ask for records
modified since the last window, in windows NVD accepts. Each page is one transaction, taken under
the heavy-job lock and released between pages so a bulk dataset job waits at most one page. The
rate-limit reserve (§7.2) is enforced by the sync's HTTP client; when it says busy the sync waits
for a slot rather than failing."""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from secbrief.connectors.budget import Budget
from secbrief.connectors.errors import SourceBusy, UpstreamError
from secbrief.connectors.nvd_list import PAGE_SIZE, NvdListConnector, NvdPage
from secbrief.storage.nvd_mirror import NvdMirrorStore
from secbrief.storage.timeutil import to_utc_iso

log = logging.getLogger("secbrief.nvd_sync")

RETRY_DELAYS_S = (30, 60, 120)  # a failed page is retried three times, then the run fails
PAGE_PAUSE_S = 0.1
# NVD rejects a lastMod range longer than 120 days; stay one day inside it.
WINDOW = timedelta(days=119)
OVERLAP = timedelta(hours=1)  # absorbs clock skew; upserts are idempotent
MAX_SLOT_WAITS = 200  # about 100 minutes of waiting for a slot before the run gives up


def _api_time(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000")


class NvdSyncService:
    def __init__(
        self,
        connector: NvdListConnector,
        store: NvdMirrorStore,
        budget: Budget,
        reserve: int,
        heavy_lock: asyncio.Lock,
        *,
        page_size: int = PAGE_SIZE,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._conn, self._store = connector, store
        self._budget, self._reserve, self._lock = budget, reserve, heavy_lock
        self._page_size, self._now, self._sleep = page_size, now, sleep

    async def sync(self) -> int:
        """One run. Returns records written; raises on failure (progress is kept)."""
        self._store.update_state(last_attempt_at=to_utc_iso(self._now()))
        try:
            written = await self._run()
        except Exception as exc:
            self._store.update_state(last_error=f"{type(exc).__name__}: {exc}"[:500])
            raise
        self._store.update_state(last_success_at=to_utc_iso(self._now()), last_error=None)
        return written

    async def _run(self) -> int:
        state = self._store.state()
        if state.mode == "backfill":
            return await self._backfill()
        return await self._incremental()

    async def _backfill(self) -> int:
        state = self._store.state()
        if state.backfill_started_at is None:
            self._store.update_state(backfill_started_at=to_utc_iso(self._now()))
        written, start = 0, state.next_start_index
        while True:
            page = await self._page(start, None)
            start += len(page.records)
            written += len(page.records)
            if start >= page.total_results:
                break
            await self._sleep(PAGE_PAUSE_S)
        started = self._store.state().backfill_started_at
        # Backfill-start rule: the first incremental run picks up whatever changed during the crawl.
        self._store.update_state(mode="incremental", last_window_end=started)
        log.info("nvd backfill complete: %s records written", written)
        return written

    async def _incremental(self) -> int:
        last = self._store.state().last_window_end
        if last is None:
            raise UpstreamError("nvd_sync: incremental mode without a last_window_end")
        end = self._now()
        start = datetime.fromisoformat(last) - OVERLAP
        written = 0
        while start < end:
            window_end = min(start + WINDOW, end)
            window = (_api_time(start), _api_time(window_end))
            index = 0
            while True:
                page = await self._page(index, window)
                index += len(page.records)
                written += len(page.records)
                if index >= page.total_results:
                    break
                await self._sleep(PAGE_PAUSE_S)
            self._store.update_state(last_window_end=to_utc_iso(window_end))
            start = window_end
        return written

    async def _page(self, start_index: int, window: tuple[str, str] | None) -> NvdPage:
        """Fetch and store one page, retrying failures at 30/60/120 s."""
        failures = 0
        while True:
            try:
                return await self._attempt(start_index, window)
            except UpstreamError as exc:
                if failures >= len(RETRY_DELAYS_S):
                    raise
                delay = RETRY_DELAYS_S[failures]
                failures += 1
                log.warning("nvd page at %s failed (%s); retrying in %ss", start_index, exc, delay)
                await self._sleep(delay)

    async def _attempt(self, start_index: int, window: tuple[str, str] | None) -> NvdPage:
        for _ in range(MAX_SLOT_WAITS):
            delay = 0.0
            async with self._lock:  # held for this page only
                try:
                    page = await self._conn.fetch_page(start_index, window, self._page_size)
                except SourceBusy:
                    delay = self._budget.retry_after(self._reserve) + 0.05
                else:
                    updates: dict[str, Any] = {"total_results": page.total_results}
                    if window is None:
                        updates["next_start_index"] = start_index + len(page.records)
                    await asyncio.to_thread(
                        self._store.write_page, page.records, to_utc_iso(self._now()), **updates
                    )
                    return page
            await self._sleep(delay)  # waiting for a slot happens outside the lock
        raise UpstreamError("nvd_sync: no request slot became free")
