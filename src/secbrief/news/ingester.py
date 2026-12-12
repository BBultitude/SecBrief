"""News ingester (Design-v1 §6.5): conditional polling, plain-text normalisation, de-duplication,
update detection, CVE extraction and grouping. One failing feed never stops the others."""

import asyncio
import calendar
import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any

import feedparser  # type: ignore[import-untyped]

from secbrief.connectors.base import require_ok
from secbrief.connectors.budget import Budget
from secbrief.connectors.client import UpstreamClient
from secbrief.connectors.errors import UpstreamError
from secbrief.news.feeds import Feed
from secbrief.news.store import NewsStore, ParsedItem
from secbrief.news.text import (
    MAX_DESCRIPTION,
    MAX_TITLE,
    canonical_url,
    cve_ids,
    plain_text,
    truncate,
)

log = logging.getLogger("secbrief.news")
SOURCE_ID = "news"
MAX_FEED_BYTES = 5 * 1024 * 1024  # the largest seed feed is ~0.9 MB
MAX_ENTRIES = 300
MAX_GUID = 500


def news_budget() -> Budget:
    # shortcut: one global budget for all feeds (each polled every 30 min by default); 60/min is
    # far above that and only guards against a misconfigured poll interval.
    return Budget(60, 60.0)


def build_client(
    feeds: Sequence[Feed], transport: Any = None, budget: Budget | None = None
) -> UpstreamClient:
    """HTTP client restricted to the hosts of the enabled feeds (outbound allow-list, §9)."""
    hosts = {f.host for f in feeds if f.enabled}
    return UpstreamClient(SOURCE_ID, hosts, budget or news_budget(), transport=transport)


def _dt(value: Any) -> datetime | None:
    return datetime.fromtimestamp(calendar.timegm(value), UTC) if value else None


def parse_feed(body: bytes, now: datetime) -> list[ParsedItem]:
    """Items of an RSS/Atom document. Raises ValueError when it is not a feed at all."""
    doc = feedparser.parse(body)
    if not doc.entries and (doc.get("bozo") or not doc.get("version")):
        raise ValueError("not a valid feed")
    out: list[ParsedItem] = []
    for e in doc.entries[:MAX_ENTRIES]:
        url = canonical_url(e.get("link"))
        if url is None:  # no usable http(s) link: nothing safe to link to
            continue
        raw = e.get("summary") or (e.get("content") or [{}])[0].get("value") or ""
        full = plain_text(raw)
        title = truncate(plain_text(e.get("title")), MAX_TITLE) or "(untitled)"
        # `get("updated_parsed")` would silently fall back to the publish date (a feedparser
        # compatibility mapping), so ask whether the feed really carries an updated time.
        updated = _dt(e["updated_parsed"]) if "updated_parsed" in e else None
        published = _dt(e.get("published_parsed")) or updated or now
        guid = e.get("id")
        out.append(
            ParsedItem(
                guid=guid.strip()[:MAX_GUID] if isinstance(guid, str) and guid.strip() else None,
                url=url,
                title=title,
                description=truncate(full, MAX_DESCRIPTION),
                published=min(published, now),  # a future date would pin the item to the top
                updated=updated,
                cves=tuple(cve_ids(plain_text(e.get("title")), full)),
            )
        )
    return out


class NewsIngester:
    def __init__(
        self,
        store: NewsStore,
        client: UpstreamClient,
        feeds: Sequence[Feed],
        similarity: float = 0.6,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._store, self._client, self._feeds = store, client, list(feeds)
        self._similarity, self._now = similarity, now

    async def poll(self) -> int:
        """Poll every enabled feed once. Raises only when every feed failed."""
        await asyncio.to_thread(self._store.sync_sources, self._feeds)
        sources = await asyncio.to_thread(self._store.enabled_sources)
        changed = failed = 0
        for src in sources:
            try:
                changed += await self._poll_one(src)
            except UpstreamError as exc:
                failed += 1
                await asyncio.to_thread(self._store.record_failure, src["source_id"], str(exc))
                log.warning("news feed failed: %s: %s", src["source_id"], exc)
            except Exception:  # a bug in one feed's handling must not stop the others
                failed += 1
                log.exception("news feed crashed: %s", src["source_id"])
                await asyncio.to_thread(
                    self._store.record_failure, src["source_id"], "internal error"
                )
        if sources and failed == len(sources):
            raise UpstreamError(f"news: all {failed} feeds failed")
        return changed

    async def _poll_one(self, src: dict[str, Any]) -> int:
        sid = src["source_id"]
        headers = {"Accept": "application/rss+xml, application/atom+xml, application/xml, */*"}
        if src["etag"]:
            headers["If-None-Match"] = src["etag"]
        if src["last_modified"]:
            headers["If-Modified-Since"] = src["last_modified"]
        body = bytearray()
        async with self._client.stream(src["feed_url"], headers=headers) as resp:
            if resp.status_code == 304:
                await asyncio.to_thread(self._store.record_success, sid, None, None, self._now())
                return 0
            require_ok(sid, resp)
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > MAX_FEED_BYTES:
                    raise UpstreamError(f"{sid}: feed too large")
            etag, modified = resp.headers.get("etag"), resp.headers.get("last-modified")
        now = self._now()
        try:
            items = await asyncio.to_thread(parse_feed, bytes(body), now)
        except ValueError:
            raise UpstreamError(f"{sid}: not a valid feed") from None
        changed = await asyncio.to_thread(
            self._store.store_items, sid, items, now, self._similarity
        )
        await asyncio.to_thread(self._store.record_success, sid, etag, modified, now)
        return changed
