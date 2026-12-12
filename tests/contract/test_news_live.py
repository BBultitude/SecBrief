"""Live contract tests (weekly CI job): every enabled seed feed still resolves, stays inside its
host allow-list over https, and parses to at least one usable item."""

from datetime import UTC, datetime

import pytest

from secbrief.news.feeds import DEFAULT_FEEDS, load_feeds
from secbrief.news.ingester import MAX_FEED_BYTES, build_client, parse_feed

pytestmark = pytest.mark.contract
FEEDS = [f for f in load_feeds(DEFAULT_FEEDS) if f.enabled]


@pytest.mark.parametrize("feed", FEEDS, ids=lambda f: f.id)
async def test_seed_feed_is_alive_and_parses(feed) -> None:  # type: ignore[no-untyped-def]
    async with build_client(FEEDS) as client, client.stream(feed.url) as resp:
        assert resp.status_code == 200
        body = b"".join([c async for c in resp.aiter_bytes()])
    assert 0 < len(body) <= MAX_FEED_BYTES
    items = parse_feed(body, datetime.now(UTC))
    assert items and all(i.url.startswith(("http://", "https://")) for i in items)
    assert all(i.title and len(i.description) <= 300 for i in items)
