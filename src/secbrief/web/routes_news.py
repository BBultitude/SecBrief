"""News page, news JSON API and the headlines shown on the dashboard (Design-v1 FR-08, FR-09)."""

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response

from secbrief.news.feeds import REGIONS
from secbrief.news.store import NEWS_POLL_JOB, NewsPage, NewsStore

router = APIRouter()
MAX_QUERY = 200  # Design-v1 §9: search text length limit
MAX_PAGE = 10_000
# The most the landing panel can show. The first 8 are visible without JavaScript; balance.js
# trims or reveals the rest so the panel never outgrows the KEV panel.
HEADLINES = 12


def news_store(request: Request) -> NewsStore:
    store: NewsStore = request.app.state.news_store
    return store


def _iso(value: datetime | None) -> str | None:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if value else None


async def freshness(request: Request) -> tuple[datetime | None, bool]:
    """(last news poll, stale?). Stale means older than two poll intervals, or never polled."""
    synced = await asyncio.to_thread(request.app.state.datasets.last_sync, NEWS_POLL_JOB)
    limit = timedelta(minutes=2 * request.app.state.settings.news_poll_minutes)
    return synced, synced is None or datetime.now(UTC) - synced > limit


async def headlines(request: Request) -> list[dict[str, Any]]:
    page = await asyncio.to_thread(news_store(request).list_items, per_page=HEADLINES)
    return page.items


async def _search(
    request: Request, region: str, category: str, source: str, q: str, page: int
) -> tuple[NewsPage, dict[str, str], dict[str, Any]]:
    """Validate the filters (enumerated values only) and run the query."""
    store = news_store(request)
    options = await asyncio.to_thread(store.filter_options)
    if region and region not in REGIONS:
        raise HTTPException(400, f"Invalid region. Expected one of: {', '.join(REGIONS)}.")
    if category and category not in options["categories"]:
        raise HTTPException(400, "Invalid category.")
    if source and source not in {sid for sid, _ in options["sources"]}:
        raise HTTPException(400, "Invalid source.")
    if len(q) > MAX_QUERY:
        raise HTTPException(400, f"Search text must be at most {MAX_QUERY} characters.")
    result = await asyncio.to_thread(
        store.list_items,
        region=region or None,
        category=category or None,
        source=source or None,
        q=q.strip() or None,
        page=page,
        aliases=request.app.state.aliases,
    )
    filters = {"region": region, "category": category, "source": source, "q": q.strip()}
    return result, filters, options


@router.get("/news", response_class=HTMLResponse)
async def news_page(
    request: Request,
    region: str = "",
    category: str = "",
    source: str = "",
    q: str = "",
    page: int = Query(1, ge=1, le=MAX_PAGE),
) -> Response:
    result, filters, options = await _search(request, region, category, source, q, page)
    synced, stale = await freshness(request)

    def link(n: int) -> str:
        return "/news?" + urlencode({**{k: v for k, v in filters.items() if v}, "page": n})

    ctx = {
        "result": result,
        "filters": filters,
        "options": options,
        "regions": REGIONS,
        "synced": synced,
        "stale": stale,
        "prev_url": link(page - 1) if page > 1 else None,
        "next_url": link(page + 1) if page < result.pages else None,
    }
    return request.app.state.templates.TemplateResponse(request, "news.html", ctx)  # type: ignore[no-any-return]


@router.get("/api/v1/news")
async def news_api(
    request: Request,
    region: str = "",
    category: str = "",
    source: str = "",
    q: str = "",
    page: int = Query(1, ge=1, le=MAX_PAGE),
) -> dict[str, Any]:
    result, filters, _ = await _search(request, region, category, source, q, page)
    synced, stale = await freshness(request)
    return {
        "page": result.page,
        "per_page": result.per_page,
        "total": result.total,
        "pages": result.pages,
        "synced_at": _iso(synced),
        "stale": stale,
        "filters": {k: v or None for k, v in filters.items()},
        "items": [
            {
                "id": it["item_id"],
                "title": it["title"],
                "description": it["description"],
                "url": it["canonical_url"],
                "source": {"id": it["source_id"], "name": it["source_name"]},
                "region": it["region"],
                "category": it["category"],
                "published_at": _iso(it["published_at"]),
                "updated": bool(it["is_updated"]),
                "updated_at": _iso(it["updated_at"]) if it["is_updated"] else None,
                "cves": it["cves"],
                "also_covered_by": [
                    {
                        "source": o["source_name"],
                        "title": o["title"],
                        "url": o["canonical_url"],
                        "published_at": _iso(o["published_at"]),
                    }
                    for o in it["also_covered_by"]
                ],
            }
            for it in result.items
        ],
    }
