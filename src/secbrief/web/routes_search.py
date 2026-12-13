"""`GET /search?q=`: cached CVEs and news, grouped (Design-v1 FR-06).

A query that is only a CVE ID redirects to that CVE (the header box serves lookup and search).
"""

import asyncio
import html
from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from secbrief.cve_id import cve_path, normalise_cve_id
from secbrief.keyword import check_keyword
from secbrief.services.search import MAX_QUERY, search_cves
from secbrief.web.routes_keyword import load_keyword
from secbrief.web.routes_news import news_store

router = APIRouter()
NEWS_LIMIT = 10
EXCERPT = 240


def _excerpt(text: str | None) -> str:
    text = " ".join(html.unescape(text or "").split())
    return text if len(text) <= EXCERPT else text[: EXCERPT - 1].rsplit(" ", 1)[0] + "…"


@router.get("/search", response_class=HTMLResponse)
async def search(request: Request, q: str = "", wait: bool = False) -> Response:
    if len(q) > MAX_QUERY:
        raise HTTPException(400, f"Search text must be at most {MAX_QUERY} characters.")
    q = q.strip()
    if cve_id := normalise_cve_id(q):  # the header search box serves both lookup and search
        return RedirectResponse(cve_path(cve_id), status_code=303)
    cves: list[dict[str, Any]] = []
    total_cves = 0
    news = None
    if q:
        total_cves, rows = await asyncio.to_thread(search_cves, request.app.state.engine, q)
        cves = [
            {
                **r,
                "excerpt": _excerpt(r["description"]),
                "published": datetime.fromisoformat(r["published_at"])
                if r["published_at"]
                else None,
            }
            for r in rows
        ]
        news = await asyncio.to_thread(news_store(request).list_items, q=q, per_page=NEWS_LIMIT)
    keyword, keyword_note = check_keyword(q) if q else (None, None)
    kv = (await load_keyword(request, keyword))[0] if keyword and wait else None
    ctx = {
        "q": q,
        "cves": cves,
        "total_cves": total_cves,
        "news": news,
        "keyword": keyword,  # None: the text is not eligible for an NVD keyword search
        "keyword_note": keyword_note,
        "kv": kv,  # only with ?wait=1; otherwise the HTMX section loads it
    }
    return request.app.state.templates.TemplateResponse(request, "search.html", ctx)  # type: ignore[no-any-return]
