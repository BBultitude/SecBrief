"""Keyword search over NVD descriptions (Design-v2 §8.5): the JSON API and the `/search` section."""

import asyncio
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response

from secbrief.keyword import check_keyword
from secbrief.services.keyword import BUSY, KeywordService, KeywordView
from secbrief.web.errors import RateLimited
from secbrief.web.ratelimit import enforce_lookup_miss

router = APIRouter()
MAX_SUMMARY_KEYWORDS = 20  # Design-v2 §8.5


def _svc(request: Request) -> KeywordService:
    svc: KeywordService = request.app.state.keywords
    return svc


def _eligible(raw: str, param: str) -> str:
    kw, reason = check_keyword(raw)
    if kw is None:
        raise HTTPException(400, f"Parameter '{param}': {reason}")  # names the parameter only
    return kw


async def load_keyword(request: Request, keyword: str) -> tuple[KeywordView, bool]:
    """The keyword's view, refreshed from NVD when due. The flag is True when the per-IP limit on
    uncached lookups stopped the refresh: the stored view (if any) is returned marked busy."""
    svc = _svc(request)
    if await asyncio.to_thread(svc.needs_refresh, keyword):
        try:
            enforce_lookup_miss(request)  # only lookups that would call NVD are counted
        except RateLimited:
            return await asyncio.to_thread(svc.stored, keyword, BUSY, touch=True), True
    return await svc.refresh(keyword), False


def _iso(value: Any) -> str | None:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if value else None


@router.get("/search/section/nvd", response_class=HTMLResponse)
async def nvd_section(request: Request, q: str = "") -> Response:
    keyword = _eligible(q, "q")
    view, _ = await load_keyword(request, keyword)
    return request.app.state.templates.TemplateResponse(  # type: ignore[no-any-return]
        request, "partials/keyword.html", {"kv": view, "oob": True}
    )


@router.get("/api/v1/keyword/summary")
async def keyword_summary(
    request: Request, k: Annotated[list[str] | None, Query()] = None
) -> dict[str, Any]:
    """Watchlist summaries for up to 20 keywords. Read-only: stored data only, never calls NVD."""
    k = k or []
    if not k:
        raise HTTPException(400, "Parameter 'k' is required: repeat it for each keyword.")
    if len(k) > MAX_SUMMARY_KEYWORDS:
        raise HTTPException(400, f"Parameter 'k' accepts at most {MAX_SUMMARY_KEYWORDS} keywords.")
    wanted = list(dict.fromkeys(_eligible(raw, "k") for raw in k))
    summaries = await asyncio.to_thread(_svc(request).summary, wanted)
    return {"summaries": summaries}


@router.get("/api/v1/keyword")
async def keyword_api(request: Request, q: str = "") -> dict[str, Any]:
    view, limited = await load_keyword(request, _eligible(q, "q"))
    if view.problem == BUSY and not view.has_data:
        raise RateLimited(60 if limited else 30)  # nothing stored to serve while the budget is out
    if view.problem and not view.has_data:
        raise HTTPException(503, "NVD could not be reached and nothing is stored for this keyword.")
    return {
        "keyword": view.keyword,
        "total_results": view.total_results,
        "retrieved_at": _iso(view.retrieved_at),
        "stale": view.stale,
        "problem": view.problem,
        "source_url": view.source_url,
        "results": [
            {
                "cve_id": h["cve_id"],
                "published_at": h["published_at"],
                "description": h["description"],
            }
            for h in view.hits
        ],
    }
