"""Keyword search over the local NVD copy (Design-v3 §7.10, §13.2): the JSON API.

Both endpoints read stored data only. No call leaves the process, so there is no busy state and no
keyword-specific rate limit (§13.3). The `/search` page renders the same data in `routes_search`."""

import asyncio
from datetime import UTC, datetime
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Query, Request

from secbrief.aliases import expand_query
from secbrief.keyword import check_keyword
from secbrief.services.nvd_search import (
    API_LIMIT,
    api_status,
    index_info,
    keyword_ids,
    search_nvd,
)

router = APIRouter()
MAX_SUMMARY_KEYWORDS = 20  # Design-v2 §8.5
NVD_SEARCH_URL = "https://nvd.nist.gov/vuln/search/results"


def _eligible(raw: str, param: str) -> str:
    kw, reason = check_keyword(raw)
    if kw is None:
        raise HTTPException(400, f"Parameter '{param}': {reason}")  # names the parameter only
    return kw


@router.get("/api/v1/keyword/summary")
async def keyword_summary(
    request: Request, k: Annotated[list[str] | None, Query()] = None
) -> dict[str, Any]:
    """Watchlist summaries for up to 20 keywords, from the local copy. `refresh_due` is always
    false (kept for compatibility: nothing is refreshed per keyword any more)."""
    k = k or []
    if not k:
        raise HTTPException(400, "Parameter 'k' is required: repeat it for each keyword.")
    if len(k) > MAX_SUMMARY_KEYWORDS:
        raise HTTPException(400, f"Parameter 'k' accepts at most {MAX_SUMMARY_KEYWORDS} keywords.")
    wanted = list(dict.fromkeys(_eligible(raw, "k") for raw in k))
    engine = request.app.state.engine
    index = await asyncio.to_thread(index_info, engine, datetime.now(UTC))
    ids = await asyncio.to_thread(keyword_ids, engine, wanted, request.app.state.aliases)
    held = index["records_held"] > 0  # "cached" once the index holds records
    return {
        "index": index,
        "summaries": [
            {
                "keyword": kw,
                "cached": held,
                "retrieved_at": index["last_success_at"],
                "refresh_due": False,
                "cve_ids": ids[kw],
            }
            for kw in wanted
        ],
    }


@router.get("/api/v1/keyword")
async def keyword_api(request: Request, q: str = "") -> dict[str, Any]:
    kw = _eligible(q, "q")
    engine = request.app.state.engine
    index = await asyncio.to_thread(index_info, engine, datetime.now(UTC))
    aliases = request.app.state.aliases
    total, rows = await asyncio.to_thread(search_nvd, engine, kw, limit=API_LIMIT, aliases=aliases)
    hits = [
        {
            "cve_id": r["cve_id"],
            "published_at": r["published_at"],
            "description": r["description"],
            "cvss_severity": r["cvss_severity"],
        }
        for r in rows
    ]
    return {
        "keyword": kw,
        "also_searched": list(expand_query(kw, aliases).also_searched),
        "total_results": total,
        "retrieved_at": index["last_success_at"],
        "stale": index["stale"],
        "status": api_status(index),
        "index": index,
        "hits": hits,
        # Kept from the unreleased v2 response so nothing already written against it breaks.
        "results": [{k: h[k] for k in ("cve_id", "published_at", "description")} for h in hits],
        "problem": None,
        "source_url": f"{NVD_SEARCH_URL}?{urlencode({'query': kw, 'search_type': 'all'})}",
    }
