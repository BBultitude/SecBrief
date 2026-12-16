"""`GET /search?q=` and `GET /api/v1/search?q=`: four groups from local data only (Design-v3 FR-06).

Stored CVEs, Known exploited (KEV), News and All CVEs (the local NVD copy), with product aliases
applied to each. A query that is only a CVE ID redirects to that CVE (the header box serves lookup
and search). The page and the JSON endpoint share `gather`, so they cannot disagree."""

import asyncio
import html
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from secbrief.aliases import expand_query
from secbrief.cve_id import cve_path, normalise_cve_id
from secbrief.keyword import check_keyword
from secbrief.services.nvd_search import index_info, nvd_by_id, search_nvd
from secbrief.services.search import CVE_LIMIT, MAX_QUERY, search_cves
from secbrief.storage.timeutil import to_utc_iso
from secbrief.web.highlight import terms_of
from secbrief.web.routes_news import news_store

router = APIRouter()
NEWS_LIMIT = 10
EXCERPT = 240


def _excerpt(text: str | None) -> str:
    text = " ".join(html.unescape(text or "").split())
    return text if len(text) <= EXCERPT else text[: EXCERPT - 1].rsplit(" ", 1)[0] + "…"


def _checked(q: str) -> str:
    if len(q) > MAX_QUERY:
        raise HTTPException(400, f"Search text must be at most {MAX_QUERY} characters.")
    return q.strip()


async def gather(request: Request, q: str) -> dict[str, Any]:
    """Every group for a non-empty, trimmed `q`, read from the local database (no network call)."""
    engine = request.app.state.engine
    aliases = request.app.state.aliases
    expansion = expand_query(q, aliases)
    total_cves, cves = await asyncio.to_thread(search_cves, engine, q, CVE_LIMIT, aliases)
    total_kev, kev = await asyncio.to_thread(
        request.app.state.datasets.search_kev, expansion.alternatives
    )
    news = await asyncio.to_thread(
        news_store(request).list_items, q=q, per_page=NEWS_LIMIT, aliases=aliases
    )
    index = await asyncio.to_thread(index_info, engine, datetime.now(UTC))
    keyword, keyword_note = check_keyword(q)
    nvd: dict[str, Any] | None = None
    if keyword:
        total, hits = await asyncio.to_thread(
            search_nvd, engine, keyword, exclude={r["cve_id"] for r in cves}, aliases=aliases
        )
        nvd = {"total": total, "hits": hits}
    return {
        "cves": cves,
        "total_cves": total_cves,
        "kev": kev,
        "total_kev": total_kev,
        "news": news,
        "index": index,
        "keyword": keyword,  # None: the text is not eligible for an NVD index search
        "keyword_note": keyword_note,
        "nvd": nvd,
        "also_searched": list(expansion.also_searched),
        "terms": terms_of(expansion.alternatives),
    }


@router.get("/search", response_class=HTMLResponse)
async def search(request: Request, q: str = "") -> Response:
    q = _checked(q)
    if cve_id := normalise_cve_id(q):  # the header search box serves both lookup and search
        return RedirectResponse(cve_path(cve_id), status_code=303)
    ctx: dict[str, Any] = {"q": q}
    if q:
        g = await gather(request, q)
        index = g["index"]
        updated = (
            datetime.fromisoformat(index["last_success_at"]) if index["last_success_at"] else None
        )
        nvd = g["nvd"]
        if nvd is not None:
            nvd = {
                "total": nvd["total"],
                "hits": [
                    {
                        **h,
                        "excerpt": _excerpt(h["description"]),
                        "published": datetime.fromisoformat(h["published_at"]),
                    }
                    for h in nvd["hits"]
                ],
                "index": index,
                "updated": updated,
            }
        ctx |= {
            "cves": [
                {
                    **r,
                    "excerpt": _excerpt(r["description"]),
                    "published": datetime.fromisoformat(r["published_at"])
                    if r["published_at"]
                    else None,
                }
                for r in g["cves"]
            ],
            "total_cves": g["total_cves"],
            "kev": g["kev"],
            "total_kev": g["total_kev"],
            "news": g["news"],
            "keyword": g["keyword"],
            "keyword_note": g["keyword_note"],
            "nvd": nvd,  # the All CVEs (NVD index) group; None when the text is not eligible
            "also_searched": g["also_searched"],
            "hl": g["terms"],
        }
    return request.app.state.templates.TemplateResponse(request, "search.html", ctx)  # type: ignore[no-any-return]


@router.get("/api/v1/search")
async def search_api(request: Request, q: str = "") -> dict[str, Any]:
    """The same four groups as the page, as plain text (Design-v3 §13.2)."""
    q = _checked(q)
    if not q:
        raise HTTPException(400, "Parameter 'q' is required.")
    g = await gather(request, q)
    stored = [
        {"cve_id": r["cve_id"], "published_at": r["published_at"], "description": r["description"]}
        for r in g["cves"]
    ]
    kev = [
        {
            "cve_id": r["cve_id"],
            "vendor": r["vendor"],
            "product": r["product"],
            "name": r["name"],
            "date_added": r["date_added"],
            "due_date": r["due_date"],
        }
        for r in g["kev"]
    ]
    news = [
        {
            "title": it["title"],
            "url": it["canonical_url"],
            "source": it["source_name"],
            "published_at": to_utc_iso(it["published_at"]),
        }
        for it in g["news"].items
    ]
    nvd = g["nvd"]
    nvd_items = (
        [
            {
                "cve_id": h["cve_id"],
                "published_at": h["published_at"],
                "cvss_severity": h["cvss_severity"],
                "cvss_score": h["cvss_score"],
                "description": h["description"],
            }
            for h in nvd["hits"]
        ]
        if nvd
        else []
    )
    nvd_total = nvd["total"] if nvd else 0
    if (cve_id := normalise_cve_id(q)) and not any(r["cve_id"] == cve_id for r in g["cves"]):
        # §8.5: a query that is an id is answered from the NVD index when it is not stored
        row = await asyncio.to_thread(nvd_by_id, request.app.state.engine, cve_id)
        if row:
            nvd_items, nvd_total = [row], 1
    return {
        "query": q,
        "also_searched": g["also_searched"],
        "index": g["index"],
        "groups": {
            "stored_cves": {"total": g["total_cves"], "items": stored},
            "kev": {"total": g["total_kev"], "items": kev},
            "news": {"total": g["news"].total, "items": news},
            "nvd_index": {
                "eligible": g["keyword"] is not None,
                "reason": g["keyword_note"],
                "total": nvd_total,
                "items": nvd_items,
            },
        },
    }
