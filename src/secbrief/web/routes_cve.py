"""Dashboard lookup box, CVE detail page (with HTMX progressive section), and CVE JSON API."""

import asyncio
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from secbrief.connectors.errors import CveNotFound
from secbrief.cve_id import cve_path, normalise_cve_id
from secbrief.services.lookup import CanonicalUnavailable, CveView, LookupService
from secbrief.services.platforms import FAMILY_ORDER
from secbrief.web.ratelimit import enforce_lookup_miss
from secbrief.web.routes_exploited import latest_kev
from secbrief.web.routes_news import headlines

router = APIRouter()
BAD_ID = "Invalid CVE ID. Expected format: CVE-YYYY-NNNN (for example CVE-2021-44228)."
NVD = "nvd"
# Sources whose data is not rendered in the platforms section (everything else is).
NON_PLATFORM_SOURCES = frozenset({"cve.org", "nvd", "epss"})
PLATFORM_CHOICES = (*FAMILY_ORDER, "other")
MAX_PLATFORM_VALUES = 20


def platform_filter(platform: Annotated[list[str] | None, Query()] = None) -> tuple[str, ...]:
    """`?platform=windows,redhat` (or the parameter repeated, as a form sends it). Empty means all.
    Returned in page order. An unknown family is a 400, like the other filters."""
    parts = [
        x.strip().lower()
        for value in (platform or [])[:MAX_PLATFORM_VALUES]
        for x in value.split(",")
    ]
    parts = [x for x in parts if x]
    bad = [x for x in parts if x not in PLATFORM_CHOICES]
    if bad or len(parts) > len(PLATFORM_CHOICES) * 2:
        raise HTTPException(
            400, "Parameter 'platform' accepts: " + ", ".join(PLATFORM_CHOICES) + "."
        )
    return tuple(f for f in PLATFORM_CHOICES if f in parts)


def _valid_id(raw: str) -> str:
    cve_id = normalise_cve_id(raw)
    if cve_id is None:
        raise HTTPException(400, BAD_ID)
    return cve_id


def _svc(request: Request) -> LookupService:
    svc: LookupService = request.app.state.lookup
    return svc


async def _load(request: Request, cve_id: str, *, wait: bool) -> CveView:
    """Cached view, refreshing from upstream first when due. `wait=False` fetches only CVE.org
    here; slower sources are then loaded by the HTMX section request."""
    svc = _svc(request)
    view = await asyncio.to_thread(svc.view, cve_id)  # read once: `due` reuses it
    if await asyncio.to_thread(svc.due, cve_id, view):
        enforce_lookup_miss(request)  # only lookups that trigger upstream calls are counted
        try:
            await svc.refresh(cve_id, enrichment=wait)
        except CveNotFound:
            raise HTTPException(404, "CVE not found in the CVE List.") from None
        except CanonicalUnavailable:
            raise HTTPException(
                503, "The CVE record could not be retrieved and nothing is cached yet."
            ) from None
        view = await asyncio.to_thread(svc.view, cve_id)  # re-read: the refresh changed it
    if view is None:  # defensive: refresh succeeded but nothing stored
        raise HTTPException(503, "The CVE record could not be retrieved.")
    return view


@router.get("/", response_class=HTMLResponse)
async def index(request: Request) -> Response:
    ctx = {"headlines": await headlines(request), "kev": await latest_kev(request)}
    return request.app.state.templates.TemplateResponse(request, "index.html", ctx)  # type: ignore[no-any-return]


@router.get("/lookup")
def lookup(cve: str = Query("")) -> RedirectResponse:
    return RedirectResponse(cve_path(_valid_id(cve)), status_code=303)


@router.get("/watchlist", response_class=HTMLResponse)
def watchlist(request: Request) -> Response:
    """Static shell: the list itself lives in the visitor's browser and is never sent here."""
    threshold = request.app.state.settings.epss_mover_threshold
    return request.app.state.templates.TemplateResponse(  # type: ignore[no-any-return]
        request, "watchlist.html", {"threshold": threshold}
    )


@router.get("/cve/{cve_id}", response_class=HTMLResponse)
async def cve_page(
    request: Request,
    cve_id: str,
    wait: bool = False,
    plat: tuple[str, ...] = Depends(platform_filter),
) -> Response:
    cve_id = _valid_id(cve_id)
    view = await _load(request, cve_id, wait=wait)
    due = await asyncio.to_thread(_svc(request).due, cve_id, view)
    return request.app.state.templates.TemplateResponse(  # type: ignore[no-any-return]
        request,
        "cve.html",
        {
            "v": view,
            "pending": not wait and NVD in due,
            "pending_platforms": not wait and bool(set(due) - NON_PLATFORM_SOURCES),
            "plat": plat,
        },
    )


async def _section(
    request: Request, cve_id: str, template: str, plat: tuple[str, ...] = ()
) -> Response:
    cve_id = _valid_id(cve_id)
    svc = _svc(request)
    if await asyncio.to_thread(svc.view, cve_id) is None:
        raise HTTPException(404, "CVE not found.")  # never queries upstreams for uncached CVEs
    await svc.refresh_enrichment(cve_id)  # all due sources; concurrent section requests share it
    view = await asyncio.to_thread(svc.view, cve_id)
    return request.app.state.templates.TemplateResponse(  # type: ignore[no-any-return]
        request, template, {"v": view, "plat": plat}
    )


@router.get("/cve/{cve_id}/section/nvd", response_class=HTMLResponse)
async def nvd_section(request: Request, cve_id: str) -> Response:
    return await _section(request, cve_id, "partials/nvd.html")


@router.get("/cve/{cve_id}/section/platforms", response_class=HTMLResponse)
async def platforms_section(
    request: Request, cve_id: str, plat: tuple[str, ...] = Depends(platform_filter)
) -> Response:
    return await _section(request, cve_id, "partials/platforms.html", plat)


def _iso(value: Any) -> str | None:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if value else None


MAX_SUMMARY_IDS = 50  # Design-v1 §9: request limit for the watchlist summary


@router.get("/api/v1/cve/summary")
async def cve_summary(request: Request, ids: str = Query("")) -> dict[str, Any]:
    """Watchlist summaries for up to 50 CVE ids (comma separated). Read-only: cached data only.
    Registered before `/api/v1/cve/{cve_id}` so "summary" is not taken as an id."""
    raw = [part for part in ids.split(",") if part.strip()]
    if not raw:
        raise HTTPException(400, "Parameter 'ids' is required: a comma-separated list of CVE ids.")
    if len(raw) > MAX_SUMMARY_IDS:
        raise HTTPException(400, f"Parameter 'ids' accepts at most {MAX_SUMMARY_IDS} CVE ids.")
    wanted = list(dict.fromkeys(_valid_id(part) for part in raw))
    svc = _svc(request)
    summaries = await asyncio.to_thread(lambda: [svc.summary(i) for i in wanted])
    return {
        "epss_threshold": request.app.state.settings.epss_mover_threshold,
        "summaries": summaries,
    }


@router.get("/api/v1/cve/{cve_id}")
async def cve_api(request: Request, cve_id: str) -> dict[str, Any]:
    v = await _load(request, _valid_id(cve_id), wait=True)
    return {
        "cve_id": v.cve_id,
        "state": v.state,
        "description": v.description,
        "cna": v.cna,
        "published_at": _iso(v.published_at),
        "last_modified_at": _iso(v.last_modified_at),
        "cached_at": _iso(v.cached_at),
        "stale": v.stale,
        "metrics": v.metrics,
        "cwes": v.cwes,
        "references": v.references,
        "platforms": v.platforms,
        "advisories": v.advisories,
        "cna_affected": v.cna_affected,
        "cna_affected_truncated": v.cna_affected_truncated,
        "source_status": {
            s.source_id: {
                "status": "busy"
                if s.busy
                else ("stale" if s.stale else ("ok" if s.status == "ok" else "unavailable")),
                "source_url": s.source_url,
                "retrieved_at": _iso(s.retrieved_at),
            }
            for s in v.sources.values()
        },
    }
