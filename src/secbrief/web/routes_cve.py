"""Dashboard lookup box, CVE detail page (with HTMX progressive section), and CVE JSON API."""

import asyncio
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from secbrief.connectors.errors import CveNotFound
from secbrief.cve_id import normalise_cve_id
from secbrief.services.lookup import CanonicalUnavailable, CveView, LookupService
from secbrief.web.ratelimit import enforce_lookup_miss

router = APIRouter()
BAD_ID = "Invalid CVE ID. Expected format: CVE-YYYY-NNNN (for example CVE-2021-44228)."
NVD = "nvd"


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
    if await asyncio.to_thread(svc.due, cve_id):
        enforce_lookup_miss(request)  # only lookups that trigger upstream calls are counted
        try:
            await svc.refresh(cve_id, enrichment=wait)
        except CveNotFound:
            raise HTTPException(404, "CVE not found in the CVE List.") from None
        except CanonicalUnavailable:
            raise HTTPException(
                503, "The CVE record could not be retrieved and nothing is cached yet."
            ) from None
    view = await asyncio.to_thread(svc.view, cve_id)
    if view is None:  # defensive: refresh succeeded but nothing stored
        raise HTTPException(503, "The CVE record could not be retrieved.")
    return view


@router.get("/", response_class=HTMLResponse)
def index(request: Request) -> Response:
    return request.app.state.templates.TemplateResponse(request, "index.html", {})  # type: ignore[no-any-return]


@router.get("/lookup")
def lookup(cve: str = Query("")) -> RedirectResponse:
    return RedirectResponse(f"/cve/{_valid_id(cve)}", status_code=303)


@router.get("/cve/{cve_id}", response_class=HTMLResponse)
async def cve_page(request: Request, cve_id: str, wait: bool = False) -> Response:
    cve_id = _valid_id(cve_id)
    view = await _load(request, cve_id, wait=wait)
    pending = not wait and NVD in await asyncio.to_thread(_svc(request).due, cve_id, view)
    return request.app.state.templates.TemplateResponse(  # type: ignore[no-any-return]
        request, "cve.html", {"v": view, "pending": pending}
    )


@router.get("/cve/{cve_id}/section/nvd", response_class=HTMLResponse)
async def nvd_section(request: Request, cve_id: str) -> Response:
    cve_id = _valid_id(cve_id)
    svc = _svc(request)
    if await asyncio.to_thread(svc.view, cve_id) is None:
        raise HTTPException(404, "CVE not found.")  # never queries NVD for uncached CVEs
    await svc.refresh_enrichment(cve_id)
    view = await asyncio.to_thread(svc.view, cve_id)
    return request.app.state.templates.TemplateResponse(  # type: ignore[no-any-return]
        request, "partials/nvd.html", {"v": view}
    )


def _iso(value: Any) -> str | None:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if value else None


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
