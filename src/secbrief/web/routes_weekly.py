"""Weekly summary (TASK-038): the last 7 days of KEV additions and related signals on one printable
page. Stored data only, no upstream call; a short in-memory cache keeps the Pi light."""

import asyncio
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, Response

from secbrief.storage.datasets import EPSS_JOB, KEV_JOB, SOON_DAYS, Datasets
from secbrief.web.due import due_status
from secbrief.web.routes_exploited import _stale

router = APIRouter()
WEEK_DAYS = 7
CACHE_TTL_S = 300
ACSC_SOURCE = "acsc-alerts"  # the feed id in config/feeds.yaml; empty state if it is disabled
TOP_VENDORS = 5
SHOWN_ADDITIONS = 25
MOVERS_SHOWN = 10
ALERTS_SHOWN = 5
BOTH_WEEKS_LIMIT = 5000  # 14 days of KEV additions; the whole catalogue is about 1,800 rows


def _now() -> datetime:
    return datetime.now(UTC)  # a seam so tests can drive the week boundaries with the shared clock


def build(request: Request) -> dict[str, Any]:
    """Everything the page shows, read from the local database (runs in a worker thread)."""
    ds: Datasets = request.app.state.datasets
    settings = request.app.state.settings
    today = _now().astimezone(ZoneInfo(settings.display_tz)).date()
    # This week: the 7 display-time-zone dates ending today; the week before: the 7 dates before.
    since = today - timedelta(days=WEEK_DAYS - 1)
    prev_since = since - timedelta(days=WEEK_DAYS)
    both = ds.kev_since(prev_since, limit=BOTH_WEEKS_LIMIT)
    added = [r for r in both if r["date_added"] >= since.isoformat()]
    previous = [r for r in both if r["date_added"] < since.isoformat()]
    kinds = Counter((due_status(r["due_date"], today) or {}).get("kind") for r in added)
    vendors = Counter(r["vendor"] for r in added if r["vendor"])
    movers = ds.epss_movers(settings.epss_mover_threshold, MOVERS_SHOWN)
    alerts = request.app.state.news_store.list_items(source=ACSC_SOURCE, per_page=ALERTS_SHOWN)
    kev_synced, epss_synced = ds.last_sync(KEV_JOB), ds.last_sync(EPSS_JOB)
    return {
        "since": since.isoformat(),
        "until": today.isoformat(),
        "added": added[:SHOWN_ADDITIONS],
        "added_total": len(added),
        "prev_added_total": len(previous),
        "prev_ransomware": sum(1 for r in previous if r["known_ransomware_use"] == "Known"),
        "has_history": kev_synced is not None,
        "counts": {
            "ransomware": sum(1 for r in added if r["known_ransomware_use"] == "Known"),
            "overdue": kinds["overdue"],
            "soon": kinds["soon"],
        },
        "vendors": vendors.most_common(TOP_VENDORS),
        "movers": movers,
        "trending": ds.trending_cves(),
        "alerts": alerts.items,
        "kev_synced": kev_synced,
        "epss_synced": epss_synced,
        "kev_stale": _stale(KEV_JOB, kev_synced),
        "epss_stale": _stale(EPSS_JOB, epss_synced),
        "soon_days": SOON_DAYS,
        "threshold": settings.epss_mover_threshold,
    }


@router.get("/weekly", response_class=HTMLResponse)
async def weekly(request: Request) -> Response:
    cached = getattr(request.app.state, "weekly_cache", None)
    if cached and time.monotonic() - cached[0] < CACHE_TTL_S:
        ctx = cached[1]
    else:
        ctx = await asyncio.to_thread(build, request)
        request.app.state.weekly_cache = (time.monotonic(), ctx)
    return request.app.state.templates.TemplateResponse(request, "weekly.html", ctx)  # type: ignore[no-any-return]
