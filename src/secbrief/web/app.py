"""FastAPI application factory."""

import asyncio
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import httpx
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import Engine, text

from secbrief.aliases import load_aliases
from secbrief.config import Settings, retired_in_use
from secbrief.connectors.alpine import AlpineCveConnector, AlpineSecdbConnector
from secbrief.connectors.amazon import AmazonAlasConnector, AmazonCveConnector
from secbrief.connectors.budget import nvd_budget
from secbrief.connectors.client import LOOKUP_TIMEOUT_S, SCHEDULED_TIMEOUT_S
from secbrief.connectors.cveorg import CveOrgConnector
from secbrief.connectors.debian import (
    DEBIAN_TIMEOUT_S,
    DebianCveConnector,
    DebianTrackerConnector,
)
from secbrief.connectors.epss import EpssBulkConnector, EpssConnector
from secbrief.connectors.kev import KevConnector
from secbrief.connectors.lifecycle import LifecycleConnector, load_overrides, overrides_path
from secbrief.connectors.msrc import MsrcConnector, msrc_budget
from secbrief.connectors.nvd import NvdConnector
from secbrief.connectors.nvd_list import NvdListConnector
from secbrief.connectors.photon import PhotonConnector, photon_budget
from secbrief.connectors.redhat import RedHatConnector, redhat_budget
from secbrief.connectors.suse import SuseConnector, suse_budget
from secbrief.connectors.ubuntu import UbuntuConnector, ubuntu_budget
from secbrief.news.feeds import feeds_path, load_feeds
from secbrief.news.ingester import NewsIngester, build_client
from secbrief.news.store import NewsStore
from secbrief.scheduler.runner import Scheduler
from secbrief.services.jobs import register_jobs
from secbrief.services.lookup import LookupService
from secbrief.services.nvd_sync import NvdSyncService
from secbrief.services.platforms import (
    ALPINE_NOTE_TEXT,
    AMAZON_NOTE_TEXT,
    APPLIANCE_TEXT,
    EOL_TEXT,
    FAMILY_LABELS,
    FAMILY_ORDER,
    RASPBERRY_PI_TEXT,
    RHEL_STREAMS_TEXT,
    SUSE_SCOPE_TEXT,
    display_name,
)
from secbrief.storage.alpine import AlpineStore
from secbrief.storage.amazon import AmazonStore
from secbrief.storage.datasets import Datasets
from secbrief.storage.db import open_db
from secbrief.storage.debian import DebianStore
from secbrief.storage.lifecycle import LifecycleStore
from secbrief.storage.nvd_mirror import NvdMirrorStore
from secbrief.web.cvss import cvss_plain
from secbrief.web.due import due_status
from secbrief.web.errors import register_error_handlers
from secbrief.web.highlight import highlight
from secbrief.web.ratelimit import RateLimiter, RateLimitMiddleware
from secbrief.web.routes_cve import router as cve_router
from secbrief.web.routes_exploited import router as exploited_router
from secbrief.web.routes_keyword import router as keyword_router
from secbrief.web.routes_news import router as news_router
from secbrief.web.routes_search import router as search_router
from secbrief.web.routes_seo import router as seo_router
from secbrief.web.routes_sources import router as sources_router
from secbrief.web.routes_weekly import router as weekly_router
from secbrief.web.sanitise import plain_code, plain_text, vendor_html
from secbrief.web.security import SecurityHeadersMiddleware

WEB_DIR = Path(__file__).parent


def create_app(
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    *,
    run_scheduler: bool = False,
) -> FastAPI:
    """`transport` is a test seam: replaces the network for all upstream connectors.
    `run_scheduler` starts the in-process jobs; only the production factory enables it."""
    settings = settings or Settings.from_env()
    for name in retired_in_use(os.environ):
        logging.getLogger("secbrief").warning("%s is retired and ignored (Design-v3 §7.9)", name)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        load_overrides(
            overrides_path(settings.data_dir)
        )  # an invalid overrides file stops start-up
        feeds = load_feeds(feeds_path(settings.data_dir))  # so does an invalid feeds file
        app.state.aliases = load_aliases(settings.data_dir)  # and an invalid aliases file
        app.state.engine = open_db(settings.data_dir)
        datasets = app.state.datasets = Datasets(app.state.engine)
        debian = DebianStore(app.state.engine)
        alpine, amazon = AlpineStore(app.state.engine), AmazonStore(app.state.engine)
        nvd_bud = nvd_budget(settings.nvd_api_key)
        clients = {
            "cve": CveOrgConnector.build_client(timeout_s=LOOKUP_TIMEOUT_S, transport=transport),
            "nvd": NvdConnector.build_client(
                nvd_bud, timeout_s=LOOKUP_TIMEOUT_S, transport=transport
            ),
            # Shares the NVD budget but always leaves lookups headroom (Design-v3 §7.2).
            "nvd_sync": NvdListConnector.build_client(
                nvd_bud,
                timeout_s=SCHEDULED_TIMEOUT_S,
                transport=transport,
                reserve=25 if settings.nvd_api_key else 2,
            ),
            "msrc": MsrcConnector.build_client(
                msrc_budget(), timeout_s=LOOKUP_TIMEOUT_S, transport=transport
            ),
            "ubuntu": UbuntuConnector.build_client(
                ubuntu_budget(), timeout_s=LOOKUP_TIMEOUT_S, transport=transport
            ),
            "redhat": RedHatConnector.build_client(
                redhat_budget(), timeout_s=LOOKUP_TIMEOUT_S, transport=transport
            ),
            "suse": SuseConnector.build_client(
                suse_budget(), timeout_s=LOOKUP_TIMEOUT_S, transport=transport
            ),
            "photon": PhotonConnector.build_client(
                photon_budget(), timeout_s=LOOKUP_TIMEOUT_S, transport=transport
            ),
            "alpine": AlpineSecdbConnector.build_client(
                timeout_s=SCHEDULED_TIMEOUT_S, transport=transport
            ),
            "amazon": AmazonAlasConnector.build_client(
                timeout_s=SCHEDULED_TIMEOUT_S, transport=transport
            ),
            "debian": DebianTrackerConnector.build_client(
                timeout_s=DEBIAN_TIMEOUT_S, transport=transport
            ),
            "epss": EpssConnector.build_client(timeout_s=LOOKUP_TIMEOUT_S, transport=transport),
            "epss_bulk": EpssBulkConnector.build_client(
                timeout_s=SCHEDULED_TIMEOUT_S, transport=transport
            ),
            "kev": KevConnector.build_client(timeout_s=SCHEDULED_TIMEOUT_S, transport=transport),
            "eol": LifecycleConnector.build_client(
                timeout_s=SCHEDULED_TIMEOUT_S, transport=transport
            ),
            "news": build_client(feeds, transport),
        }
        app.state.clients = clients  # read by tests that check each client's timeout
        app.state.lookup = lookup = LookupService(
            app.state.engine,
            CveOrgConnector(clients["cve"]),
            [
                NvdConnector(clients["nvd"], settings.nvd_api_key),
                MsrcConnector(clients["msrc"]),
                DebianCveConnector(debian),
                UbuntuConnector(clients["ubuntu"]),
                RedHatConnector(clients["redhat"]),
                SuseConnector(clients["suse"]),
                PhotonConnector(clients["photon"]),
                AlpineCveConnector(alpine),
                AmazonCveConnector(amazon),
                EpssConnector(clients["epss"], datasets),
            ],
            ttl=timedelta(hours=settings.cve_cache_ttl_hours),
        )
        news_store = NewsStore(app.state.engine)
        app.state.news_store = news_store
        app.state.news = news = NewsIngester(
            news_store, clients["news"], feeds, settings.news_group_similarity
        )
        # Apply feeds.yaml now so /sources and /news filters match it straight after a restart,
        # not only after the next poll.
        await asyncio.to_thread(news_store.sync_sources, feeds)
        scheduler = Scheduler(app.state.engine)
        if run_scheduler:
            register_jobs(
                scheduler,
                KevConnector(clients["kev"], datasets),
                EpssBulkConnector(clients["epss_bulk"], datasets),
                LifecycleConnector(
                    clients["eol"], LifecycleStore(app.state.engine), settings.data_dir
                ),
                DebianTrackerConnector(clients["debian"], debian),
                datasets,
                lookup,
                settings.kev_window_days,
                alpine=AlpineSecdbConnector(clients["alpine"], alpine),
                amazon=AmazonAlasConnector(clients["amazon"], amazon),
                news=news,
                news_store=news_store,
                news_poll_minutes=settings.news_poll_minutes,
                news_retention_days=settings.news_retention_days,
                nvd=NvdSyncService(
                    NvdListConnector(clients["nvd_sync"], settings.nvd_api_key),
                    NvdMirrorStore(app.state.engine),
                    nvd_bud,
                    clients["nvd_sync"].reserve,
                    scheduler.heavy_lock,
                ),
                nvd_sync_hours=settings.nvd_sync_hours,
            )
            scheduler.start()
        yield
        scheduler.shutdown()
        for client in clients.values():
            await client.aclose()
        app.state.engine.dispose()

    # API docs are not part of the design; keep the public surface to designed routes only.
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.limiter = RateLimiter(settings.rate_limit_per_min)
    app.state.miss_limiter = RateLimiter(settings.lookup_miss_limit_per_min)
    templates = Jinja2Templates(directory=WEB_DIR / "templates")  # autoescape on for .html
    templates.env.filters["vendor_html"] = vendor_html
    templates.env.filters["plain_code"] = plain_code
    templates.env.filters["plain_text"] = plain_text
    templates.env.filters["highlight"] = highlight
    templates.env.filters["cvss_plain"] = cvss_plain
    templates.env.globals.update(
        EOL_TEXT=EOL_TEXT,
        FAMILY_ORDER=FAMILY_ORDER,
        FAMILY_LABELS=FAMILY_LABELS,
        display_name=display_name,
        APPLIANCE_TEXT=APPLIANCE_TEXT,
        RASPBERRY_PI_TEXT=RASPBERRY_PI_TEXT,
        RHEL_STREAMS_TEXT=RHEL_STREAMS_TEXT,
        SUSE_SCOPE_TEXT=SUSE_SCOPE_TEXT,
        ALPINE_NOTE_TEXT=ALPINE_NOTE_TEXT,
        AMAZON_NOTE_TEXT=AMAZON_NOTE_TEXT,
    )
    tz = ZoneInfo(settings.display_tz)
    templates.env.globals["PUBLIC_URL"] = settings.public_url
    templates.env.filters["local_time"] = lambda d: (
        d.astimezone(tz).strftime("%Y-%m-%d %H:%M %Z") if isinstance(d, datetime) else ""
    )
    templates.env.filters["is_today"] = lambda d: (
        isinstance(d, datetime) and d.astimezone(tz).date() == datetime.now(tz).date()
    )
    templates.env.filters["due_status"] = lambda d: due_status(d, datetime.now(tz).date())
    app.state.templates = templates

    register_error_handlers(app)
    # Added last = outermost: headers are applied to rate-limit responses too.
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(cve_router)
    app.include_router(exploited_router)
    app.include_router(keyword_router)
    app.include_router(news_router)
    app.include_router(search_router)
    app.include_router(seo_router)
    app.include_router(sources_router)
    app.include_router(weekly_router)
    app.mount("/static", StaticFiles(directory=WEB_DIR / "static"), name="static")

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        engine: Engine = app.state.engine
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception:
            return JSONResponse({"status": "error"}, status_code=503)
        return JSONResponse({"status": "ok"})

    return app


def create_production_app() -> FastAPI:
    """Uvicorn factory: the real app, with the scheduler running."""
    return create_app(run_scheduler=True)
