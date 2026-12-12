"""FastAPI application factory."""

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

from secbrief.config import Settings
from secbrief.connectors.budget import nvd_budget
from secbrief.connectors.cveorg import CveOrgConnector
from secbrief.connectors.nvd import NvdConnector
from secbrief.services.lookup import LookupService
from secbrief.storage.db import open_db
from secbrief.web.errors import register_error_handlers
from secbrief.web.ratelimit import RateLimiter, RateLimitMiddleware
from secbrief.web.routes_cve import router as cve_router
from secbrief.web.sanitise import vendor_html
from secbrief.web.security import SecurityHeadersMiddleware

WEB_DIR = Path(__file__).parent


def create_app(
    settings: Settings | None = None, transport: httpx.AsyncBaseTransport | None = None
) -> FastAPI:
    """`transport` is a test seam: replaces the network for all upstream connectors."""
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.engine = open_db(settings.data_dir)
        cve_client = CveOrgConnector.build_client(transport=transport)
        nvd_client = NvdConnector.build_client(
            nvd_budget(settings.nvd_api_key), transport=transport
        )
        app.state.lookup = LookupService(
            app.state.engine,
            CveOrgConnector(cve_client),
            [NvdConnector(nvd_client, settings.nvd_api_key)],
            ttl=timedelta(hours=settings.cve_cache_ttl_hours),
        )
        yield
        await cve_client.aclose()
        await nvd_client.aclose()
        app.state.engine.dispose()

    # API docs are not part of the design; keep the public surface to designed routes only.
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.limiter = RateLimiter(settings.rate_limit_per_min)
    app.state.miss_limiter = RateLimiter(settings.lookup_miss_limit_per_min)
    templates = Jinja2Templates(directory=WEB_DIR / "templates")  # autoescape on for .html
    templates.env.filters["vendor_html"] = vendor_html
    tz = ZoneInfo(settings.display_tz)
    templates.env.filters["local_time"] = lambda d: (
        d.astimezone(tz).strftime("%Y-%m-%d %H:%M %Z") if isinstance(d, datetime) else ""
    )
    app.state.templates = templates

    register_error_handlers(app)
    # Added last = outermost: headers are applied to rate-limit responses too.
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(cve_router)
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
