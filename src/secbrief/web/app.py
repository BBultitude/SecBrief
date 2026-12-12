"""FastAPI application factory."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import Engine, text

from secbrief.config import Settings
from secbrief.storage.db import open_db
from secbrief.web.errors import register_error_handlers
from secbrief.web.ratelimit import RateLimiter, RateLimitMiddleware
from secbrief.web.sanitise import vendor_html
from secbrief.web.security import SecurityHeadersMiddleware

WEB_DIR = Path(__file__).parent


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.engine = open_db(settings.data_dir)
        yield
        app.state.engine.dispose()

    # API docs are not part of the design; keep the public surface to designed routes only.
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.limiter = RateLimiter(settings.rate_limit_per_min)
    app.state.miss_limiter = RateLimiter(settings.lookup_miss_limit_per_min)
    templates = Jinja2Templates(directory=WEB_DIR / "templates")  # autoescape on for .html
    templates.env.filters["vendor_html"] = vendor_html
    app.state.templates = templates

    register_error_handlers(app)
    # Added last = outermost: headers are applied to rate-limit responses too.
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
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
