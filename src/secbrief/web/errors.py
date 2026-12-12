"""Friendly HTML errors for pages and the JSON error format for the API (Design-v1 §12.3)."""

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request

from secbrief.web.security import SECURITY_HEADERS

_INFO = {
    400: ("invalid_request", "Invalid request"),
    404: ("not_found", "Not found"),
    405: ("method_not_allowed", "Method not allowed"),
    429: ("rate_limited", "Too many requests"),
    500: ("internal_error", "Something went wrong"),
    503: ("upstream_unavailable", "Data sources unavailable"),
}


class RateLimited(Exception):
    def __init__(self, retry_after: int) -> None:
        self.retry_after = retry_after


def error_response(
    request: Request,
    status: int,
    detail: str | None = None,
    retry_after: int | None = None,
    headers: dict[str, str] | None = None,
) -> Response:
    code, title = _INFO.get(status, ("error", "Error"))
    # The 500 handler runs outside the middleware stack, so security headers are added here too.
    out_headers = {**SECURITY_HEADERS, **(headers or {})}
    if retry_after is not None:
        out_headers["Retry-After"] = str(retry_after)
    if request.url.path.startswith("/api/") or request.url.path == "/healthz":
        body: dict[str, object] = (
            {"error": code, "retry_after": retry_after}
            if status == 429
            else {"error": code, "detail": detail or title}
        )
        return JSONResponse(body, status_code=status, headers=out_headers)
    response: Response = request.app.state.templates.TemplateResponse(
        request,
        "error.html",
        {"status": status, "title": title, "detail": detail, "retry_after": retry_after},
        status_code=status,
        headers=out_headers,
    )
    return response


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> Response:
        detail = exc.detail if isinstance(exc.detail, str) else None
        return error_response(request, exc.status_code, detail, headers=dict(exc.headers or {}))

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> Response:
        # Parameter names only: never echo the submitted values.
        names = sorted({".".join(str(p) for p in e["loc"]) for e in exc.errors()})
        return error_response(request, 400, "Invalid parameter: " + ", ".join(names))

    @app.exception_handler(RateLimited)
    async def _limited(request: Request, exc: RateLimited) -> Response:
        return error_response(request, 429, retry_after=exc.retry_after)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> Response:
        return error_response(request, 500)  # no detail: stack traces never reach clients
