"""Per-client-IP limits (Design-v1 §6.2): all requests, and cache-miss lookups."""

import math
from collections.abc import Callable

from starlette.requests import HTTPConnection, Request
from starlette.types import ASGIApp, Receive, Scope, Send

from secbrief.connectors.budget import Budget
from secbrief.web.clientip import client_ip
from secbrief.web.errors import RateLimited, error_response

MAX_TRACKED_CLIENTS = 10_000
EXEMPT_PREFIXES = ("/healthz", "/static/")


class RateLimiter:
    def __init__(self, limit_per_min: int, clock: Callable[[], float] | None = None) -> None:
        self._limit = limit_per_min
        self._clock = clock
        self._clients: dict[str, Budget] = {}

    def _new(self) -> Budget:
        return Budget(self._limit, 60, self._clock) if self._clock else Budget(self._limit, 60)

    def check(self, ip: str) -> int | None:
        """None if allowed, else whole seconds to wait (>= 1)."""
        budget = self._clients.get(ip)
        if budget is None:
            if len(self._clients) >= MAX_TRACKED_CLIENTS:
                self._evict()
            budget = self._clients[ip] = self._new()
        if budget.try_acquire():
            return None
        return max(1, math.ceil(budget.retry_after()))

    def _evict(self) -> None:
        for ip in [ip for ip, b in self._clients.items() if b.idle()]:
            del self._clients[ip]
        while len(self._clients) >= MAX_TRACKED_CLIENTS:  # still full: drop the oldest entries
            del self._clients[next(iter(self._clients))]


def request_ip(conn: HTTPConnection) -> str:
    peer = conn.client.host if conn.client else None
    return client_ip(peer, conn.headers, conn.app.state.settings)


def enforce_lookup_miss(request: Request) -> None:
    """Call before an upstream-triggering (cache-miss) lookup. Raises RateLimited."""
    retry = request.app.state.miss_limiter.check(request_ip(request))
    if retry is not None:
        raise RateLimited(retry)


class RateLimitMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and not scope["path"].startswith(EXEMPT_PREFIXES):
            request = Request(scope)
            retry = request.app.state.limiter.check(request_ip(request))
            if retry is not None:
                response = error_response(request, 429, retry_after=retry)
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)
