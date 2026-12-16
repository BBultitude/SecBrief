"""Outbound HTTP for connectors: HTTPS-only host allow-list, redirect validation,
per-source budget and hard timeout. Users can never supply URLs (Design-v1 §9)."""

import asyncio
from collections.abc import AsyncIterator, Iterable, Mapping
from contextlib import asynccontextmanager
from types import TracebackType
from urllib.parse import urljoin, urlsplit

import httpx

from secbrief.connectors.budget import Budget
from secbrief.connectors.errors import HostNotAllowed, SourceBusy, UpstreamError

DEFAULT_TIMEOUT_S = (
    10.0  # news feeds: polled one after another, so one hung feed must not stall the rest
)
# Every per-CVE lookup source (a visitor is waiting): as long as the 15 s uncached-lookup deadline
# (Design-v1 §4.2, `UNCACHED_DEADLINE_S`) allows. ftp.suse.com (4 to 27 s) and ubuntu.com both timed
# out at 10 s in production. A longer wait needs that deadline changed, which is a design decision.
LOOKUP_TIMEOUT_S = 14.0
# Scheduled pulls have no visitor waiting, and some hosts are slow to start answering (seen in
# production: the Debian tracker): the response wait and each read may take up to 2 minutes.
SCHEDULED_TIMEOUT_S = 120.0
MAX_REDIRECTS = 5
_REDIRECTS = {301, 302, 303, 307, 308}


class UpstreamClient:
    def __init__(
        self,
        source_id: str,
        allowed_hosts: Iterable[str],
        budget: Budget | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        transport: httpx.AsyncBaseTransport | None = None,
        reserve: int = 0,
    ) -> None:
        self.source_id = source_id
        self.reserve = reserve  # slots this client leaves free for others sharing the budget
        self.allowed_hosts = frozenset(h.lower() for h in allowed_hosts)
        self.budget = budget
        self.timeout_s = timeout_s
        self._http = httpx.AsyncClient(
            timeout=timeout_s, follow_redirects=False, transport=transport
        )

    def _check(self, url: str) -> None:
        parts = urlsplit(url)
        if parts.scheme != "https" or (parts.hostname or "").lower() not in self.allowed_hosts:
            raise HostNotAllowed(f"{self.source_id}: {parts.scheme}://{parts.hostname} not allowed")

    async def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        """GET with allow-list, budget and timeout. Raises UpstreamError subclasses."""
        for _ in range(MAX_REDIRECTS + 1):
            self._check(url)
            if self.budget is not None and not self.budget.try_acquire(self.reserve):
                raise SourceBusy(f"{self.source_id}: request budget exhausted")
            try:
                async with asyncio.timeout(self.timeout_s):
                    resp = await self._http.get(url, headers=headers, params=params)
            except TimeoutError as exc:
                raise UpstreamError(f"{self.source_id}: timed out after {self.timeout_s}s") from exc
            except httpx.HTTPError as exc:
                raise UpstreamError(f"{self.source_id}: {type(exc).__name__}") from exc
            if resp.status_code in _REDIRECTS and "location" in resp.headers:
                url, params = urljoin(url, resp.headers["location"]), None
                continue
            return resp
        raise UpstreamError(f"{self.source_id}: too many redirects")

    @asynccontextmanager
    async def stream(
        self, url: str, *, headers: Mapping[str, str] | None = None
    ) -> AsyncIterator[httpx.Response]:
        """Streaming GET for large bulk files: same allow-list, redirect and budget rules as `get`.
        The caller must bound what it reads (e.g. cap total bytes) and treat read errors
        (`httpx.HTTPError`) as upstream failures."""
        for _ in range(MAX_REDIRECTS + 1):
            self._check(url)
            if self.budget is not None and not self.budget.try_acquire(self.reserve):
                raise SourceBusy(f"{self.source_id}: request budget exhausted")
            request = self._http.build_request("GET", url, headers=headers)
            try:
                async with asyncio.timeout(self.timeout_s):  # time to response headers
                    resp = await self._http.send(request, stream=True)
            except TimeoutError as exc:
                raise UpstreamError(f"{self.source_id}: timed out after {self.timeout_s}s") from exc
            except httpx.HTTPError as exc:
                raise UpstreamError(f"{self.source_id}: {type(exc).__name__}") from exc
            if resp.status_code in _REDIRECTS and "location" in resp.headers:
                await resp.aclose()
                url = urljoin(url, resp.headers["location"])
                continue
            try:
                yield resp
            finally:
                await resp.aclose()
            return
        raise UpstreamError(f"{self.source_id}: too many redirects")

    async def get_limited(
        self,
        url: str,
        max_bytes: int,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, bytes]:
        """GET that reads at most `max_bytes` of body (UpstreamError beyond that). Same allow-list,
        redirect, budget and timeout rules as `get`; returns (status code, body)."""
        body = bytearray()
        try:
            async with self.stream(url, headers=headers) as resp:
                async for chunk in resp.aiter_bytes():
                    body += chunk
                    if len(body) > max_bytes:
                        raise UpstreamError(f"{self.source_id}: response too large")
                return resp.status_code, bytes(body)
        except httpx.HTTPError as exc:
            raise UpstreamError(f"{self.source_id}: {type(exc).__name__}") from None

    async def aclose(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> "UpstreamClient":
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()
