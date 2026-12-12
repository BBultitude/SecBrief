import asyncio
from collections.abc import Sequence
from datetime import UTC, datetime

import httpx
import pytest

from secbrief.connectors.base import (
    CveConnector,
    Record,
    SectionStatus,
    fetch_sections,
)
from secbrief.connectors.budget import Budget, nvd_budget
from secbrief.connectors.client import MAX_REDIRECTS, UpstreamClient
from secbrief.connectors.errors import HostNotAllowed, SourceBusy, UpstreamError


class FakeClock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def client(handler, **kw) -> UpstreamClient:  # type: ignore[no-untyped-def]
    return UpstreamClient("test", {"api.example.com"}, transport=httpx.MockTransport(handler), **kw)


def ok(_: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"ok": True})


# --- budgets ---------------------------------------------------------------------------------
def test_budget_blocks_then_recovers_after_window() -> None:
    clock = FakeClock()
    b = Budget(3, 30, clock)
    assert [b.try_acquire() for _ in range(4)] == [True, True, True, False]
    clock.t = 29.9
    assert not b.try_acquire()
    clock.t = 30.0
    assert b.try_acquire()


def test_nvd_budget_depends_on_key() -> None:
    clock = FakeClock()
    no_key, keyed = nvd_budget(None, clock), nvd_budget("key", clock)
    assert sum(no_key.try_acquire() for _ in range(100)) == 5
    assert sum(keyed.try_acquire() for _ in range(100)) == 50
    assert nvd_budget("", clock).max_requests == 5


# --- client: allow-list, redirects, budget, timeout --------------------------------------------
async def test_get_allowed_host() -> None:
    async with client(ok) as c:
        assert (await c.get("https://api.example.com/x")).json() == {"ok": True}


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example.org/x",
        "http://api.example.com/x",  # HTTPS only
        "https://api.example.com.evil.org/x",
        "https://127.0.0.1/x",
        "ftp://api.example.com/x",
        "https://user@evil.example.org/x",
    ],
)
async def test_disallowed_urls_rejected_without_request(url: str) -> None:
    calls: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        return httpx.Response(200)

    async with client(handler) as c:
        with pytest.raises(HostNotAllowed):
            await c.get(url)
    assert calls == []


async def test_redirect_to_other_host_rejected() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://evil.example.org/steal"})

    async with client(handler) as c:
        with pytest.raises(HostNotAllowed):
            await c.get("https://api.example.com/x")


async def test_redirect_within_allow_list_followed_and_relative_resolved() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/old":
            return httpx.Response(301, headers={"location": "/new"})
        return httpx.Response(200, text=req.url.path)

    async with client(handler) as c:
        assert (await c.get("https://api.example.com/old")).text == "/new"


async def test_redirect_loop_stops() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "/again"})

    async with client(handler) as c:
        with pytest.raises(UpstreamError, match="redirects"):
            await c.get("https://api.example.com/x")


async def test_exhausted_budget_raises_busy_and_makes_no_request() -> None:
    calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200)

    async with client(handler, budget=Budget(2, 30, FakeClock())) as c:
        await c.get("https://api.example.com/1")
        await c.get("https://api.example.com/2")
        with pytest.raises(SourceBusy):
            await c.get("https://api.example.com/3")
    assert calls == 2


async def test_redirect_hops_consume_budget() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "/again"})

    async with client(handler, budget=Budget(MAX_REDIRECTS, 30, FakeClock())) as c:
        with pytest.raises(SourceBusy):
            await c.get("https://api.example.com/x")


async def test_timeout_raises_upstream_error() -> None:
    async def slow(req: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200)

    async with client(slow, timeout_s=0.05) as c:
        with pytest.raises(UpstreamError, match="timed out"):
            await c.get("https://api.example.com/x")


async def test_network_error_wrapped_without_leaking_url_or_secrets() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom apiKey=SECRET")

    async with client(handler) as c:
        with pytest.raises(UpstreamError) as ei:
            await c.get("https://api.example.com/x", headers={"apiKey": "SECRET"})
    assert "SECRET" not in str(ei.value)


# --- fan-out -----------------------------------------------------------------------------------
class _Rec(Record):
    pass


class _Fake(CveConnector):
    allowed_hosts = frozenset({"api.example.com"})

    def __init__(self, source_id: str, exc: Exception | None = None) -> None:
        self.source_id = source_id  # type: ignore[misc]
        self._exc = exc

    async def fetch(self, cve_id: str) -> Sequence[Record]:
        if self._exc:
            raise self._exc
        return [
            _Rec(source_id=self.source_id, source_url="https://x", retrieved_at=datetime.now(UTC))
        ]


async def test_fetch_sections_partial_success() -> None:
    out = await fetch_sections(
        [_Fake("a"), _Fake("b", SourceBusy("budget")), _Fake("c", UpstreamError("down"))],
        "CVE-2024-0001",
    )
    assert {k: v.status for k, v in out.items()} == {
        "a": SectionStatus.OK,
        "b": SectionStatus.BUSY,
        "c": SectionStatus.UNAVAILABLE,
    }
    assert len(out["a"].records) == 1 and out["a"].records[0].source_id == "a"
    assert out["b"].error == "budget"


async def test_build_client_uses_the_connectors_declared_hosts() -> None:
    class Conn(_Fake):
        source_id = "conn"

    async with Conn.build_client(transport=httpx.MockTransport(ok)) as c:
        assert c.allowed_hosts == Conn.allowed_hosts
        await c.get("https://api.example.com/x")
        with pytest.raises(HostNotAllowed):
            await c.get("https://other.example.com/x")


async def test_fetch_sections_isolates_unexpected_errors_and_enforces_deadline() -> None:
    class Slow(_Fake):
        async def fetch(self, cve_id: str) -> Sequence[Record]:
            await asyncio.sleep(5)
            return []

    out = await fetch_sections(
        [_Fake("ok"), _Fake("bug", RuntimeError("boom")), Slow("slow")],
        "CVE-2024-0001",
        timeout=0.2,
    )
    assert out["ok"].status is SectionStatus.OK
    assert out["bug"].status is SectionStatus.UNAVAILABLE and out["bug"].error == "internal error"
    assert (
        out["slow"].status is SectionStatus.UNAVAILABLE and out["slow"].error == "deadline exceeded"
    )
    assert await fetch_sections([], "CVE-2024-0001") == {}
