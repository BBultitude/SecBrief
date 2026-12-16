"""TASK-022 Stage A: keyword search over NVD descriptions (Design-v2 §7.10, §8.5)."""

import asyncio
import json
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from helpers import FIX, FIXED_NOW, Clock, Upstream, make_client
from sqlalchemy import Engine, inspect, text

from secbrief.connectors.budget import Budget
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.nvd import NvdConnector
from secbrief.connectors.nvd_keyword import (
    DESCRIPTION_CAP,
    RESULT_LIMIT,
    NvdKeywordConnector,
    parse_keyword_page,
)
from secbrief.keyword import check_keyword
from secbrief.services.keyword import BUSY, UNAVAILABLE, KeywordService
from secbrief.storage.db import open_db
from secbrief.storage.keywords import KeywordStore

# --- eligibility ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Meraki", "meraki"),
        ("  Apache   HTTP  Server ", "apache http server"),
        ("openssl-3.0_x", "openssl-3.0_x"),
        ("ab", "ab"),
        ("a" * 64, "a" * 64),
    ],
)
def test_eligible_keywords_are_normalised(raw: str, expected: str) -> None:
    assert check_keyword(raw) == (expected, None)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        " ",
        "a",
        "a" * 65,
        "one two three four five",
        "CVE-2021-44228",
        "cve-2021-44228 ",
        "foo&resultsPerPage=2000",
        "foo=bar",
        "a/b",
        'quote"',
        "tab\x00nul",
        "naïve",
        "日本語",
        "foo;bar",
        "<script>",
    ],
)
def test_ineligible_keywords_are_rejected_with_a_reason(raw: str) -> None:
    kw, reason = check_keyword(raw)
    assert kw is None and reason


# --- migration ---------------------------------------------------------------------------------


def test_migration_0008_down_drops_only_the_keyword_tables(tmp_path: Path) -> None:
    engine = open_db(tmp_path)
    try:
        cfg = Config()
        cfg.set_main_option(
            "script_location", str(Path(__file__).parents[1] / "src/secbrief/storage/migrations")
        )
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            command.downgrade(cfg, "0008")  # step down from head (0009 has its own test)
        before = set(inspect(engine).get_table_names())
        assert {"keyword_query", "keyword_hit"} <= before
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            command.downgrade(cfg, "0007")
        after = set(inspect(engine).get_table_names())
        assert before - after == {"keyword_query", "keyword_hit"}
        assert after - before == set()
    finally:
        engine.dispose()


# --- connector -----------------------------------------------------------------------------------


@pytest.fixture
def up() -> Upstream:
    return Upstream()


def connector(up: Upstream, **kw: object) -> NvdKeywordConnector:
    client = NvdConnector.build_client(transport=httpx.MockTransport(up), **kw)  # type: ignore[arg-type]
    return NvdKeywordConnector(client)


def test_parse_keyword_page_reads_the_recorded_response() -> None:
    total, hits = parse_keyword_page(json.loads((FIX / "nvd/keyword_meraki.json").read_text()))
    assert total == 15 and len(hits) == 15
    assert hits[0].cve_id == "CVE-2018-0284"
    assert hits[0].published_at == "2018-11-08T16:29:00Z"
    assert all(h.description and len(h.description) <= DESCRIPTION_CAP for h in hits)


async def test_small_result_set_is_one_request_newest_first(up: Upstream) -> None:
    res = await connector(up).fetch("meraki")
    assert up.calls["nvd_keyword"] == 1
    assert up.keyword_requests == [{"keywordSearch": "meraki", "resultsPerPage": "200"}]
    assert res.total_results == 15 and len(res.hits) == 15
    assert [h.cve_id for h in res.hits][:2] == ["CVE-2026-20115", "CVE-2025-20271"]
    dates = [h.published_at for h in res.hits]
    assert dates == sorted(dates, reverse=True)


async def test_large_result_set_fetches_the_newest_page(up: Upstream) -> None:
    res = await connector(up).fetch("apache")
    assert up.calls["nvd_keyword"] == 2
    assert up.keyword_requests[1]["startIndex"] == str(4674 - RESULT_LIMIT)  # 4474
    assert res.total_results == 4674
    assert res.hits[0].cve_id == "CVE-2026-149052"  # newest first
    assert not any(h.published_at.startswith("1997") for h in res.hits)  # not the oldest page


async def test_no_matches(up: Upstream) -> None:
    res = await connector(up).fetch("nosuchproduct")
    assert res.total_results == 0 and res.hits == ()


@pytest.mark.parametrize(
    "hostile", ["a&resultsPerPage=2000", "x\r\nHost: evil", "../../etc", "CVE-2021-44228", "A b"]
)
async def test_hostile_input_cannot_reach_the_upstream_request(up: Upstream, hostile: str) -> None:
    with pytest.raises(ValueError, match="invalid keyword"):
        await connector(up).fetch(hostile)
    assert up.keyword_requests == []


async def test_keyword_is_url_encoded_as_one_parameter(up: Upstream) -> None:
    await connector(up).fetch("apache http")
    assert up.keyword_requests[0]["keywordSearch"] == "apache http"  # one value, decoded intact


async def test_malformed_response_is_an_upstream_error(up: Upstream) -> None:
    def bad(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"unexpected": True})

    client = NvdConnector.build_client(transport=httpx.MockTransport(bad))
    with pytest.raises(UpstreamError):
        await NvdKeywordConnector(client).fetch("meraki")


def test_page_url_is_nvds_own_search_page() -> None:
    url = NvdKeywordConnector.page_url("apache http")
    assert url.startswith("https://nvd.nist.gov/") and "apache+http" in url


# --- service -------------------------------------------------------------------------------------


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


def service(
    engine: Engine, up: Upstream, clock: Clock, mono: list[float], **kw: object
) -> KeywordService:
    transport = httpx.MockTransport(up)
    client = NvdConnector.build_client(budget=kw.pop("nvd_budget", None), transport=transport)  # type: ignore[arg-type]
    return KeywordService(
        KeywordStore(engine),
        NvdKeywordConnector(client),
        timedelta(hours=6),
        int(kw.pop("per_hour", 60)),  # type: ignore[call-overload]
        clock=lambda: mono[0],
        now=clock,
    )


@pytest.fixture
def mono() -> list[float]:
    return [1000.0]


@pytest.fixture
def clock() -> Clock:
    return Clock()


async def test_miss_calls_nvd_then_ttl_serves_from_cache(
    engine: Engine, up: Upstream, clock: Clock, mono: list[float]
) -> None:
    svc = service(engine, up, clock, mono)
    assert svc.needs_refresh("meraki")
    v = await svc.refresh("meraki")
    assert v.total_results == 15 and len(v.hits) == 15 and v.problem is None and not v.stale
    assert not svc.needs_refresh("meraki")
    clock.advance(hours=5)
    await svc.refresh("meraki")
    assert up.calls["nvd_keyword"] == 1  # fresh: no upstream call
    clock.advance(hours=2)
    assert svc.needs_refresh("meraki")
    await svc.refresh("meraki")
    assert up.calls["nvd_keyword"] == 2


async def test_refresh_replaces_the_stored_hits(
    engine: Engine, up: Upstream, clock: Clock, mono: list[float]
) -> None:
    svc = service(engine, up, clock, mono)
    await svc.refresh("meraki")
    with engine.begin() as c:
        c.execute(text("DELETE FROM keyword_hit WHERE cve_id = 'CVE-2018-0284'"))
    clock.advance(hours=7)
    v = await svc.refresh("meraki")
    assert len(v.hits) == 15 and sum(h["cve_id"] == "CVE-2018-0284" for h in v.hits) == 1


async def test_failure_serves_stored_hits_stale_and_backs_off(
    engine: Engine, up: Upstream, clock: Clock, mono: list[float]
) -> None:
    svc = service(engine, up, clock, mono)
    await svc.refresh("meraki")
    clock.advance(hours=7)
    up.nvd_status = 500
    v = await svc.refresh("meraki")
    assert v.problem == UNAVAILABLE and v.stale and len(v.hits) == 15
    calls = up.calls["nvd_keyword"]
    mono[0] += 60  # inside the five-minute back-off: no new call
    v = await svc.refresh("meraki")
    assert up.calls["nvd_keyword"] == calls and v.stale
    assert not svc.needs_refresh("meraki")  # backing off: it would not call NVD
    mono[0] += 300
    up.nvd_status = None
    v = await svc.refresh("meraki")
    assert up.calls["nvd_keyword"] == calls + 1 and v.problem is None and not v.stale


async def test_failure_with_nothing_stored_is_unavailable_without_data(
    engine: Engine, up: Upstream, clock: Clock, mono: list[float]
) -> None:
    up.nvd_status = 503
    v = await service(engine, up, clock, mono).refresh("meraki")
    assert v.problem == UNAVAILABLE and not v.has_data and not v.stale and v.hits == []


async def test_concurrent_requests_share_one_upstream_call(
    engine: Engine, up: Upstream, clock: Clock, mono: list[float]
) -> None:
    up.nvd_delay = 0.05
    svc = service(engine, up, clock, mono)
    views = await asyncio.gather(*(svc.refresh("meraki") for _ in range(8)))
    assert up.calls["nvd_keyword"] == 1 and all(len(v.hits) == 15 for v in views)


async def test_keyword_sub_budget_protects_lookups(
    engine: Engine, up: Upstream, clock: Clock, mono: list[float]
) -> None:
    svc = service(engine, up, clock, mono, per_hour=2)
    await svc.refresh("meraki")
    await svc.refresh("nosuchproduct")
    v = await svc.refresh("another")
    assert v.problem == BUSY and not v.has_data and up.calls["nvd_keyword"] == 2
    mono[0] += 3601  # the hour window refills
    assert (await svc.refresh("another")).problem is None


async def test_nvd_budget_exhausted_is_busy_without_backoff(
    engine: Engine, up: Upstream, clock: Clock, mono: list[float]
) -> None:
    svc = service(engine, up, clock, mono, nvd_budget=Budget(1, 3600))
    await svc.refresh("meraki")  # takes the only NVD slot
    v = await svc.refresh("another")
    assert v.problem == BUSY and not v.has_data
    assert svc.needs_refresh("another")  # busy is not a failure: no five-minute back-off


async def test_deadline_stops_a_hung_upstream(
    engine: Engine, up: Upstream, clock: Clock, mono: list[float], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("secbrief.services.keyword.DEADLINE_S", 0.05)
    up.nvd_delay = 1.0
    v = await service(engine, up, clock, mono).refresh("meraki")
    assert v.problem == UNAVAILABLE


async def test_summary_reads_stored_data_only(
    engine: Engine, up: Upstream, clock: Clock, mono: list[float]
) -> None:
    svc = service(engine, up, clock, mono)
    await svc.refresh("meraki")
    calls = up.calls["nvd_keyword"]
    out = svc.summary(["meraki", "unknown"])
    assert [o["keyword"] for o in out] == ["meraki", "unknown"]
    assert out[0]["cached"] and len(out[0]["cve_ids"]) == 15 and not out[0]["refresh_due"]
    assert not out[1]["cached"] and out[1]["cve_ids"] == [] and out[1]["refresh_due"]
    assert up.calls["nvd_keyword"] == calls


# --- store: pruning ------------------------------------------------------------------------------


def seed_keyword(engine: Engine, kw: str, requested: datetime) -> None:
    ts = requested.strftime("%Y-%m-%dT%H:%M:%SZ")
    with engine.begin() as c:
        c.execute(
            text("INSERT INTO keyword_query VALUES (:k, 1, :t, :t, 'ok', NULL, :t)"),
            {"k": kw, "t": ts},
        )
        c.execute(
            text("INSERT INTO keyword_hit VALUES (:k, 'CVE-2024-0001', :t, 'x')"),
            {"k": kw, "t": ts},
        )


def test_prune_drops_keywords_unused_for_30_days_with_their_hits(engine: Engine) -> None:
    now = FIXED_NOW
    seed_keyword(engine, "old", now - timedelta(days=31))
    seed_keyword(engine, "recent", now - timedelta(days=29))
    assert KeywordStore(engine).prune(now) == 1
    with engine.connect() as c:
        assert c.execute(text("SELECT keyword FROM keyword_query")).scalars().all() == ["recent"]
        assert c.execute(text("SELECT keyword FROM keyword_hit")).scalars().all() == ["recent"]


def test_prune_caps_stored_keywords_dropping_the_least_recently_requested(engine: Engine) -> None:
    now = FIXED_NOW
    for i in range(6):
        seed_keyword(engine, f"kw{i}", now - timedelta(days=i))
    assert KeywordStore(engine).prune(now, cap=4) == 2
    with engine.connect() as c:
        kept = set(c.execute(text("SELECT keyword FROM keyword_query")).scalars())
        assert kept == {"kw0", "kw1", "kw2", "kw3"}
        assert c.execute(text("SELECT count(*) FROM keyword_hit")).scalar() == 4


# --- web: API and page ---------------------------------------------------------------------------


@pytest.fixture
def client(tmp_path: Path, up: Upstream) -> Iterator[TestClient]:
    yield from make_client(tmp_path, up)


def test_api_returns_results_and_caches(client: TestClient, up: Upstream) -> None:
    r = client.get("/api/v1/keyword", params={"q": "Meraki"})
    assert r.status_code == 200
    body = r.json()
    assert body["keyword"] == "meraki" and body["total_results"] == 15 and body["stale"] is False
    assert body["results"][0]["cve_id"] == "CVE-2026-20115"
    assert set(body["results"][0]) == {"cve_id", "published_at", "description"}
    client.get("/api/v1/keyword", params={"q": "meraki"})
    assert up.calls["nvd_keyword"] == 1


@pytest.mark.parametrize("q", ["", "a", "CVE-2021-44228", "x&y=1", "a b c d e"])
def test_api_rejects_ineligible_keywords_naming_only_the_parameter(
    client: TestClient, q: str
) -> None:
    r = client.get("/api/v1/keyword", params={"q": q})
    assert r.status_code == 400 and "'q'" in r.json()["detail"]
    assert "x&y" not in r.json()["detail"]  # the input is never echoed back


def test_api_without_data_and_nvd_down_is_503(client: TestClient, up: Upstream) -> None:
    up.nvd_status = 500
    assert client.get("/api/v1/keyword", params={"q": "meraki"}).status_code == 503


def test_api_serves_stale_stored_data_with_200_when_nvd_fails(
    client: TestClient, up: Upstream
) -> None:
    client.get("/api/v1/keyword", params={"q": "meraki"})
    with client.app.state.engine.begin() as c:  # type: ignore[attr-defined]
        c.execute(text("UPDATE keyword_query SET retrieved_at = '2020-01-01T00:00:00Z'"))
    up.nvd_status = 500
    r = client.get("/api/v1/keyword", params={"q": "meraki"})
    assert r.status_code == 200 and r.json()["stale"] is True and len(r.json()["results"]) == 15


def test_per_ip_limit_on_uncached_keywords_is_429_but_cached_ones_are_free(
    tmp_path: Path, up: Upstream
) -> None:
    for c in make_client(tmp_path, up, lookup_miss_limit_per_min=1):
        assert c.get("/api/v1/keyword", params={"q": "meraki"}).status_code == 200
        r = c.get("/api/v1/keyword", params={"q": "another"})
        assert r.status_code == 429 and "Retry-After" in r.headers
        assert c.get("/api/v1/keyword", params={"q": "meraki"}).status_code == 200  # cached: free


def test_sub_budget_exhausted_is_429_when_nothing_is_stored(tmp_path: Path, up: Upstream) -> None:
    for c in make_client(tmp_path, up, keyword_queries_per_hour=1):
        assert c.get("/api/v1/keyword", params={"q": "meraki"}).status_code == 200
        assert c.get("/api/v1/keyword", params={"q": "another"}).status_code == 429


def test_summary_is_stored_data_only(client: TestClient, up: Upstream) -> None:
    client.get("/api/v1/keyword", params={"q": "meraki"})
    calls = up.calls["nvd_keyword"]
    r = client.get("/api/v1/keyword/summary", params=[("k", "Meraki"), ("k", "never-searched")])
    assert r.status_code == 200
    s = r.json()["summaries"]
    assert [x["keyword"] for x in s] == ["meraki", "never-searched"]
    assert s[0]["cached"] and len(s[0]["cve_ids"]) == 15 and s[0]["retrieved_at"]
    assert not s[1]["cached"] and s[1]["cve_ids"] == []
    assert up.calls["nvd_keyword"] == calls


def test_summary_limits_and_validation(client: TestClient) -> None:
    assert client.get("/api/v1/keyword/summary").status_code == 400
    many = [("k", f"kw{i}") for i in range(21)]
    assert client.get("/api/v1/keyword/summary", params=many).status_code == 400
    assert client.get("/api/v1/keyword/summary", params=many[:20]).status_code == 200
    assert client.get("/api/v1/keyword/summary", params=[("k", "a&b")]).status_code == 400


def test_search_page_defers_nvd_to_an_htmx_section(client: TestClient, up: Upstream) -> None:
    r = client.get("/search", params={"q": "meraki"})
    assert r.status_code == 200
    assert 'hx-get="/search/section/nvd?q=meraki"' in r.text
    assert "/search?q=meraki&amp;wait=1" in r.text
    assert up.calls["nvd_keyword"] == 0  # the page itself never waits for NVD


def test_section_and_wait_render_the_same_results(client: TestClient) -> None:
    section = client.get("/search/section/nvd", params={"q": "meraki"})
    full = client.get("/search", params={"q": "meraki", "wait": "1"})
    assert section.status_code == full.status_code == 200
    for text_ in (section.text, full.text):
        assert "Keyword matches from NVD descriptions" in text_
        assert "may include unrelated CVEs and miss CVEs that do not name the product." in text_
        assert 'href="/cve/CVE-2026-20115"' in text_ and "(15)" in text_
        assert "Showing the newest" not in text_  # all 15 shown
    assert (
        'hx-get="/search/section/nvd' not in full.text
    )  # the no-JavaScript page has no deferred load


def test_page_says_newest_200_of_total_when_truncated(tmp_path: Path, up: Upstream) -> None:
    for c in make_client(tmp_path, up):
        html = c.get("/search/section/nvd", params={"q": "apache"}).text
        assert "(4,674)" in html and "Showing the newest 4 of 4,674" in html  # trimmed fixture


def test_page_escapes_descriptions_and_the_keyword(client: TestClient) -> None:
    with client.app.state.engine.begin() as c:  # type: ignore[attr-defined]
        client.get("/search/section/nvd", params={"q": "meraki"})
        c.execute(
            text("UPDATE keyword_hit SET description = '<img src=x onerror=alert(1)>' "
                 "WHERE cve_id = 'CVE-2026-20115'")
        )  # fmt: skip
    html = client.get("/search/section/nvd", params={"q": "meraki"}).text
    assert "<img src=x" not in html and "&lt;img src=x" in html


def test_page_for_unavailable_nvd_and_for_no_matches(client: TestClient, up: Upstream) -> None:
    up.nvd_status = 500
    html = client.get("/search/section/nvd", params={"q": "meraki"}).text
    assert "unavailable" in html and "Search NVD for" in html
    up.nvd_status = None
    other = client.get("/search/section/nvd", params={"q": "nosuchproduct"}).text
    assert "NVD has no CVE whose description matches" in other


def test_search_page_explains_an_ineligible_keyword_and_skips_cve_ids(client: TestClient) -> None:
    assert "at most 4 words" in client.get("/search", params={"q": "a b c d e"}).text
    html = client.get("/search", params={"q": "CVE-2021-44228"}).text
    assert 'hx-get="/search/section/nvd' not in html
    assert client.get("/search/section/nvd", params={"q": "a&b"}).status_code == 400


async def test_keyword_prune_job_runs_daily_and_records_a_sync_run(engine: Engine) -> None:
    from types import SimpleNamespace
    from typing import Any

    from secbrief.scheduler.runner import Scheduler
    from secbrief.services.jobs import register_jobs

    stub: Any = SimpleNamespace(sync=lambda: 0)
    # real-clock: the keyword_prune job reads datetime.now() itself (retired in TASK-041)
    seed_keyword(engine, "old", datetime.now(UTC) - timedelta(days=40))
    seed_keyword(engine, "new", datetime.now(UTC))  # real-clock: as above
    sched = Scheduler(engine)
    register_jobs(
        sched, stub, stub, stub, stub, None, None, 30,  # type: ignore[arg-type]
        keyword_store=KeywordStore(engine),
    )  # fmt: skip
    assert sched._jobs["keyword_prune"].interval == timedelta(days=1)  # noqa: SLF001
    await sched.run("keyword_prune")
    with engine.connect() as c:
        assert c.execute(text("SELECT keyword FROM keyword_query")).scalars().all() == ["new"]
        row = c.execute(
            text("SELECT status, records_changed FROM sync_run WHERE job='keyword_prune'")
        )
        assert row.one() == ("ok", 1)


def test_section_response_swaps_only_the_body_and_updates_the_count(client: TestClient) -> None:
    html = client.get("/search/section/nvd", params={"q": "meraki"}).text
    assert 'id="nvd-body"' in html
    assert 'id="nvd-count" hx-swap-oob="true"' in html and 'id="nvd-jump"' in html
    # the group, its heading and its open/closed state stay on the page, outside the swap
    assert "<details" not in html.replace('<details class="more-rows">', "") and "<h2" not in html


def test_wait_page_has_the_group_with_its_count_and_no_swap_markup(client: TestClient) -> None:
    html = client.get("/search", params={"q": "meraki", "wait": "1"}).text
    assert html.count('<summary><h2 id="nvd-kw-h">') == 1
    assert '<span id="nvd-count"> (15)</span>' in html and "hx-swap-oob" not in html
