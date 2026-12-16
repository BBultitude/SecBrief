"""TASK-018: source health (status page, API), About and the footer attribution."""

import re
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from html import unescape
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from helpers import LOG4J, Upstream, make_client, script_tags
from sqlalchemy import Engine, text

from secbrief.connectors.cveorg import CveOrgConnector
from secbrief.connectors.nvd import NvdConnector
from secbrief.services import sources
from secbrief.services.lookup import LookupService
from secbrief.services.sources import as_json, collect, datasets, feeds, per_cve_sources
from secbrief.storage.db import open_db
from secbrief.web.routes_sources import (
    ABOUT_SOURCES,
    CVE_TRADEMARK,
    DISCLAIMER,
    NVD_COPY,
    NVD_NOTICE,
)

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
POLL = timedelta(minutes=30)


def z(delta: timedelta) -> str:
    return (NOW - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


def cve_source(
    e: Engine,
    cve: str,
    sid: str,
    status: str,
    success: timedelta | None,
    attempt: timedelta | None,
    error: str | None = None,
) -> None:
    with e.begin() as c:
        c.execute(
            text(
                "INSERT OR IGNORE INTO cve(cve_id, state, cached_at) VALUES (:c, 'published', '2026-12-12T00:00:00Z')"
            ),
            {"c": cve},
        )
        c.execute(
            text("INSERT INTO cve_source(cve_id, source_id, source_url, retrieved_at, status, error, attempted_at) "
                 "VALUES (:c, :s, 'https://x.example.com', :r, :st, :e, :a)"),
            {"c": cve, "s": sid, "r": z(success) if success is not None else None, "st": status, "e": error,
             "a": z(attempt) if attempt is not None else None},
        )  # fmt: skip


def run(e: Engine, job: str, status: str, ago: timedelta, error: str | None = None) -> None:
    with e.begin() as c:
        c.execute(
            text("INSERT INTO sync_run(job, started_at, finished_at, status, records_changed, error) "
                 "VALUES (:j, :t, :t, :s, 1, :e)"),
            {"j": job, "t": z(ago), "s": status, "e": error},
        )  # fmt: skip


def by_id(rows: list[sources.SourceStatus]) -> dict[str, sources.SourceStatus]:
    return {r.id: r for r in rows}


# --- per-CVE sources -------------------------------------------------------------------------------
def test_per_cve_sources_never_attempted(engine: Engine) -> None:
    rows = by_id(per_cve_sources(engine, NOW))
    assert set(rows) == set(sources.PER_CVE) and {r.status for r in rows.values()} == {"never"}


def test_per_cve_status_from_the_latest_attempt_and_the_last_success(engine: Engine) -> None:
    h = timedelta(hours=1)
    cve_source(engine, "CVE-2024-0001", "nvd", "ok", 3 * h, 3 * h)  # ok
    cve_source(
        engine, "CVE-2024-0001", "msrc", "error", 30 * h, 1 * h, "msrc: HTTP 503"
    )  # failing: no success for >24h
    cve_source(engine, "CVE-2024-0002", "msrc", "ok", 30 * h, 30 * h)
    cve_source(
        engine, "CVE-2024-0001", "ubuntu", "error", 2 * h, 1 * h, "ubuntu: timed out after 10.0s"
    )  # degraded
    cve_source(
        engine, "CVE-2024-0001", "redhat", "error", None, 1 * h, "redhat: HTTP 500"
    )  # never worked
    rows = by_id(per_cve_sources(engine, NOW))
    assert rows["nvd"].status == "ok" and rows["nvd"].last_error is None
    assert (
        rows["ubuntu"].status == "degraded"
        and rows["ubuntu"].last_error == "ubuntu: timed out after 10.0s"
    )
    assert rows["msrc"].status == "failing" and rows["msrc"].last_error == "msrc: HTTP 503"
    assert (
        rows["msrc"].last_success_at == NOW - 30 * h and rows["msrc"].last_attempt_at == NOW - 1 * h
    )
    assert rows["redhat"].status == "failing" and rows["redhat"].last_success_at is None
    assert rows["suse"].status == "never"


def test_an_old_success_alone_is_still_ok_and_a_later_success_clears_the_error(
    engine: Engine,
) -> None:
    h = timedelta(hours=1)
    cve_source(engine, "CVE-2024-0001", "nvd", "ok", 90 * h, 90 * h)  # nothing is "overdue" per CVE
    cve_source(engine, "CVE-2024-0002", "nvd", "error", 90 * h, 50 * h, "nvd: HTTP 429")
    cve_source(engine, "CVE-2024-0003", "nvd", "ok", 1 * h, 1 * h)
    row = by_id(per_cve_sources(engine, NOW))["nvd"]
    assert row.status == "ok" and row.last_error is None  # the latest attempt worked


def test_the_internal_busy_marker_is_shown_in_words(engine: Engine) -> None:
    h = timedelta(hours=1)
    cve_source(engine, "CVE-2024-0001", "nvd", "error", 2 * h, 1 * h, "busy")
    assert "budget exhausted" in (by_id(per_cve_sources(engine, NOW))["nvd"].last_error or "")


def test_null_attempted_at_from_before_the_migration_falls_back_to_the_success_time(
    engine: Engine,
) -> None:
    h = timedelta(hours=1)
    cve_source(engine, "CVE-2024-0001", "nvd", "ok", 5 * h, None)
    assert by_id(per_cve_sources(engine, NOW))["nvd"].last_attempt_at == NOW - 5 * h


# --- scheduled datasets ----------------------------------------------------------------------------------
def test_datasets_never_run_and_ok(engine: Engine) -> None:
    rows = by_id(datasets(engine, NOW, POLL))
    assert {r.status for r in rows.values()} == {"never"} and "news_poll" in rows
    assert (
        rows["kev_sync"].detail == "every 6 hour(s)"
        and rows["news_poll"].detail == "every 30 minutes"
    )
    run(engine, "kev_sync", "ok", timedelta(hours=2))
    row = by_id(datasets(engine, NOW, POLL))["kev_sync"]
    assert (
        row.status == "ok"
        and row.last_success_at == NOW - timedelta(hours=2)
        and row.last_error is None
    )


def test_dataset_overdue_degraded_and_failing(engine: Engine) -> None:
    h = timedelta(hours=1)
    run(engine, "kev_sync", "ok", 13 * h)  # interval 6 h, more than two intervals ago
    run(engine, "epss_sync", "ok", 30 * h)
    run(
        engine, "epss_sync", "error", 2 * h, "epss-bulk: HTTP 503"
    )  # failed, but it worked within 2 intervals? 30 h < 48 h
    run(engine, "lifecycle_sync", "ok", 100 * h)
    run(
        engine, "lifecycle_sync", "error", 1 * h, "1 of 13 products failed"
    )  # no success within 48 h
    run(engine, "debian_sync", "error", 1 * h, "debian-tracker: HTTP 502")  # never succeeded
    rows = by_id(datasets(engine, NOW, POLL))
    assert rows["kev_sync"].status == "stale"
    assert (
        rows["epss_sync"].status == "degraded"
        and rows["epss_sync"].last_error == "epss-bulk: HTTP 503"
    )
    assert rows["lifecycle_sync"].status == "failing" and rows["debian_sync"].status == "failing"
    assert rows["debian_sync"].last_success_at is None


def test_a_later_successful_run_clears_the_dataset_error(engine: Engine) -> None:
    h = timedelta(hours=1)
    run(engine, "debian_sync", "error", 5 * h, "debian-tracker: timed out after 10.0s")
    run(engine, "debian_sync", "ok", 1 * h)
    row = by_id(datasets(engine, NOW, POLL))["debian_sync"]
    assert row.status == "ok" and row.last_error is None
    run(engine, "debian_sync", "error", timedelta(minutes=5), "debian-tracker: HTTP 502")
    row = by_id(datasets(engine, NOW, POLL))["debian_sync"]
    assert row.status == "degraded" and row.last_error == "debian-tracker: HTTP 502"


def test_running_rows_are_ignored_and_the_poll_interval_comes_from_settings(engine: Engine) -> None:
    run(engine, "alpine_sync", "ok", timedelta(hours=1))
    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO sync_run(job, started_at, status) VALUES ('alpine_sync', :t, 'running')"
            ),
            {"t": z(timedelta(minutes=1))},
        )
    assert by_id(datasets(engine, NOW, POLL))["alpine_sync"].status == "ok"
    run(engine, "news_poll", "ok", timedelta(minutes=70))  # more than two 30-minute intervals
    assert by_id(datasets(engine, NOW, POLL))["news_poll"].status == "stale"
    assert by_id(datasets(engine, NOW, timedelta(minutes=60)))["news_poll"].status == "ok"


# --- feeds -----------------------------------------------------------------------------------------------
def add_feed(
    e: Engine,
    sid: str,
    *,
    enabled: int = 1,
    success: timedelta | None = None,
    failures: int = 0,
    error: str | None = None,
) -> None:
    with e.begin() as c:
        c.execute(
            text("INSERT INTO news_source(source_id, name, feed_url, region, category, enabled, last_success_at,"
                 " consecutive_failures, last_error) VALUES (:i, :n, :u, 'AU', 'News', :en, :ls, :f, :er)"),
            {"i": sid, "n": sid.upper(), "u": f"https://{sid}.example.com/feed", "en": enabled,
             "ls": z(success) if success is not None else None, "f": failures, "er": error},
        )  # fmt: skip


def test_feed_statuses_follow_the_24_hour_rule(engine: Engine) -> None:
    h = timedelta(hours=1)
    add_feed(engine, "good", success=timedelta(minutes=10))
    add_feed(engine, "overdue", success=3 * h)
    add_feed(engine, "blip", success=2 * h, failures=3, error="blip: HTTP 503")
    add_feed(engine, "dead", success=40 * h, failures=80, error="dead: HTTP 404")
    add_feed(engine, "neverworked", failures=5, error="neverworked: not a valid feed")
    add_feed(engine, "fresh")
    add_feed(engine, "off", enabled=0)
    rows = by_id(feeds(engine, NOW, POLL))
    assert {k: v.status for k, v in rows.items()} == {
        "good": "ok", "overdue": "stale", "blip": "degraded", "dead": "failing",
        "neverworked": "failing", "fresh": "never", "off": "disabled",
    }  # fmt: skip
    assert rows["blip"].last_error == "blip: HTTP 503" and rows["good"].detail == "AU · News"
    assert (
        rows["dead"].needs_attention
        and not rows["off"].needs_attention
        and not rows["good"].needs_attention
    )


# --- JSON ---------------------------------------------------------------------------------------------------
def test_json_shape_and_url_safety(engine: Engine) -> None:
    run(engine, "kev_sync", "error", timedelta(hours=1), "kev: HTTP 500")
    add_feed(engine, "good", success=timedelta(minutes=5))
    with engine.begin() as c:
        c.execute(text("UPDATE news_source SET feed_url='javascript:alert(1)'"))
    out = as_json(collect(engine, 30, NOW), NOW)
    assert out["checked_at"] == "2026-12-12T12:00:00Z"
    kinds = {r["kind"] for r in out["sources"]}
    assert kinds == {"source", "dataset", "feed"}
    feed = next(r for r in out["sources"] if r["kind"] == "feed")
    assert feed["url"] is None  # only https links are ever exposed
    kev = next(r for r in out["sources"] if r["id"] == "kev_sync")
    assert (kev["status"], kev["last_error"], kev["last_success_at"]) == (
        "failing",
        "kev: HTTP 500",
        None,
    )
    assert out["needs_attention"] == sum(
        r["status"] in {"degraded", "failing", "stale"} for r in out["sources"]
    )


# --- the lookup service records the attempt time ---------------------------------------------------------------
async def test_lookup_records_each_attempt_and_a_failure_keeps_the_last_success(
    engine: Engine,
) -> None:
    up = Upstream()
    t = httpx.MockTransport(up)
    # Connectors stamp records with the real clock, so the fake clock must start at the real now:
    # a fixed past date makes a record look fresh once real time passes it.
    start = datetime.now(UTC).replace(microsecond=0)
    iso = "%Y-%m-%dT%H:%M:%SZ"
    clock = [start]
    svc = LookupService(
        engine,
        CveOrgConnector(CveOrgConnector.build_client(transport=t)),
        [NvdConnector(NvdConnector.build_client(transport=t))],
        now=lambda: clock[0],
    )
    sql = text(
        "SELECT attempted_at, retrieved_at, status, error FROM cve_source WHERE source_id='nvd'"
    )
    await svc.refresh(LOG4J)
    with engine.connect() as c:
        first = c.execute(sql).one()
    assert first[0] == start.strftime(iso) and first[1] is not None and first[2] == "ok"
    clock[0] = start + timedelta(days=2)
    up.nvd_status = 503
    svc._attempts.clear()  # noqa: SLF001
    await svc.refresh_enrichment(LOG4J)
    with engine.connect() as c:
        row = c.execute(sql).one()
    assert row[0] == (start + timedelta(days=2)).strftime(iso)  # the new attempt
    assert row[1] == first[1]  # the last success is untouched
    assert row[2] == "error" and "503" in row[3]


# --- pages -----------------------------------------------------------------------------------------------------------
@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    yield from make_client(tmp_path, Upstream())


def text_of(html: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


def test_sources_page_lists_every_source_dataset_and_feed_with_status_text(
    client: TestClient,
) -> None:
    client.get(f"/cve/{LOG4J}?wait=1")  # creates real per-CVE health rows
    engine: Engine = client.app.state.engine  # type: ignore[attr-defined]
    run(engine, "kev_sync", "error", timedelta(hours=1), "kev: HTTP 500")
    add_feed(engine, "dead", failures=9, error="dead: HTTP 404")
    r = client.get("/sources")
    assert r.status_code == 200
    page = text_of(r.text)
    for heading in ("Looked up per CVE", "Scheduled datasets", "News feeds"):
        assert heading in page
    for label in (
        "CVE.org (CVE Services)",
        "NVD",
        "Microsoft MSRC",
        "CISA KEV catalogue",
        "News feed polling",
        "DEAD",
    ):
        assert label in page
    assert "kev: HTTP 500" in page and "dead: HTTP 404" in page
    assert (
        re.search(r"\d+ sources? need attention", page)
        and 'class="tag tag-failing">Failing<' in r.text
    )
    assert 'href="/api/v1/sources/status"' in r.text and "Checked 2026-" in page
    assert 'rel="noopener noreferrer"' in r.text  # external provider links


def test_sources_page_with_nothing_recorded_is_honest(client: TestClient) -> None:
    page = text_of(client.get("/sources").text)
    assert "No source currently needs attention" in page and "Never" in page
    # the feed list is registered at start-up, so the feeds are listed as never polled
    assert "ACSC Alerts" in page and "No feeds have been polled yet" not in page


def test_sources_api(client: TestClient) -> None:
    client.get(f"/cve/{LOG4J}?wait=1")
    r = client.get("/api/v1/sources/status")
    assert r.status_code == 200
    body = r.json()
    ids = {s["id"] for s in body["sources"]}
    assert {"cve.org", "nvd", "msrc", "kev_sync", "news_poll", "debian_sync"} <= ids
    cve_org = next(s for s in body["sources"] if s["id"] == "cve.org")
    assert (
        cve_org["status"] == "ok" and cve_org["last_success_at"] and cve_org["last_error"] is None
    )
    assert body["needs_attention"] >= 0 and body["checked_at"].endswith("Z")


def test_about_page_has_the_required_attribution_texts_and_links(client: TestClient) -> None:
    r = client.get("/about")
    assert r.status_code == 200
    page = text_of(r.text)
    assert (
        NVD_NOTICE == "This product uses the NVD API but is not endorsed or certified by the NVD."
    )
    assert NVD_NOTICE in page and CVE_TRADEMARK in page and DISCLAIMER in page
    assert NVD_COPY in page and "to search it on this device" in page  # Design-v3 Appendix A
    assert "CVE® is a registered trademark of The MITRE Corporation" in page
    assert (
        "SecBrief aggregates vendor-published information. Always confirm against the linked vendor source before acting."
        in page
    )
    assert (
        "News items link to the original article" in page
        and "headline and short description" in page
    )
    for name, _use, _label, url in ABOUT_SOURCES:
        assert name in page and f'href="{url}"' in r.text and url.startswith("https://")
    assert len(ABOUT_SOURCES) == 13 and "no cookies" in page and "MIT" in page


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/news",
        "/search",
        "/search?q=x",
        "/watchlist",
        "/exploited",
        "/sources",
        "/about",
        f"/cve/{LOG4J}?wait=1",
        "/nope",
        "/cve/bad",
    ],
)
def test_the_footer_attribution_is_on_every_page(client: TestClient, path: str) -> None:
    r = client.get(path)
    page = (
        text_of(r.text.split("<footer>")[1].split("</footer>")[0]) if "<footer>" in r.text else ""
    )
    assert (
        "Data from CVE.org, NVD, Microsoft MSRC, CISA KEV, FIRST EPSS, endoflife.date and Linux "
        "distribution security trackers. See About for sources and terms." in page
    ), (path, r.status_code)
    assert 'href="/about"' in r.text and 'href="/sources"' in r.text


def test_new_pages_keep_the_csp_and_have_no_inline_script(client: TestClient) -> None:
    for path in ("/sources", "/about"):
        r = client.get(path)
        assert "content-security-policy" in r.headers and not re.search(r"\son[a-z]+=", r.text)
        assert all("src" in t for t in script_tags(r.text))


def test_status_text_does_not_leak_secrets_or_urls_with_credentials(client: TestClient) -> None:
    engine: Engine = client.app.state.engine  # type: ignore[attr-defined]
    run(engine, "kev_sync", "error", timedelta(hours=1), "kev: HTTP 500")
    body: Any = client.get("/api/v1/sources/status").json()
    assert "apikey" not in str(body).lower() and "password" not in str(body).lower()
