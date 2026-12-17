"""TASK-041: search, the keyword API and the watchlist summary read the local NVD copy."""

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from helpers import FIXED_NOW, Upstream, kev_entry, make_client
from sqlalchemy import Engine, text

from secbrief.config import RETIRED_SETTINGS, retired_in_use
from secbrief.connectors.kev import parse_kev
from secbrief.connectors.nvd_list import NvdRecord
from secbrief.services.nvd_search import (
    NVD_STALE_AFTER,
    api_status,
    index_info,
    index_status,
    search_nvd,
)
from secbrief.storage.datasets import Datasets
from secbrief.storage.nvd_mirror import NvdMirrorStore, NvdState
from secbrief.storage.timeutil import to_utc_iso


@pytest.fixture
def up() -> Upstream:
    return Upstream()


@pytest.fixture
def client(tmp_path: Path, up: Upstream) -> Iterator[TestClient]:
    yield from make_client(tmp_path, up)


def engine_of(c: TestClient) -> Engine:
    e: Engine = c.app.state.engine  # type: ignore[attr-defined]
    return e


def rec(n: int, desc: str, *, rejected: bool = False, sev: str | None = "HIGH") -> NvdRecord:
    day = 1 + n % 28
    return NvdRecord(
        cve_id=f"CVE-2026-{1000 + n}",
        description=desc,
        published_at=f"2026-01-{day:02d}T10:00:00Z",
        last_modified_at="2026-02-01T10:00:00Z",
        vuln_status="Rejected" if rejected else "Analyzed",
        is_rejected=rejected,
        cvss_version="3.1" if sev else None,
        cvss_score=7.5 if sev else None,
        cvss_severity=sev,
    )


def seed(
    c: TestClient,
    records: list[NvdRecord],
    *,
    mode: str = "incremental",
    synced: datetime | None = None,
    total: int | None = None,
    error: str | None = None,
) -> None:
    synced = synced or datetime.now(UTC)
    ts = to_utc_iso(synced)
    NvdMirrorStore(engine_of(c)).write_page(
        records,
        ts,
        mode=mode,
        total_results=total if total is not None else len(records),
        last_success_at=ts,
        last_attempt_at=ts,
        last_error=error,
    )


def hit_ids(html: str) -> list[str]:
    part = html.split('id="nvd-kw-h"')[1]
    return re.findall(r'<a href="/cve/(CVE-[\d-]+)"><strong>', part)


# --- the search function ---------------------------------------------------------------------------
def test_search_returns_the_newest_matches_first_with_the_total(client: TestClient) -> None:
    seed(client, [rec(i, f"Acme gateway flaw number {i}") for i in range(30)])
    total, rows = search_nvd(engine_of(client), "acme gateway", limit=5)
    assert total == 30 and len(rows) == 5
    assert [r["published_at"] for r in rows] == sorted(
        (r["published_at"] for r in rows), reverse=True
    )
    assert rows[0]["cvss_severity"] == "HIGH" and rows[0]["cvss_score"] == 7.5


def test_words_are_anded_and_operators_cannot_reach_the_query(client: TestClient) -> None:
    seed(client, [rec(1, "acme gateway overflow"), rec(2, "acme router overflow")])
    assert search_nvd(engine_of(client), "acme gateway")[0] == 1
    for hostile in ('acme" OR "x', "acme*", "NEAR(acme overflow)", "cve_id:CVE-2026-1001", "-acme"):
        search_nvd(engine_of(client), hostile)  # must not raise


def test_rejected_cves_are_stored_but_never_found(client: TestClient) -> None:
    seed(client, [rec(1, "acme flaw", rejected=True), rec(2, "acme flaw")])
    total, rows = search_nvd(engine_of(client), "acme")
    assert total == 1 and [r["cve_id"] for r in rows] == ["CVE-2026-1002"]
    with engine_of(client).connect() as c:
        assert c.execute(text("SELECT count(*) FROM nvd_cve")).scalar() == 2


def test_excluded_ids_reduce_both_the_rows_and_the_total(client: TestClient) -> None:
    seed(client, [rec(i, "acme flaw") for i in range(4)])
    total, rows = search_nvd(engine_of(client), "acme", exclude={"CVE-2026-1001", "CVE-2026-1002"})
    assert total == 2 and {r["cve_id"] for r in rows} == {"CVE-2026-1000", "CVE-2026-1003"}
    assert search_nvd(engine_of(client), "acme", exclude={"CVE-2026-9999"})[0] == 4  # not a match


def test_no_searchable_word_is_no_match(client: TestClient) -> None:
    assert search_nvd(engine_of(client), "...") == (0, [])


# --- the index state -------------------------------------------------------------------------------
def state(**kw: object) -> NvdState:
    base = {
        "mode": "incremental", "backfill_started_at": None, "next_start_index": 0,
        "total_results": 10, "records_held": 10, "last_window_end": None,
        "last_success_at": to_utc_iso(FIXED_NOW), "last_attempt_at": to_utc_iso(FIXED_NOW),
        "last_error": None,
    }  # fmt: skip
    return NvdState(**{**base, **kw})  # type: ignore[arg-type]


def test_index_status_covers_every_state() -> None:
    assert index_status(state(last_attempt_at=None, last_success_at=None), FIXED_NOW) == "never"
    assert index_status(state(mode="backfill"), FIXED_NOW) == "building"
    assert index_status(state(mode="backfill", last_error="x"), FIXED_NOW) == "failing"
    assert index_status(state(), FIXED_NOW) == "ok"
    assert index_status(state(last_error="x"), FIXED_NOW) == "failing"
    later = FIXED_NOW + NVD_STALE_AFTER + timedelta(minutes=1)
    assert index_status(state(), later) == "stale"
    assert index_status(state(last_success_at=None), FIXED_NOW) == "stale"


def test_api_status_maps_the_index_to_ok_building_or_stale() -> None:
    assert api_status({"state": "never", "stale": False}) == "building"
    assert api_status({"state": "building", "stale": False}) == "building"
    assert api_status({"state": "failing", "stale": False}) == "ok"
    assert api_status({"state": "stale", "stale": True}) == "stale"
    assert api_status({"state": "ok", "stale": False}) == "ok"


def test_the_index_object_has_the_documented_fields(client: TestClient) -> None:
    seed(client, [rec(1, "x flaw")], total=1)
    info = index_info(engine_of(client), datetime.now(UTC))
    assert set(info) == {"state", "records_held", "total_results", "last_success_at", "stale"}
    assert info["state"] == "ok" and info["records_held"] == 1 and info["stale"] is False


# --- /search ---------------------------------------------------------------------------------------
def test_search_page_lists_nvd_matches_with_total_disclosure_and_update_time(
    client: TestClient,
) -> None:
    seed(client, [rec(i, f"Acme gateway flaw {i}") for i in range(12)])
    html = client.get("/search", params={"q": "acme gateway"}).text
    assert 'id="nvd-kw-h">NVD CVE list <span id="nvd-count">(12)</span>' in html
    assert len(hit_ids(html)) == 12 and "Show 2 more matches" in html
    assert "may include unrelated CVEs" in html and "Search index last updated" in html
    assert "Search index still building" not in html and "updates have been failing" not in html
    assert "hx-get" not in html and "Loading NVD matches" not in html  # no deferred section


def test_nvd_rows_show_a_severity_badge_and_flag_known_exploited_cves(client: TestClient) -> None:
    seed(client, [rec(1, "acme gateway flaw"), rec(2, "acme gateway flaw", sev="CRITICAL")])
    ds = Datasets(engine_of(client))
    ds.upsert_kev(
        parse_kev({"vulnerabilities": [kev_entry("CVE-2026-1001", "2026-12-01")]}), min_rows=1
    )
    html = client.get("/search", params={"q": "acme gateway"}).text
    rows = {
        m.group(1): m.group(0)
        for m in re.finditer(
            r'<li>\s*<a href="/cve/(CVE-[\d-]+)">.*?</li>', html.split('id="nvd-kw-h"')[1], re.S
        )
    }
    assert '<span class="sev sev-high">High 7.5</span>' in rows["CVE-2026-1001"]
    assert "Known exploited</span>" in rows["CVE-2026-1001"]
    assert "Known exploited" not in rows["CVE-2026-1002"]
    assert "in_kev" not in str(client.get("/api/v1/search", params={"q": "acme gateway"}).json())


def test_search_page_shows_the_newest_hundred_of_the_total(client: TestClient) -> None:
    seed(client, [rec(i, "acme flaw") for i in range(130)])
    html = client.get("/search", params={"q": "acme"}).text
    assert len(hit_ids(html)) == 100 and "Showing the newest 100 of 130" in html


def test_a_cve_already_under_stored_cves_is_not_repeated(client: TestClient) -> None:
    seed(client, [rec(1, "acme flaw"), rec(2, "acme flaw")])
    with engine_of(client).begin() as c:
        c.execute(
            text("INSERT INTO cve(cve_id, state, description, cna, published_at, cached_at) "
                 "VALUES ('CVE-2026-1001', 'published', 'acme flaw', 'x', "
                 "'2026-01-02T03:04:05Z', '2026-12-12T00:00:00Z')")
        )  # fmt: skip
    html = client.get("/search", params={"q": "acme"}).text
    assert hit_ids(html) == ["CVE-2026-1002"] and "(1)" in html.split('id="nvd-count">')[1][:6]


def test_building_index_shows_progress_and_partial_results(client: TestClient) -> None:
    seed(client, [rec(1, "acme flaw")], mode="backfill", total=400)
    html = client.get("/search", params={"q": "acme"}).text
    assert "Search index still building (1 of 400 records)" in html and hit_ids(html)
    html = client.get("/search", params={"q": "nomatchword"}).text
    assert "No match yet in the part of the index built so far" in html


def test_stale_index_says_so(client: TestClient) -> None:
    seed(client, [rec(1, "acme flaw")], synced=datetime.now(UTC) - timedelta(hours=30))
    html = client.get("/search", params={"q": "acme"}).text
    assert "updates have been failing; results may be missing recent CVEs" in html


def test_an_empty_index_is_building_not_an_error(client: TestClient) -> None:
    html = client.get("/search", params={"q": "acme"}).text
    assert "Search index still building" in html and "(0)" in html


def test_ineligible_text_skips_the_nvd_group_and_says_why(client: TestClient) -> None:
    seed(client, [rec(1, "a flaw")])
    html = client.get("/search", params={"q": "a"}).text
    assert (
        "Keyword search needs 2 to 64 characters" in html
        and 'id="nvd-kw-h">NVD CVE list' not in html
    )


def test_descriptions_and_the_keyword_are_escaped(client: TestClient) -> None:
    seed(client, [rec(1, "acme <script>alert(1)</script> flaw")])
    html = client.get("/search", params={"q": "acme"}).text
    assert "<script>alert(1)</script>" not in html


def test_the_retired_section_and_wait_parameter_are_gone(client: TestClient) -> None:
    assert client.get("/search/section/nvd", params={"q": "acme"}).status_code == 404
    html = client.get("/search", params={"q": "acme", "wait": "1"}).text
    assert "Load without waiting" not in html


def test_no_search_path_calls_an_upstream(client: TestClient, up: Upstream) -> None:
    seed(client, [rec(1, "acme flaw")])
    before = sum(up.calls.values())
    for url in ("/search?q=acme", "/api/v1/keyword?q=acme", "/api/v1/keyword/summary?k=acme"):
        assert client.get(url).status_code == 200
    assert sum(up.calls.values()) == before


# --- the JSON API ----------------------------------------------------------------------------------
def test_keyword_api_returns_the_documented_shape(client: TestClient) -> None:
    seed(client, [rec(i, "Acme gateway flaw") for i in range(3)])
    body = client.get("/api/v1/keyword", params={"q": "Acme"}).json()
    assert body["keyword"] == "acme" and body["total_results"] == 3 and body["also_searched"] == []
    assert body["status"] == "ok" and body["stale"] is False and body["retrieved_at"]
    assert body["index"]["state"] == "ok"
    assert set(body["hits"][0]) == {"cve_id", "published_at", "description", "cvss_severity"}
    assert len(body["hits"]) == 3 and body["problem"] is None
    assert body["source_url"].startswith("https://nvd.nist.gov/vuln/search/results?query=acme")


def test_keyword_api_reports_building_and_caps_hits_at_200(client: TestClient) -> None:
    seed(client, [rec(i, "acme flaw") for i in range(230)], mode="backfill", total=1000)
    body = client.get("/api/v1/keyword", params={"q": "acme"}).json()
    assert body["status"] == "building" and body["total_results"] == 230
    assert len(body["hits"]) == 200


def test_keyword_api_validation_and_no_rate_limit(client: TestClient) -> None:
    r = client.get("/api/v1/keyword", params={"q": "a"})
    assert r.status_code == 400 and "Parameter 'q'" in r.json()["detail"]
    assert client.get("/api/v1/keyword", params={"q": "CVE-2021-44228"}).status_code == 400
    assert client.get("/api/v1/keyword", params={"q": "x" * 300}).status_code == 400
    for i in range(30):  # no keyword-specific 429
        assert client.get("/api/v1/keyword", params={"q": f"word{i}"}).status_code == 200


def test_summary_reads_the_index_and_never_asks_for_a_refresh(client: TestClient) -> None:
    seed(client, [rec(i, "acme flaw") for i in range(3)])
    body = client.get("/api/v1/keyword/summary", params=[("k", "Acme"), ("k", "nomatch")]).json()
    assert body["index"]["state"] == "ok"
    first, second = body["summaries"]
    assert first["keyword"] == "acme" and first["cached"] is True and len(first["cve_ids"]) == 3
    assert first["refresh_due"] is False and second["refresh_due"] is False
    assert second["cve_ids"] == [] and second["retrieved_at"] == body["index"]["last_success_at"]


def test_summary_is_not_cached_until_the_index_holds_records(client: TestClient) -> None:
    body = client.get("/api/v1/keyword/summary", params={"k": "acme"}).json()
    assert body["index"]["state"] == "never" and body["summaries"][0]["cached"] is False


def test_summary_limits_and_validation(client: TestClient) -> None:
    assert client.get("/api/v1/keyword/summary").status_code == 400
    many = [("k", f"kw{i}") for i in range(21)]
    assert client.get("/api/v1/keyword/summary", params=many).status_code == 400
    assert client.get("/api/v1/keyword/summary", params={"k": "a"}).status_code == 400


# --- retired settings ------------------------------------------------------------------------------
def test_retired_settings_are_reported_when_set() -> None:
    assert retired_in_use({}) == []
    env = {name: "5" for name in RETIRED_SETTINGS} | {"SECBRIEF_LOG_LEVEL": "INFO"}
    assert retired_in_use(env) == list(RETIRED_SETTINGS)
    assert retired_in_use({RETIRED_SETTINGS[0]: " "}) == []


def test_the_app_warns_once_per_retired_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("SECBRIEF_KEYWORD_QUERIES_PER_HOUR", "10")
    with caplog.at_level("WARNING", logger="secbrief"):
        next(make_client(tmp_path, Upstream()))
    warned = [r.getMessage() for r in caplog.records if "retired" in r.getMessage()]
    assert len(warned) == 1 and "SECBRIEF_KEYWORD_QUERIES_PER_HOUR" in warned[0]
