import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from helpers import FIX, Upstream, epss_gz, kev_entry, kev_json
from sqlalchemy import Engine, text

import secbrief.connectors.epss as epss_mod
from secbrief.connectors.epss import EpssBulkConnector, EpssConnector, EpssScore, parse_epss_api
from secbrief.connectors.errors import HostNotAllowed, UpstreamError
from secbrief.connectors.kev import KevConnector, parse_kev
from secbrief.storage.datasets import Datasets
from secbrief.storage.db import open_db


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


@pytest.fixture
def up() -> Upstream:
    return Upstream()


def count(engine: Engine, sql: str) -> int:
    with engine.connect() as c:
        return int(c.execute(text(sql)).scalar() or 0)


# --- KEV --------------------------------------------------------------------------------------
def test_parse_kev_real_sample() -> None:
    rows = parse_kev(json.loads((FIX / "kev/sample.json").read_text()))
    assert len(rows) == 6
    log4j = next(r for r in rows if r["cve_id"] == "CVE-2021-44228")
    assert log4j["date_added"] == "2021-12-10" and log4j["known_ransomware_use"] == "Known"
    assert log4j["vendor"] and log4j["product"] and log4j["required_action"] and log4j["due_date"]
    assert set(log4j) == {"cve_id", "vendor", "product", "name", "date_added", "due_date",
                          "known_ransomware_use", "required_action", "notes"}  # fmt: skip
    assert "Log4j2" in log4j["name"]  # CISA's vulnerabilityName


def test_parse_kev_skips_malformed_entries_instead_of_guessing() -> None:
    good = kev_entry("CVE-2026-0001", "2026-12-01")
    data = {"vulnerabilities": [good, {"cveID": "nope", "dateAdded": "2026-12-01"},
                                {"cveID": "CVE-2026-0002", "dateAdded": "yesterday"},
                                {"cveID": "CVE-2026-0003"}, "junk"]}  # fmt: skip
    assert [r["cve_id"] for r in parse_kev(data)] == ["CVE-2026-0001"]


async def test_kev_sync_loads_uses_etag_and_reports_new_ids(engine: Engine, up: Upstream) -> None:
    up.kev_body = kev_json([kev_entry("CVE-2026-0001", "2026-12-10")])
    ds = Datasets(engine)
    async with KevConnector.build_client(transport=httpx.MockTransport(up)) as client:
        kev = KevConnector(client, ds)
        assert (
            await kev.sync() == 120 and "CVE-2026-0001" in kev.new_ids and len(kev.new_ids) == 120
        )
        assert await kev.sync() == 0 and kev.new_ids == []  # second call sends If-None-Match -> 304
        up.kev_etag = '"v2"'
        up.kev_body = kev_json(
            [kev_entry("CVE-2026-0001", "2026-12-10"), kev_entry("CVE-2026-0009", "2026-12-12")],
            pad_to=121,  # same 119 padding entries as the first catalogue
        )
        assert await kev.sync() == 1 and kev.new_ids == ["CVE-2026-0009"]  # only the addition
    assert up.calls["kev"] == 3
    assert count(engine, "SELECT count(*) FROM kev") == 121


@pytest.mark.parametrize("status", [403, 500, 503])
async def test_kev_http_errors_raise_upstream_error(
    engine: Engine, up: Upstream, status: int
) -> None:
    up.kev_status = status
    async with KevConnector.build_client(transport=httpx.MockTransport(up)) as client:
        with pytest.raises(UpstreamError, match=str(status)):
            await KevConnector(client, Datasets(engine)).sync()


@pytest.mark.parametrize("body", [b"not json", b"[]", b'{"nope": 1}'])
async def test_kev_malformed_feed_raises_and_keeps_data(
    engine: Engine, up: Upstream, body: bytes
) -> None:
    ds = Datasets(engine)
    up.kev_body = kev_json([])
    async with KevConnector.build_client(transport=httpx.MockTransport(up)) as client:
        kev = KevConnector(client, ds)
        await kev.sync()
        up.kev_etag, up.kev_body = '"v2"', body
        with pytest.raises(UpstreamError):
            await kev.sync()
    assert count(engine, "SELECT count(*) FROM kev") == 120  # a bad feed never wipes the catalogue


async def test_kev_tiny_feed_is_refused(engine: Engine, up: Upstream) -> None:
    up.kev_body = kev_json([kev_entry("CVE-2026-0001", "2026-12-10")], pad_to=1)
    async with KevConnector.build_client(transport=httpx.MockTransport(up)) as client:
        with pytest.raises(UpstreamError, match="refusing"):
            await KevConnector(client, Datasets(engine)).sync()
    assert count(engine, "SELECT count(*) FROM kev") == 0


# --- EPSS bulk ---------------------------------------------------------------------------------
async def test_epss_bulk_follows_redirects_streams_and_loads(engine: Engine, up: Upstream) -> None:
    up.epss_gz = epss_gz([("CVE-2021-44228", 0.99999, 1.0)])
    async with EpssBulkConnector.build_client(transport=httpx.MockTransport(up)) as client:
        assert await EpssBulkConnector(client, Datasets(engine)).sync() == 1200
    assert up.calls["epss-bulk"] == 2  # the "current" URL, then the dated file it redirects to
    assert count(engine, "SELECT count(*) FROM epss_latest WHERE cve_id='CVE-2021-44228'") == 1


async def test_epss_bulk_redirect_to_foreign_host_is_refused(engine: Engine) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://evil.example.org/x.csv.gz"})

    async with EpssBulkConnector.build_client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(HostNotAllowed):
            await EpssBulkConnector(client, Datasets(engine)).sync()


async def test_epss_bulk_download_size_is_capped(
    engine: Engine, up: Upstream, monkeypatch: pytest.MonkeyPatch
) -> None:
    up.epss_gz = epss_gz([])
    monkeypatch.setattr(epss_mod, "MAX_DOWNLOAD_BYTES", 100)
    async with EpssBulkConnector.build_client(transport=httpx.MockTransport(up)) as client:
        with pytest.raises(UpstreamError, match="too large"):
            await EpssBulkConnector(client, Datasets(engine)).sync()
    assert count(engine, "SELECT count(*) FROM epss_latest") == 0


@pytest.mark.parametrize("body", [b"this is not gzip", b"\x1f\x8b\x08garbage", epss_gz([])[:200]])
async def test_epss_bulk_corrupt_downloads_raise_upstream_error(
    engine: Engine, up: Upstream, body: bytes
) -> None:
    up.epss_gz = body
    async with EpssBulkConnector.build_client(transport=httpx.MockTransport(up)) as client:
        with pytest.raises(UpstreamError):
            await EpssBulkConnector(client, Datasets(engine)).sync()
    assert count(engine, "SELECT count(*) FROM epss_latest") == 0


# --- EPSS per-CVE fallback ---------------------------------------------------------------------
def test_parse_epss_api_real_responses() -> None:
    now = datetime.now(UTC)
    [r] = parse_epss_api(
        json.loads((FIX / "epss/CVE-2021-44228.json").read_text()), "CVE-2021-44228", now
    )
    assert (
        r.score == pytest.approx(0.99999) and r.percentile == 1.0 and r.score_date == "2026-12-11"
    )
    assert r.source_url == "https://www.first.org/epss/"
    assert (
        parse_epss_api(
            json.loads((FIX / "epss/CVE-2099-99999.json").read_text()), "CVE-2099-99999", now
        )
        == []
    )


async def test_epss_fallback_connector(engine: Engine, up: Upstream) -> None:
    ds = Datasets(engine)
    async with EpssConnector.build_client(transport=httpx.MockTransport(up)) as client:
        conn = EpssConnector(client, ds)
        [rec] = await conn.fetch("CVE-2021-44228")
        assert isinstance(rec, EpssScore) and rec.score_date == "2026-12-11"
        assert await conn.fetch("CVE-2099-99999") == []  # no score yet: not an error
        assert not conn.satisfied("CVE-2021-44228")
        ds.upsert_epss_latest("CVE-2021-44228", 0.5, 0.5, "2026-12-11")
        assert conn.satisfied("CVE-2021-44228")  # bulk data covers it: no API call needed
        with pytest.raises(ValueError):
            await conn.fetch("cve-2021-44228")


@pytest.mark.parametrize("payload", [b"nope", b'{"data": [{"cve": "CVE-2021-44228"}]}',
                                     b'{"data": [{"cve":"CVE-2021-44228","epss":"7","percentile":"1","date":"2026-12-11"}]}'])  # fmt: skip
async def test_epss_fallback_malformed_or_out_of_range(engine: Engine, payload: bytes) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=payload)

    async with EpssConnector.build_client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(UpstreamError, match="unexpected"):
            await EpssConnector(client, Datasets(engine)).fetch("CVE-2021-44228")


async def test_stream_helper_respects_allow_list_and_budget() -> None:
    from secbrief.connectors.budget import Budget
    from secbrief.connectors.client import UpstreamClient
    from secbrief.connectors.errors import SourceBusy

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x")

    c: Any = UpstreamClient(
        "t", {"ok.example.com"}, Budget(1, 3600), transport=httpx.MockTransport(handler)
    )
    async with c.stream("https://ok.example.com/a") as r:
        assert (await r.aread()) == b"x"
    with pytest.raises(SourceBusy):
        async with c.stream("https://ok.example.com/a"):
            pass
    with pytest.raises(HostNotAllowed):
        async with c.stream("https://evil.example.org/a"):
            pass
    await c.aclose()


def test_a_synced_kev_row_without_a_name_gets_it_at_the_next_sync(engine: Engine) -> None:
    """DC4-05: rows loaded before the `name` column existed are filled by the next full sync."""
    ds = Datasets(engine)
    rows = parse_kev({"vulnerabilities": [kev_entry("CVE-2026-0001", "2026-12-01", name="Named")]})
    ds.upsert_kev(rows, min_rows=1)
    with engine.begin() as c:
        c.execute(text("UPDATE kev SET name = NULL"))
    changed, new = ds.upsert_kev(rows, min_rows=1)
    assert (changed, new) == (1, [])
    with engine.connect() as c:
        assert c.execute(text("SELECT name FROM kev")).scalar() == "Named"
