"""Live contract tests (weekly CI job): fail if the KEV / EPSS formats drift from what our
parsers rely on."""

import zlib

import httpx
import pytest

from secbrief.connectors.epss import BULK_URL, EpssBulkConnector, EpssConnector, EpssScore
from secbrief.connectors.kev import URL as KEV_URL
from secbrief.connectors.kev import KevConnector, parse_kev

pytestmark = pytest.mark.contract


async def test_kev_live_contract() -> None:
    async with KevConnector.build_client() as c:
        resp = await c.get(KEV_URL)
    assert resp.status_code == 200 and resp.headers.get("etag")  # conditional requests rely on this
    rows = parse_kev(resp.json())
    assert len(rows) > 1000
    log4j = next(r for r in rows if r["cve_id"] == "CVE-2021-44228")
    assert log4j["date_added"] == "2021-12-10" and log4j["vendor"] and log4j["required_action"]
    assert {r["known_ransomware_use"] for r in rows} <= {"Known", "Unknown"}


async def test_epss_bulk_live_contract() -> None:
    """Follow the real redirects and check the head of the file: comment line, header, a row."""
    async with EpssBulkConnector.build_client() as c:
        async with c.stream(BULK_URL) as resp:
            assert resp.status_code == 200
            first = b""
            async for chunk in resp.aiter_bytes():
                first += chunk
                if len(first) > 4096:
                    break
    text = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(first).decode()
    lines = text.splitlines()
    assert lines[0].startswith("#model_version:") and "score_date:" in lines[0]
    assert lines[1] == "cve,epss,percentile"
    cve, score, pct = lines[2].split(",")
    assert cve.startswith("CVE-") and 0 <= float(score) <= 1 and 0 <= float(pct) <= 1


async def test_epss_api_live_contract(tmp_path: pytest.TempPathFactory) -> None:
    from secbrief.storage.datasets import Datasets
    from secbrief.storage.db import open_db

    engine = open_db(tmp_path)  # type: ignore[arg-type]
    try:
        async with EpssConnector.build_client() as c:
            [rec] = await EpssConnector(c, Datasets(engine)).fetch("CVE-2021-44228")
            assert isinstance(rec, EpssScore) and rec.score > 0.9 and rec.score_date
            assert await EpssConnector(c, Datasets(engine)).fetch("CVE-2099-99999") == []
    finally:
        engine.dispose()


def test_redirect_chain_is_the_one_we_allow_list() -> None:
    """cyentia.com -> empiricalsecurity.com -> dated file: every hop must be an allowed host."""
    with httpx.Client(follow_redirects=False, timeout=20) as http:
        url, hosts = "https://epss.cyentia.com/epss_scores-current.csv.gz", []
        for _ in range(5):
            r = http.get(url, headers={"Range": "bytes=0-0"})
            hosts.append(httpx.URL(url).host)
            if r.status_code not in (301, 302, 307, 308):
                break
            url = str(httpx.URL(url).join(r.headers["location"]))
    assert set(hosts) <= EpssBulkConnector.allowed_hosts
