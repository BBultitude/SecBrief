import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest
from helpers import FIXED_NOW

from secbrief.connectors.cveorg import CveOrgConnector, parse_cve_org
from secbrief.connectors.errors import CveNotFound, UpstreamError
from secbrief.connectors.nvd import NvdConnector, parse_nvd
from secbrief.connectors.records import CanonicalCve, NvdEnrichment
from secbrief.cve_id import cve_path, normalise_cve_id

FIX = Path(__file__).parent / "fixtures"
NOW = FIXED_NOW


def load(rel: str) -> Any:
    return json.loads((FIX / rel).read_text())


# --- parsers against recorded real responses --------------------------------------------------
def test_cve_org_rich_record() -> None:
    r = parse_cve_org(load("cve_org/CVE-2021-44228.json"), "CVE-2021-44228", NOW)
    assert (r.state, r.cna) == ("published", "apache")
    assert r.description and r.description.startswith("Apache Log4j2")
    assert r.published_at == datetime(2021, 12, 10, tzinfo=UTC)
    assert r.cwes == ("CWE-502", "CWE-400", "CWE-20")
    assert len(r.references) == 53
    assert urlparse(r.references[0].url).hostname == "logging.apache.org"
    assert r.metrics == ()  # this CNA published no CVSS; CISA-ADP scores are not CNA scores
    assert (r.source_id, r.source_url) == (
        "cve.org",
        "https://www.cve.org/CVERecord?id=CVE-2021-44228",
    )


def test_cve_org_cna_score() -> None:
    r = parse_cve_org(load("cve_org/CVE-2026-120011.json"), "CVE-2026-120011", NOW)
    [m] = r.metrics
    assert (m.source, m.version, m.base_score, m.severity) == ("cna", "3.1", 4.3, "MEDIUM")
    assert m.vector and m.vector.startswith("CVSS:3.1/")


def test_cve_org_rejected_uses_rejection_reason() -> None:
    r = parse_cve_org(load("cve_org/CVE-2016-1000014.json"), "CVE-2016-1000014", NOW)
    assert r.state == "rejected" and r.description and "DO NOT USE" in r.description


def test_cve_org_reserved_is_not_found() -> None:
    with pytest.raises(CveNotFound):
        parse_cve_org({"cveMetadata": {"state": "RESERVED"}}, "CVE-2024-0001", NOW)


def test_nvd_primary_scores_and_cwes() -> None:
    r = parse_nvd(load("nvd/CVE-2021-44228.json"), "CVE-2021-44228", NOW)
    [m] = r.metrics  # only the Primary (NVD) v3.1 entry; v2 and CNA/Secondary are excluded
    assert (m.source, m.version, m.base_score, m.severity) == ("nvd", "3.1", 10.0, "CRITICAL")
    assert r.cwes == ("CWE-20", "CWE-400", "CWE-502", "CWE-917")
    assert r.found and r.source_url == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"


def test_nvd_awaiting_analysis_has_no_primary_score() -> None:
    r = parse_nvd(load("nvd/CVE-2026-120011.json"), "CVE-2026-120011", NOW)
    assert r.found and r.metrics == () and r.cwes == ("CWE-863",)


def test_nvd_unknown_cve_is_empty_not_error() -> None:
    r = parse_nvd(load("nvd/CVE-2099-99999.json"), "CVE-2099-99999", NOW)
    assert not r.found and r.metrics == () and r.cwes == ()


# --- connectors over a mock transport ---------------------------------------------------------
def transport(handler: Any) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


def fixture_handler(req: httpx.Request) -> httpx.Response:
    if req.url.host == "cveawg.mitre.org":
        cve = req.url.path.rsplit("/", 1)[1]
        p = FIX / f"cve_org/{cve}.json"
        if p.exists():
            return httpx.Response(200, content=p.read_bytes())
        return httpx.Response(404, content=(FIX / "cve_org/CVE-2099-99999.404.json").read_bytes())
    cve = req.url.params["cveId"]
    return httpx.Response(200, content=(FIX / f"nvd/{cve}.json").read_bytes())


async def test_cveorg_connector_fetch_and_not_found() -> None:
    async with CveOrgConnector.build_client(transport=transport(fixture_handler)) as c:
        conn = CveOrgConnector(c)
        [rec] = await conn.fetch("CVE-2021-44228")
        assert isinstance(rec, CanonicalCve) and rec.cna == "apache"
        with pytest.raises(CveNotFound):
            await conn.fetch("CVE-2099-99999")


async def test_nvd_connector_fetch_and_api_key_header() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return fixture_handler(req)

    async with NvdConnector.build_client(transport=transport(handler)) as c:
        [rec] = await NvdConnector(c).fetch("CVE-2021-44228")
        assert isinstance(rec, NvdEnrichment) and rec.metrics
        await NvdConnector(c, api_key="K3Y").fetch("CVE-2021-44228")
    assert "apikey" not in seen[0].headers
    assert seen[1].headers["apikey"] == "K3Y"
    assert "K3Y" not in str(seen[1].url)  # header only, never in the URL


@pytest.mark.parametrize("status", [403, 429, 500, 503])
async def test_nvd_error_statuses_raise_upstream_error_without_leaking_key(status: int) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(status, text="body echoing K3Y")

    async with NvdConnector.build_client(transport=transport(handler)) as c:
        with pytest.raises(UpstreamError) as ei:
            await NvdConnector(c, api_key="K3Y").fetch("CVE-2021-44228")
    assert str(status) in str(ei.value) and "K3Y" not in str(ei.value)


@pytest.mark.parametrize("body", [b"not json", b"[]", b'{"vulnerabilities": [{"nope": 1}]}'])
async def test_malformed_responses_raise_upstream_error(body: bytes) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body)

    for cls in (CveOrgConnector, NvdConnector):
        async with cls.build_client(transport=transport(handler)) as c:
            with pytest.raises(UpstreamError, match="unexpected response"):
                await cls(c).fetch("CVE-2021-44228")


@pytest.mark.parametrize("bad", ["cve-2021-44228", "CVE-2021-1/../x", "CVE-2021-44228?x=1", ""])
async def test_connectors_refuse_non_canonical_ids(bad: str) -> None:
    async with CveOrgConnector.build_client(transport=transport(fixture_handler)) as c:
        with pytest.raises(ValueError):
            await CveOrgConnector(c).fetch(bad)


def test_normalise_cve_id() -> None:
    assert normalise_cve_id(" cve-2021-44228 ") == "CVE-2021-44228"
    assert normalise_cve_id("CVE-2021-1234567") == "CVE-2021-1234567"
    for bad in ("CVE-21-1", "CVE-2021-123", "CVE-2021-12a4", "CVE-2021-" + "9" * 40, "", "x"):
        assert normalise_cve_id(bad) is None


@pytest.mark.parametrize(
    "cve_id",
    ["CVE-2021-44228", "CVE-2026-0342", "CVE-2024-1000001", "CVE-1999-0067", "CVE-2021-1234567"],
)
def test_cve_path_returns_real_ids_unchanged(cve_id: str) -> None:
    assert normalise_cve_id(cve_id) == cve_id
    assert cve_path(cve_id) == f"/cve/{cve_id}"
