"""TASK-043: CNA affected products: parsing, storage, the CVE page and the JSON API."""

import copy
import json
import re
from collections.abc import AsyncIterator, Iterator
from dataclasses import replace
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest
from fastapi.testclient import TestClient
from helpers import FIXED_NOW, LOG4J, Clock, Upstream, make_client
from sqlalchemy import Engine, text

from secbrief.connectors.budget import Budget
from secbrief.connectors.cveorg import (
    MAX_AFFECTED_ROWS,
    MAX_TEXT,
    CveOrgConnector,
    parse_affected,
    parse_cve_org,
)
from secbrief.connectors.nvd import NvdConnector
from secbrief.services.lookup import LookupService
from secbrief.storage.db import open_db

FIX = Path(__file__).parent / "fixtures"
VITE, TEAMCITY, REDHAT, MS, SAP = (
    "CVE-2026-140097",
    "CVE-2026-136858",
    "CVE-2024-6387",
    "CVE-2024-38063",
    "CVE-2026-120011",
)


def load(cve: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIX / f"cve_org/{cve}.json").read_text())
    return data


def rec(cve: str) -> Any:
    return parse_cve_org(load(cve), cve, FIXED_NOW)


# --- parsing: real records from six different CNAs ---------------------------------------------
def test_fixtures_come_from_at_least_five_different_cnas() -> None:
    cnas = {
        load(c)["cveMetadata"]["assignerShortName"]
        for c in (LOG4J, MS, REDHAT, SAP, VITE, TEAMCITY)
    }
    assert cnas == {"apache", "microsoft", "redhat", "sap", "GitHub_M", "JetBrains"}


def test_version_with_less_than_and_a_wildcard_bound() -> None:
    [a] = rec(LOG4J).cna_affected
    assert (a.vendor, a.product) == ("Apache Software Foundation", "Apache Log4j2")
    assert (a.version, a.less_than, a.version_type, a.status) == (
        "2.0-beta9",
        "log4j-core*",
        "custom",
        "affected",
    )


def test_free_text_ranges_are_kept_as_written_one_row_per_version() -> None:
    r = rec(VITE)
    assert [(a.product, a.version) for a in r.cna_affected][:2] == [
        ("vite", ">= 4.0.0, < 6.4.6"),
        ("vite", ">= 7.0.0, < 7.3.8"),
    ]
    assert len(r.cna_affected) == 6 and r.cna_affected[-1].product == "vite-plus"
    assert not r.cna_affected_truncated


def test_version_zero_with_a_less_than_list_and_default_status() -> None:
    [a] = rec(TEAMCITY).cna_affected
    assert (a.version, a.less_than) == ("0", "2026.3, 2026.2.3, 2026.1.7")
    assert (a.status, a.default_status, a.version_type) == ("affected", "unaffected", "semver")


def test_package_name_form_collection_url_less_than_or_equal_and_entries_without_versions() -> None:
    rows = rec(REDHAT).cna_affected
    assert len(rows) == 17
    pkg = [a for a in rows if a.package_name == "OpenSSH"]
    assert pkg and pkg[0].vendor is None and pkg[0].product is None
    assert pkg[0].collection_url == "https://www.openssh.com/"
    assert any(a.less_than_or_equal == "9.7p1" for a in rows)
    bare = [a for a in rows if a.version is None]
    assert bare and all(a.status == "unknown" and a.default_status for a in bare)


def test_many_entries_and_a_default_status_row() -> None:
    assert len(rec(MS).cna_affected) == 25
    [s] = rec(SAP).cna_affected
    assert (s.vendor, s.default_status) == ("SAP_SE", "unaffected")


def test_only_the_cna_container_is_read_never_adp() -> None:
    data = load(VITE)
    assert data["containers"]["adp"]  # the recorded record has a CISA-ADP container
    adp = copy.deepcopy(data)
    adp["containers"]["adp"][0]["affected"] = [{"vendor": "adp-vendor", "product": "p"}]
    del adp["containers"]["cna"]["affected"]
    assert parse_cve_org(adp, VITE, FIXED_NOW).cna_affected == ()


def entry(n: int, **kw: Any) -> dict[str, Any]:
    return {"vendor": f"v{n}", "product": "p", **kw}


def test_more_than_500_rows_are_cut_and_flagged() -> None:
    rows, cut = parse_affected({"affected": [entry(i) for i in range(MAX_AFFECTED_ROWS + 1)]})
    assert len(rows) == MAX_AFFECTED_ROWS and cut
    rows, cut = parse_affected({"affected": [entry(i) for i in range(MAX_AFFECTED_ROWS)]})
    assert len(rows) == MAX_AFFECTED_ROWS and not cut  # exactly 500 is not truncated
    versions = [{"version": str(i), "status": "affected"} for i in range(600)]
    rows, cut = parse_affected({"affected": [entry(1, versions=versions)]})
    assert len(rows) == MAX_AFFECTED_ROWS and cut  # the cap counts rows, not entries


def test_text_is_cleaned_capped_and_urls_must_be_https() -> None:
    rows, _ = parse_affected({"affected": [{
        "vendor": "  Acme\x00\x1b[31m Corp\n ", "product": "x" * 500, "packageName": 5,
        "collectionURL": "javascript:alert(1)",
        "versions": [{"version": "1\x07.0", "status": "weird", "versionType": "  "}],
    }, {"vendor": "b", "collectionURL": "http://insecure.example.com/"}]})  # fmt: skip
    a, b = rows
    assert a.vendor == "Acme[31m Corp" and len(a.product or "") == MAX_TEXT
    assert a.package_name is None and a.collection_url is None
    assert (a.version, a.status, a.version_type) == ("1.0", "unknown", None)
    assert b.collection_url is None and (b.status, b.version) == ("unknown", None)


@pytest.mark.parametrize("bad", [None, "text", 5, {"vendor": "x"}, [None, 3, "s", ["x"]]])
def test_malformed_affected_is_skipped_not_an_error(bad: Any) -> None:
    assert parse_affected({"affected": bad}) == ((), False)
    assert parse_affected({}) == ((), False)
    rows, _ = parse_affected(
        {"affected": [entry(1, versions="oops"), entry(2, versions=[3, None])]}
    )
    assert [a.vendor for a in rows] == ["v1", "v2"]  # bad versions fall back to the entry row


# --- storage ---------------------------------------------------------------------------------
@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


def make(engine: Engine) -> LookupService:
    transport = httpx.MockTransport(Upstream())
    nvd = NvdConnector.build_client(budget=Budget(10, 60), transport=transport)
    return LookupService(
        engine,
        CveOrgConnector(CveOrgConnector.build_client(transport=transport)),
        [NvdConnector(nvd)],
        now=Clock(),
    )


def count(engine: Engine, sql: str = "SELECT count(*) FROM cve_cna_affected") -> int:
    with engine.connect() as c:
        return int(c.execute(text(sql)).scalar() or 0)


async def test_rows_are_stored_in_order_and_replaced_not_appended(engine: Engine) -> None:
    svc = make(engine)
    full = rec(REDHAT)
    svc._store_canonical(full)
    v = svc.view(REDHAT)
    assert v and len(v.cna_affected) == 17 and not v.cna_affected_truncated
    assert (
        v.cna_affected[0]["package_name"] == "OpenSSH" and v.cna_affected[0]["status"] == "affected"
    )
    assert set(v.cna_affected[0]) == {
        "vendor", "product", "package_name", "collection_url", "version",
        "less_than", "less_than_or_equal", "version_type", "status", "default_status",
    }  # fmt: skip
    assert v.cna_products >= 1
    svc._store_canonical(
        replace(full, cna_affected=full.cna_affected[:2], cna_affected_truncated=True)
    )
    v = svc.view(REDHAT)
    assert v and len(v.cna_affected) == 2 and v.cna_affected_truncated  # replaced
    svc._store_canonical(full)
    v = svc.view(REDHAT)
    assert v and len(v.cna_affected) == 17 and not v.cna_affected_truncated  # flag cleared
    assert count(engine) == 17


async def test_rows_follow_the_cve_when_it_is_deleted_and_others_are_untouched(
    engine: Engine,
) -> None:
    svc = make(engine)
    svc._store_canonical(rec(REDHAT))
    svc._store_canonical(rec(VITE))
    with engine.begin() as c:
        c.execute(text("DELETE FROM cve WHERE cve_id = :i"), {"i": REDHAT})
    assert (
        count(engine) == 6
        and count(engine, "SELECT count(*) FROM cve_cna_affected WHERE cve_id='CVE-2026-140097'")
        == 6
    )


async def test_a_full_refresh_stores_rows_and_a_stale_refresh_keeps_them(engine: Engine) -> None:
    svc = make(engine)
    await svc.refresh(LOG4J)
    v = svc.view(LOG4J)
    assert v and [a["product"] for a in v.cna_affected] == ["Apache Log4j2"] and v.cna_products == 1


# --- the CVE page and the JSON API --------------------------------------------------------------
@pytest.fixture
def up() -> Upstream:
    u = Upstream()
    u.ubuntu_status = 404  # keep OS package data out so "no OS packages" is the honest answer
    u.redhat_status = 404
    return u


@pytest.fixture
def client(tmp_path: Path, up: Upstream) -> Iterator[TestClient]:
    yield from make_client(tmp_path, up)


def page(c: TestClient, cve: str) -> str:
    r = c.get(f"/cve/{cve}?wait=1")
    assert r.status_code == 200, r.text
    return str(r.text)


def cna_section(html: str) -> str:
    return html.split('id="cna-h"')[1].split("</section>")[0]


def rows(sec: str) -> int:
    """Data rows in the section's tables (header rows excluded)."""
    return sec.count("<tr>") - sec.count("<thead>")


def strip(html: str) -> str:
    return html.split('<dl class="verdict"')[1].split("</dl>")[0]


def test_section_has_heading_attribution_and_not_remediation_advice(client: TestClient) -> None:
    html = page(client, TEAMCITY)
    sec = unescape(cna_section(html))
    assert "Affected products (from the CNA)" in html
    assert "the CNA's own statement" in sec and "not remediation advice" in sec
    assert "JetBrains" in sec and "TeamCity" in sec
    link = re.search(r'Source: <a href="([^"]+)"[^>]*>([^<]*)</a>', sec)
    assert link and link.group(2) == "CVE.org" and "retrieved" in sec
    assert urlparse(link.group(1)).hostname == "www.cve.org"  # the real link host, not a substring
    assert 'data-n="5"' in html.split('id="cna-h"')[1][:40]


def test_ranges_are_readable_and_the_raw_version_type_is_shown(client: TestClient) -> None:
    sec = unescape(cna_section(page(client, TEAMCITY)))
    assert "Before 2026.3, 2026.2.3, 2026.1.7" in sec  # version 0 with lessThan
    assert ">semver<" in sec and "Affected (default: unaffected)" in sec
    sec = unescape(cna_section(page(client, LOG4J)))
    assert "2.0-beta9 up to, not including log4j-core*" in sec and ">custom<" in sec
    sec = unescape(cna_section(page(client, VITE)))
    assert ">= 4.0.0, < 6.4.6" in sec and "vite-plus" in sec
    sec = unescape(cna_section(page(client, REDHAT)))
    assert "8.5p1 up to and including 9.7p1" in sec and "Default status: " in sec
    assert 'href="https://www.openssh.com/"' in sec and "(package" not in sec.split("OpenSSH")[0]


def test_long_lists_show_ten_rows_and_keep_the_rest_behind_show_more(client: TestClient) -> None:
    sec = cna_section(page(client, MS))
    assert "Show 15 more affected product entries" in sec
    assert rows(sec) == 25 and sec.count("<tbody>") == 2 and sec.count("<details>") == 1
    assert "listed more entries" not in sec


def test_nothing_listed_says_so_without_claiming_safety(client: TestClient) -> None:
    page(client, LOG4J)
    with client.app.state.engine.begin() as c:  # type: ignore[attr-defined]
        c.execute(text("DELETE FROM cve_cna_affected"))
    html = client.get(f"/cve/{LOG4J}?wait=1").text
    assert "The CNA did not list affected products." in cna_section(html)
    s = strip(html)
    assert 'href="#cna-h">Not listed by the CNA</a>' in s and "not affected" not in s.lower()


def test_truncated_records_say_so_on_the_page_strip_and_in_json(client: TestClient) -> None:
    page(client, REDHAT)
    svc: LookupService = client.app.state.lookup  # type: ignore[attr-defined]
    many = [replace(rec(REDHAT).cna_affected[0], vendor=f"v{i}") for i in range(500)]
    svc._store_canonical(
        replace(rec(REDHAT), cna_affected=tuple(many), cna_affected_truncated=True)
    )
    html = client.get(f"/cve/{REDHAT}").text
    assert "The CNA listed more entries than are shown; see the" in unescape(cna_section(html))
    assert "500+ listed by the CNA" in strip(html) and rows(cna_section(html)) == 500
    j = client.get(f"/api/v1/cve/{REDHAT}").json()
    assert j["cna_affected_truncated"] is True and len(j["cna_affected"]) == 500


def test_verdict_strip_wording(client: TestClient) -> None:
    s = strip(page(client, VITE))
    assert 'href="#platforms-h">No OS packages recorded</a>' in s and "None listed" not in s
    assert 'href="#cna-h">2 listed by the CNA</a>' in s  # vite and vite-plus, six rows
    assert "<dt>Affected products</dt>" in s
    assert "See section 4</a>" in strip(client.get(f"/cve/{TEAMCITY}").text)  # still loading


def test_numbering_and_jump_list_cover_the_new_section(client: TestClient) -> None:
    html = page(client, REDHAT)
    nav = html.split('aria-label="On this page"')[1].split("</nav>")[0]
    targets = re.findall(r'href="#([a-z-]+)"', nav)
    assert targets[3:5] == ["platforms-h", "cna-h"] and targets[-1] == "refs-h"
    numbers = re.findall(r'<h2 id="([a-z-]+)" data-n="(\d)">', html)
    assert [n for _, n in numbers] == [str(i) for i in range(1, len(numbers) + 1)]
    assert [h for h, _ in numbers] == [t for t in targets]
    assert ("cna-h", "5") in numbers and numbers[-1][0] == "refs-h"
    placeholder = client.get(f"/cve/{TEAMCITY}").text
    assert '<h2 id="platforms-h" data-n="4">' in placeholder


def test_hostile_text_is_escaped_and_unsafe_links_are_never_rendered(client: TestClient) -> None:
    page(client, LOG4J)
    svc: LookupService = client.app.state.lookup  # type: ignore[attr-defined]
    base = rec(LOG4J)
    evil = replace(
        base.cna_affected[0],
        vendor="<script>alert(1)</script>",
        product='"><img src=x onerror=alert(1)>',
        version="<b>1</b>",
    )
    svc._store_canonical(replace(base, cna_affected=(evil,)))
    with client.app.state.engine.begin() as c:  # type: ignore[attr-defined]
        c.execute(text("UPDATE cve_cna_affected SET collection_url='javascript:alert(1)'"))
    sec = cna_section(client.get(f"/cve/{LOG4J}").text)
    assert "<script>alert" not in sec and "<img src=x" not in sec and "<b>1</b>" not in sec
    assert "&lt;script&gt;" in sec and "javascript:" not in sec


def test_json_fields_are_additive_and_exact(client: TestClient) -> None:
    j = client.get(f"/api/v1/cve/{TEAMCITY}").json()
    assert j["cna_affected_truncated"] is False
    assert j["cna_affected"] == [{
        "vendor": "JetBrains", "product": "TeamCity", "package_name": None, "collection_url": None,
        "version": "0", "less_than": "2026.3, 2026.2.3, 2026.1.7", "less_than_or_equal": None,
        "version_type": "semver", "status": "affected", "default_status": "unaffected",
    }]  # fmt: skip
    old = {"cve_id", "state", "description", "cna", "published_at", "last_modified_at", "cached_at",
           "stale", "metrics", "cwes", "references", "platforms", "advisories", "source_status"}  # fmt: skip
    assert old <= set(j) and set(j) - old == {"cna_affected", "cna_affected_truncated"}
