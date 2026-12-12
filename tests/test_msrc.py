import json
from collections.abc import Iterator
from datetime import UTC, datetime
from html import unescape
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from helpers import FIX, Upstream, make_client
from sqlalchemy import Engine, text

from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.lifecycle import parse_product
from secbrief.connectors.msrc import MsrcConnector, parse_msrc
from secbrief.services.platforms import EOL_TEXT, lifecycle_candidates, windows_platform
from secbrief.storage.lifecycle import LifecycleStore

WIN = "CVE-2024-38063"  # Windows TCP/IP RCE: 37 products, Mitigation + FAQ articles
OLD = "CVE-2017-0144"  # EternalBlue: old products (Windows 7, 8.1, Server 2008 R2, Vista)
NOW = datetime(2026, 12, 12, tzinfo=UTC)


def load(kind: str, cve: str) -> dict[str, Any]:
    d: dict[str, Any] = json.loads((FIX / f"msrc/{kind}_{cve}.json").read_text())
    return d


def parsed(cve: str) -> Any:
    return parse_msrc(load("vulnerability", cve), load("affectedProduct", cve), cve, NOW)


# --- parser (real recorded responses) ------------------------------------------------------------
def test_windows_cve_parses_products_kbs_and_vendor_text() -> None:
    rec = parsed(WIN)
    assert rec.found and rec.source_url.endswith(f"/vulnerability/{WIN}")
    assert len(rec.products) == 37 and all(p.name.startswith("Windows") for p in rec.products)
    p = next(p for p in rec.products if p.name == "Windows 11 Version 24H2 for x64-based Systems")
    [kb] = p.kbs
    assert (kb.kb_number, kb.fixed_build, kb.supersedes, kb.reboot_required) == (
        "5041571", "10.0.26100.1457", "5040435", "Yes",
    )  # fmt: skip
    assert kb.url == "https://support.microsoft.com/help/5041571" and kb.kind == "Security Update"
    kinds = [a.kind for a in rec.advisories]
    assert kinds[0] == "exploitability" and "mitigation" in kinds and "faq" in kinds
    assert "Exploitation More Likely" in rec.advisories[0].text


def test_old_cve_with_several_kbs_and_missing_fixed_build() -> None:
    rec = parsed(OLD)
    p81 = next(p for p in rec.products if p.name == "Windows 8.1 for x64-based systems")
    assert {kb.kind for kb in p81.kbs} == {"Monthly Rollup", "Security Only"}
    assert all(kb.fixed_build is None for kb in p81.kbs)  # not every KB names a build


def test_non_windows_products_are_not_listed() -> None:
    rec = parsed("CVE-2021-44228")  # Log4j: MSRC lists Azure/SQL Server items only
    assert rec.found and rec.products == ()


def test_unknown_cve_is_not_found_rather_than_an_error() -> None:
    rec = parse_msrc(None, load("affectedProduct", "CVE-2099-0001"), "CVE-2099-0001", NOW)
    assert not rec.found and rec.products == () and rec.advisories == ()


def test_truncated_product_list_is_refused() -> None:
    with pytest.raises(UpstreamError, match="truncated"):
        parse_msrc(None, {"@odata.count": 5, "value": []}, WIN, NOW)


def test_vendor_supplied_kb_scheme_is_never_kept_and_odd_rows_are_dropped() -> None:
    row = {"productFamily": "Windows", "product": "Windows 11 Version 24H2 for x64-based Systems"}
    kbs = [{"articleName": "123", "articleUrl": "javascript:alert(1)"}, {"articleName": ""}]
    other = {"productFamily": "Azure", "product": "Windows Azure Pack"}  # not an OS family
    rec = parse_msrc(None, {"value": [{**row, "kbArticles": kbs}, other]}, WIN, NOW)
    [p] = rec.products
    assert [(k.kb_number, k.url) for k in p.kbs] == [
        ("123", "https://support.microsoft.com/help/123")
    ]


def test_oversized_vendor_text_is_capped() -> None:
    vuln = {"articles": [{"articleType": "FAQ", "description": "x" * 100_000}]}
    assert len(parse_msrc(vuln, {"value": []}, WIN, NOW).advisories[0].text) == 20_000


# --- platform mapping ------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("raw", "mapped"),
    [
        ("Windows 11 Version 24H2 for x64-based Systems", ("Windows", "11-24h2")),
        ("Windows 11 version 21H2 for ARM64-based Systems", ("Windows", "11-21h2")),
        ("Windows 10 Version 22H2 for 32-bit Systems", ("Windows", "10-22h2")),
        ("Windows 10 for x64-based Systems", ("Windows", "10-1507")),
        ("Windows 8.1 for x64-based systems", ("Windows", "8.1")),
        ("Windows 7 for 32-bit Systems Service Pack 1", ("Windows", "7-sp1")),
        ("Windows Server 2022", ("Windows Server", "2022")),
        ("Windows Server 2022 (Server Core installation)", ("Windows Server", "2022")),
        ("Windows Server 2022, 23H2 Edition (Server Core installation)", ("Windows Server", "23h2-ac")),
        ("Windows Server 2012 R2 (Server Core installation)", ("Windows Server", "2012-r2")),
        ("Windows Server 2012", ("Windows Server", "2012")),
        ("Windows Server 2008 R2 for x64-based Systems Service Pack 1", ("Windows Server", "2008-r2-sp1")),
        ("Windows Server 2008 for 32-bit Systems Service Pack 2", ("Windows Server", "2008-sp2")),
        ("Windows Server, version 20H2 (Server Core Installation)", ("Windows Server", "20h2-sac")),
        ("Windows Vista Service Pack 2", ("Windows Vista Service Pack 2", "")),  # unmapped: kept raw
        ("Windows RT 8.1", ("Windows RT 8.1", "")),
    ],
)  # fmt: skip
def test_windows_product_mapping(raw: str, mapped: tuple[str, str]) -> None:
    assert windows_platform(raw) == mapped


def test_every_mapped_release_exists_in_endoflife_data() -> None:
    """The mapping must produce release names endoflife.date really uses (Windows client
    versions resolve through the -e/-w candidates)."""
    have = {
        (slug, r["release"])
        for slug in ("windows", "windows-server")
        for r in parse_product(json.loads((FIX / f"endoflife/{slug}.json").read_text()))
    }
    names = {p.name for cve in (WIN, OLD, "CVE-2020-1472") for p in parsed(cve).products}
    for raw in names:
        product, release = windows_platform(raw)
        if release:
            hit = [k for k in lifecycle_candidates("windows", product, release) if k in have]
            assert hit, f"{raw!r} -> {product} {release} has no lifecycle row"


def test_client_platform_prefers_the_later_enterprise_row(tmp_path: Path) -> None:
    from secbrief.storage.db import open_db

    engine = open_db(tmp_path)
    store = LifecycleStore(engine)
    rows = parse_product(json.loads((FIX / "endoflife/windows.json").read_text()))
    store.upsert(rows)
    pid = store.ensure_platform("windows", "Windows", "11-24h2")
    with engine.connect() as c:
        got = c.execute(
            text(
                "SELECT l.release FROM platform p JOIN lifecycle l USING (lifecycle_id) WHERE p.platform_id=:p"
            ),
            {"p": pid},
        ).scalar()
    engine.dispose()
    assert got == "11-24h2-e"


# --- connector -------------------------------------------------------------------------------------
def connector(handler: Any) -> MsrcConnector:
    return MsrcConnector(MsrcConnector.build_client(transport=httpx.MockTransport(handler)))


async def test_fetch_makes_two_per_cve_calls_with_a_safe_filter() -> None:
    seen: list[httpx.Request] = []
    up = Upstream()

    async def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return await up(req)

    [rec] = await connector(handler).fetch(WIN)
    assert len(rec.products) == 37  # type: ignore[attr-defined]
    assert {r.url.host for r in seen} == {"api.msrc.microsoft.com"} and len(seen) == 2
    assert any(r.url.params.get("$filter") == f"cveNumber eq '{WIN}'" for r in seen)


async def test_fetch_unknown_cve_is_found_false() -> None:
    [rec] = await connector(Upstream()).fetch("CVE-2099-0001")
    assert not rec.found  # type: ignore[attr-defined]


@pytest.mark.parametrize("bad", ["cve-2024-1", "CVE-2024-1234' or 1 eq 1", "CVE-2024-1234 "])
async def test_fetch_refuses_non_canonical_ids_before_any_request(bad: str) -> None:
    up = Upstream()
    with pytest.raises(ValueError):
        await connector(up).fetch(bad)
    assert not up.calls


async def test_fetch_server_error_and_garbage_are_upstream_errors() -> None:
    up = Upstream()
    up.msrc_status = 503
    with pytest.raises(UpstreamError, match="HTTP 503"):
        await connector(up).fetch(WIN)
    up.msrc_status = None
    up.msrc_body[("affectedProduct", WIN)] = b'{"nope": 1}'
    with pytest.raises(UpstreamError, match="unexpected response format"):
        await connector(up).fetch(WIN)


# --- end to end through the app (storage, page, API) ------------------------------------------------
@pytest.fixture
def up() -> Upstream:
    return Upstream()


@pytest.fixture
def client(tmp_path: Path, up: Upstream) -> Iterator[TestClient]:
    yield from make_client(tmp_path, up)


def seed_lifecycle(c: TestClient) -> None:
    engine: Engine = c.app.state.engine  # type: ignore[attr-defined]
    store = LifecycleStore(engine)
    for slug in ("windows", "windows-server"):
        store.upsert(parse_product(json.loads((FIX / f"endoflife/{slug}.json").read_text())))


def platforms_text(html: str) -> str:
    return unescape(html.split('id="platforms-h"')[1].split("</section>")[0])


def test_page_lists_kbs_vendor_names_and_vendor_text(client: TestClient, up: Upstream) -> None:
    seed_lifecycle(client)
    html = client.get(f"/cve/{WIN}?wait=1").text
    sec = platforms_text(html)
    assert "Windows 11-24h2" in sec and "(affected)" in sec
    assert "KB5041571" in sec and "fixed in build 10.0.26100.1457" in sec
    assert 'href="https://support.microsoft.com/help/5041571"' in html
    assert "Windows 11 Version 24H2 for x64-based Systems" in sec  # raw name next to the platform
    assert "Windows 11 Version 24H2 for ARM64-based Systems" in sec
    assert "Mitigations (Microsoft)" in sec and "FAQ (Microsoft)" in sec
    assert "Exploitation More Likely" in sec
    assert "Source: <a" in html.split('id="platforms-h"')[1] and "Microsoft MSRC" in sec
    assert sec.count("KB5041571") == 1  # one platform, same KB for both architectures


def test_eol_windows_products_get_the_banner_and_edition_note(client: TestClient) -> None:
    seed_lifecycle(client)
    sec = platforms_text(client.get(f"/cve/{OLD}?wait=1").text)
    assert EOL_TEXT in sec  # Windows 7 / Server 2008 R2 are long past end of support
    assert "No vendor remediation" not in sec  # every listed product has a KB


def test_product_without_any_update_shows_the_fr03_message(
    client: TestClient, up: Upstream
) -> None:
    ap = load("affectedProduct", WIN)
    ap["value"] = [{**ap["value"][0], "kbArticles": []}]
    ap["@odata.count"] = 1
    up.msrc_body[("affectedProduct", WIN)] = json.dumps(ap).encode()
    sec = platforms_text(client.get(f"/cve/{WIN}?wait=1").text)
    assert "No vendor remediation published (as of " in sec and "KB5041571" not in sec


def test_hostile_vendor_html_is_rendered_inert(client: TestClient, up: Upstream) -> None:
    v = load("vulnerability", WIN)
    v["articles"] = [
        {"articleType": "Workaround", "description": "<p>ok</p><script>alert(1)</script>"
         '<img src=x onerror=alert(2)><a href="javascript:alert(3)">x</a>'}
    ]  # fmt: skip
    up.msrc_body[("vulnerability", WIN)] = json.dumps(v).encode()
    html = client.get(f"/cve/{WIN}?wait=1").text
    sec = html.split('id="platforms-h"')[1].split("</section>")[0]
    assert "<p>ok</p>" in sec and "Workarounds (Microsoft)" in sec
    for bad in ("<script", "onerror", "javascript:", "<img"):
        assert bad not in sec


def test_msrc_loads_progressively_and_degrades_on_its_own(client: TestClient, up: Upstream) -> None:
    html = client.get(f"/cve/{WIN}").text
    assert f'hx-get="/cve/{WIN}/section/platforms"' in html and up.calls["msrc"] == 0
    part = client.get(f"/cve/{WIN}/section/platforms")
    assert part.status_code == 200 and "<html" not in part.text and "KB5041571" in part.text
    assert up.calls["msrc"] == 2


def test_msrc_outage_marks_only_that_section_unavailable(client: TestClient, up: Upstream) -> None:
    up.msrc_status = 503
    r = client.get(f"/cve/{WIN}?wait=1")
    assert r.status_code == 200 and "Overview" in r.text  # the rest of the page still renders
    assert "Source unavailable" in platforms_text(r.text)


def test_cve_with_no_msrc_entry_says_so(client: TestClient) -> None:
    sec = platforms_text(client.get("/cve/CVE-2021-44228?wait=1").text)
    assert "lists no Windows products" in sec and "<li>" not in sec


def test_api_exposes_platforms_remediation_and_advisories(client: TestClient) -> None:
    body = client.get(f"/api/v1/cve/{WIN}").json()
    assert body["source_status"]["msrc"]["status"] == "ok"
    p = next(p for p in body["platforms"] if p["release"] == "11-24h2")
    assert p["remediations"][0]["kb_number"] == "5041571"
    assert {"Windows 11 Version 24H2 for ARM64-based Systems"} <= set(p["vendor_products"])
    assert {a["kind"] for a in body["advisories"]} >= {"exploitability", "mitigation", "faq"}


def test_refresh_replaces_rather_than_duplicates(client: TestClient, up: Upstream) -> None:
    client.get(f"/cve/{WIN}?wait=1")
    engine: Engine = client.app.state.engine  # type: ignore[attr-defined]
    counts = "SELECT (SELECT count(*) FROM remediation), (SELECT count(*) FROM affected_platform), (SELECT count(*) FROM cve_advisory), (SELECT count(*) FROM affected_vendor_product)"
    with engine.connect() as c:
        before = c.execute(text(counts)).one()
        c.execute(text("SELECT 1"))
    with engine.begin() as c:
        c.execute(
            text("UPDATE cve_source SET retrieved_at='2020-01-01T00:00:00Z' WHERE source_id='msrc'")
        )
    client.app.state.lookup._attempts.clear()  # type: ignore[attr-defined]  # skip the 5-minute back-off
    client.get(f"/cve/{WIN}?wait=1")  # stale -> MSRC refetched and stored again
    assert up.calls["msrc"] == 4
    with engine.connect() as c:
        assert c.execute(text(counts)).one() == before
