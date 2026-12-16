"""TASK-012: Red Hat Security Data connector, RHEL rebuild rows, and their page output."""

import json
import re
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from html import unescape
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from helpers import FIX, LOG4J, Upstream, make_client
from sqlalchemy import Engine, text
from sqlalchemy.exc import IntegrityError

from secbrief.connectors.cveorg import CveOrgConnector
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.lifecycle import parse_product
from secbrief.connectors.redhat import RedHatConnector, parse_redhat
from secbrief.services.lookup import LookupService
from secbrief.services.platforms import (
    APPLIANCE_TEXT,
    EOL_TEXT,
    REBUILD_ERRATA,
    REBUILD_RELEASES,
    RHEL_STREAMS_TEXT,
)
from secbrief.storage.db import make_engine, open_db
from secbrief.storage.lifecycle import LifecycleStore

NOW = datetime(2026, 12, 12, tzinfo=UTC)
SSH = "CVE-2024-6387"
WEBP = "CVE-2023-4863"


def rh(cve: str) -> dict[str, Any]:
    d: dict[str, Any] = json.loads((FIX / f"redhat/{cve}.json").read_text())
    return d


def by_platform(rec: Any) -> dict[tuple[str, str], list[Any]]:
    out: dict[tuple[str, str], list[Any]] = {}
    for f in rec.findings:
        out.setdefault((f.product, f.release), []).append(f)
    return out


# --- parser on real responses -----------------------------------------------------------------------
def test_not_affected_everywhere_is_reported_per_release() -> None:
    m = by_platform(parse_redhat(rh(LOG4J), LOG4J, NOW))
    assert {m[("Red Hat Enterprise Linux", r)][0].status for r in ("6", "7", "8")} == {
        "not_affected"
    }
    assert "log4j: not affected" in m[("Red Hat Enterprise Linux", "6")][0].vendor_product
    assert not any(p == "Red Hat Enterprise Linux" and r in ("9", "10") for p, r in m)


def test_fixed_releases_carry_the_advisory_package_and_link() -> None:
    m = by_platform(parse_redhat(rh(SSH), SSH, NOW))
    [fix] = [f for f in m[("Red Hat Enterprise Linux", "9")] if f.status == "fixed"]
    [r] = fix.remediations
    assert r.fixed_version == "openssh-0:8.7p1-38.el9_4.1"
    assert r.text == "RHSA-2024:4312, released 2024-07-03"
    assert r.url == "https://access.redhat.com/errata/RHSA-2024:4312" and r.kind == "package_fix"
    assert "fixed by RHSA-2024:4312" in fix.vendor_product


def test_each_fix_and_state_is_listed_once_despite_duplicate_cpe_rows() -> None:
    raw = rh(SSH)
    assert (
        sum(a["product_name"] == "Red Hat Enterprise Linux 9" for a in raw["affected_release"]) > 1
    )
    m = by_platform(parse_redhat(raw, SSH, NOW))
    labels = [f.vendor_product for f in m[("Red Hat Enterprise Linux", "9")]]
    assert len(labels) == len(set(labels))


def test_mixed_states_and_end_of_support_on_a_real_cve() -> None:
    m = by_platform(parse_redhat(rh(WEBP), WEBP, NOW))
    rhel = {
        r: {f.status for f in fs} for (p, r), fs in m.items() if p == "Red Hat Enterprise Linux"
    }
    assert (
        rhel["6"] == {"will_not_fix"}
        and "out of support scope" in m[("Red Hat Enterprise Linux", "6")][0].vendor_product
    )
    assert (
        rhel["7"] == {"fixed", "not_affected"} and rhel["8"] == {"fixed"} and rhel["9"] == {"fixed"}
    )
    advisories = {
        f.remediations[0].text.split(",")[0]
        for f in m[("Red Hat Enterprise Linux", "9")]
        if f.remediations
    }
    assert {"RHSA-2023:5200", "RHBA-2023:5988"} <= advisories  # bug-fix advisories count too


def test_layered_streams_and_other_products_are_not_listed() -> None:
    rec = parse_redhat(rh(WEBP), WEBP, NOW)
    releases = {f.release for f in rec.findings if f.product == "Red Hat Enterprise Linux"}  # type: ignore[attr-defined]
    assert releases == {"6", "7", "8", "9"}  # no "8.6 Extended Update Support", no SAP/AUS/TUS
    assert all("OpenShift" not in f.vendor_product for f in rec.findings)  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("state", "status"),
    [("Not affected", "not_affected"), ("Affected", "affected"), ("Fix deferred", "affected"),
     ("Will not fix", "will_not_fix"), ("Out of support scope", "will_not_fix"),
     ("New", "under_investigation"), ("Under investigation", "under_investigation"),
     ("Something new", "unknown")],
)  # fmt: skip
def test_fix_state_mapping(state: str, status: str) -> None:
    data = {
        "package_state": [
            {"product_name": "Red Hat Enterprise Linux 10", "fix_state": state, "package_name": "p"}
        ]
    }
    m = by_platform(parse_redhat(data, "CVE-2030-0001", NOW))
    assert m[("Red Hat Enterprise Linux", "10")][0].status == status


def test_malformed_rows_are_ignored_or_refused() -> None:
    data = {
        "package_state": [
            {"product_name": "Red Hat Enterprise Linux 9.2 Extended Update Support", "fix_state": "Affected", "package_name": "p"},
            {"product_name": "Red Hat Enterprise Linux 123", "fix_state": "Affected", "package_name": "p"},
        ],
        "affected_release": [
            {"product_name": "Red Hat Enterprise Linux 9", "advisory": "<script>", "package": "p-1", "release_date": "x"},
            {"product_name": "Red Hat Enterprise Linux 9", "advisory": "RHSA-2024:1", "package": "p-1"},
        ],
    }  # fmt: skip
    m = by_platform(parse_redhat(data, "CVE-2030-0001", NOW))
    assert list(m) == [
        ("Red Hat Enterprise Linux", "9"),
        *[(d, "9") for d in ("Rocky Linux", "AlmaLinux", "Oracle Linux")],
    ]
    [fix] = m[("Red Hat Enterprise Linux", "9")]
    assert fix.remediations[0].text == "RHSA-2024:1"  # no date given: no ", released"
    with pytest.raises(KeyError):
        parse_redhat(
            {"package_state": [{"product_name": "Red Hat Enterprise Linux 9"}]},
            "CVE-2030-0001",
            NOW,
        )


# --- rebuilds ---------------------------------------------------------------------------------------------
def test_rebuilds_are_pointers_to_their_own_errata_with_no_claimed_status() -> None:
    m = by_platform(parse_redhat(rh(WEBP), WEBP, NOW))
    for distro, majors in REBUILD_RELEASES.items():
        assert {r for (p, r) in m if p == distro} == majors & {"6", "7", "8", "9"}
    rocky = m[("Rocky Linux", "9")][0]
    assert (
        rocky.status == "unknown"
        and rocky.vendor_product == "rebuild of RHEL 9 (Red Hat status: fixed)"
    )
    [ptr] = rocky.remediations
    assert ptr.url == REBUILD_ERRATA["Rocky Linux"] and ptr.fixed_version is None
    assert "publishes its own errata" in (ptr.text or "") and "not imported" in (ptr.text or "")
    assert m[("Oracle Linux", "6")][0].vendor_product.endswith("(Red Hat status: will not fix)")
    assert ("Rocky Linux", "7") not in m  # Rocky Linux has no release 7


def test_rebuild_tables_match_endoflife_data() -> None:
    for distro, slug in (
        ("Rocky Linux", "rocky-linux"),
        ("AlmaLinux", "almalinux"),
        ("Oracle Linux", "oracle-linux"),
    ):
        doc = json.loads((FIX / f"endoflife/{slug}.json").read_text())
        have = {r["name"] for r in doc["result"]["releases"]}
        assert REBUILD_RELEASES[distro] <= have, distro  # every release we emit has lifecycle data
    assert all(u.startswith("https://") for u in REBUILD_ERRATA.values())


def test_vendor_text_is_collected_as_mitigation_and_statement() -> None:
    rec = parse_redhat(rh(LOG4J), LOG4J, NOW)
    kinds = {a.kind: a.text for a in rec.advisories}  # type: ignore[attr-defined]
    assert kinds["mitigation"].startswith("For Log4j versions >=2.10")
    assert kinds["statement"].startswith("This issue only affects log4j versions")
    assert parse_redhat(None, "CVE-2099-0001", NOW).advisories == ()  # type: ignore[attr-defined]


def test_unknown_cve_is_found_false() -> None:
    rec = parse_redhat(None, "CVE-2099-0001", NOW)
    assert not rec.found and rec.findings == ()  # type: ignore[attr-defined]


# --- connector ----------------------------------------------------------------------------------------------
async def test_connector_request_404_and_failures() -> None:
    up = Upstream()
    seen: list[httpx.Request] = []

    async def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return await up(req)

    conn = RedHatConnector(RedHatConnector.build_client(transport=httpx.MockTransport(handler)))
    [rec] = await conn.fetch(SSH)
    assert rec.found  # type: ignore[attr-defined]
    assert str(seen[0].url) == f"https://access.redhat.com/hydra/rest/securitydata/cve/{SSH}.json"
    [none] = await conn.fetch("CVE-2099-0001")
    assert not none.found  # type: ignore[attr-defined]
    with pytest.raises(ValueError):
        await conn.fetch("CVE-2024-6387/../x")
    up.redhat_status = 503
    with pytest.raises(UpstreamError, match="HTTP 503"):
        await conn.fetch(SSH)
    up.redhat_status = None
    for body in (b'{"package_state": [{"nope": 1}]}', b"[]", b"not json", b'"a string"'):
        up.redhat_body[SSH] = body
        with pytest.raises(UpstreamError, match="unexpected response format"):
            await conn.fetch(SSH)


# --- migration 0005 --------------------------------------------------------------------------------------------
def test_migration_adds_statement_kind_and_keeps_existing_advisories(tmp_path: Path) -> None:
    engine = make_engine(tmp_path)
    cfg = Config()
    cfg.set_main_option(
        "script_location", str(Path(__file__).parents[1] / "src/secbrief/storage/migrations")
    )
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0004")
        conn.execute(
            text(
                "INSERT INTO cve(cve_id, state, cached_at) VALUES ('CVE-2030-0001','published','2026-12-12T00:00:00Z')"
            )
        )
        conn.execute(
            text("INSERT INTO cve_advisory VALUES ('CVE-2030-0001','msrc','faq',0,'kept')")
        )
        command.upgrade(cfg, "head")
    with engine.begin() as conn:
        assert conn.execute(text("SELECT kind, text FROM cve_advisory")).all() == [("faq", "kept")]
        conn.execute(
            text("INSERT INTO cve_advisory VALUES ('CVE-2030-0001','redhat','statement',0,'ok')")
        )
        with pytest.raises(IntegrityError):
            conn.execute(
                text("INSERT INTO cve_advisory VALUES ('CVE-2030-0001','x','bogus',0,'no')")
            )
    engine.dispose()


# --- end to end ------------------------------------------------------------------------------------------------------
@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


def lookup(engine: Engine, up: Upstream) -> LookupService:
    t = httpx.MockTransport(up)
    return LookupService(
        engine,
        CveOrgConnector(CveOrgConnector.build_client(transport=t)),
        [RedHatConnector(RedHatConnector.build_client(transport=t))],
    )


def cache_cve(engine: Engine, cve: str) -> None:
    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO cve(cve_id, state, cached_at) VALUES (:c, 'published', '2026-12-12T00:00:00Z')"
            ),
            {"c": cve},
        )


async def test_lookup_stores_rhel_rebuilds_and_vendor_text_and_refresh_replaces(
    engine: Engine,
) -> None:
    svc = lookup(engine, Upstream())
    cache_cve(engine, WEBP)
    await svc.refresh_enrichment(WEBP)
    v = svc.view(WEBP)
    assert v is not None and v.sources["redhat"].status == "ok"
    st = {(p["product"], p["release"]): p["status"] for p in v.platforms}
    assert st[("Red Hat Enterprise Linux", "6")] == "will_not_fix"
    assert st[("Red Hat Enterprise Linux", "7")] == "fixed"  # fixed packages and a not-affected one
    assert st[("Rocky Linux", "9")] == "unknown" and st[("Oracle Linux", "6")] == "unknown"
    rhel9 = next(
        p for p in v.platforms if (p["product"], p["release"]) == ("Red Hat Enterprise Linux", "9")
    )
    assert {r["fixed_version"] for r in rhel9["remediations"]} >= {
        "firefox-0:102.15.1-1.el9_2",
        "libwebp-0:1.2.0-7.el9_2",
    }
    assert v.platforms and any(a["source_id"] == "redhat" for a in v.advisories) == bool(
        rh(WEBP).get("statement") or rh(WEBP).get("mitigation")
    )

    def counts() -> tuple[Any, ...]:
        with engine.connect() as c:
            return tuple(
                c.execute(
                    text(
                        "SELECT (SELECT count(*) FROM affected_platform), (SELECT count(*) FROM remediation),"
                        " (SELECT count(*) FROM affected_vendor_product), (SELECT count(*) FROM cve_advisory)"
                    )
                ).one()
            )

    before = counts()
    with engine.begin() as c:
        c.execute(text("UPDATE cve_source SET retrieved_at='2020-01-01T00:00:00Z'"))
    svc._attempts.clear()  # noqa: SLF001
    await svc.refresh_enrichment(WEBP)
    assert counts() == before


async def test_redhat_data_never_removes_other_families(engine: Engine) -> None:
    svc = lookup(engine, Upstream())
    cache_cve(engine, SSH)
    store = LifecycleStore(engine)
    pid = store.ensure_platform("debian", "Debian", "12")
    with engine.begin() as c:
        c.execute(
            text("INSERT INTO affected_platform VALUES (:c, :p, 'fixed')"), {"c": SSH, "p": pid}
        )
    await svc.refresh_enrichment(SSH)
    v = svc.view(SSH)
    assert v is not None
    products = {p["product"] for p in v.platforms}
    assert {"Debian", "Red Hat Enterprise Linux", "Rocky Linux"} <= products


# --- page ------------------------------------------------------------------------------------------------------------
@pytest.fixture
def up() -> Upstream:
    u = Upstream()
    u.ubuntu_status = 404  # keep the other distros out of these assertions
    return u


@pytest.fixture
def client(tmp_path: Path, up: Upstream) -> Iterator[TestClient]:
    yield from make_client(tmp_path, up)


def section(html: str) -> str:
    """The platforms section as a user reads it: tags removed, entities decoded, spaces collapsed."""
    raw = html.split('id="platforms-h"')[1].split("</section>")[0]
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", raw)).split())


def seed_lifecycle(c: TestClient) -> None:
    store = LifecycleStore(c.app.state.engine)  # type: ignore[attr-defined]
    for slug in ("rhel", "rocky-linux", "almalinux", "oracle-linux"):
        store.upsert(parse_product(json.loads((FIX / f"endoflife/{slug}.json").read_text())))


def test_page_lists_rhel_fixes_rebuild_pointers_vendor_text_and_notes(client: TestClient) -> None:
    seed_lifecycle(client)
    html = client.get(f"/cve/{LOG4J}?wait=1").text
    sec = section(html)
    assert "Red Hat Enterprise Linux 8 (not affected)" in sec and "log4j: not affected" in sec
    assert (
        "Rocky Linux 8 (unknown)" in sec
        and "rebuild of RHEL 8 (Red Hat status: not affected)" in sec
    )
    assert (
        'href="https://errata.rockylinux.org/"' in html
        and 'href="https://errata.almalinux.org/"' in html
    )
    assert 'href="https://linux.oracle.com/errata/"' in html and "Oracle Linux 6 (unknown)" in sec
    assert (
        "publishes its own errata" in sec
        and "No vendor remediation" not in sec.split("Rocky Linux 8")[1].split("</li>")[0]
    )
    assert "Mitigations (Red Hat)" in sec and "Statement (Red Hat)" in sec
    assert "formatMsgNoLookups" in sec and RHEL_STREAMS_TEXT in sec
    assert "Red Hat Security Data" in sec and "Source: " in sec
    assert EOL_TEXT in sec and APPLIANCE_TEXT in sec  # RHEL 6/7 are past end of support


def test_fixed_package_links_to_the_red_hat_advisory(client: TestClient) -> None:
    html = client.get(f"/cve/{SSH}?wait=1").text
    sec = section(html)
    assert "Red Hat Enterprise Linux 9 (fixed)" in sec
    assert (
        "RHSA-2024:4312, released 2024-07-03 · fixed in version" in sec
        and "openssh-0:8.7p1-38.el9_4.1" in sec
    )
    assert 'href="https://access.redhat.com/errata/RHSA-2024:4312"' in html


def test_vendor_statement_is_shown_as_escaped_plain_text(client: TestClient, up: Upstream) -> None:
    raw = rh(SSH)
    raw["statement"] = "Line one\nLine two <script>alert(1)</script> & <b>x</b>"
    raw["mitigation"] = {"value": "<img src=x onerror=alert(2)> disable it"}
    up.redhat_body[SSH] = json.dumps(raw).encode()
    html = client.get(f"/cve/{SSH}?wait=1").text
    assert "<script>alert" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x" not in html and "&lt;img src=x onerror=alert(2)&gt;" in html


def test_cve_unknown_to_red_hat_says_so_and_outage_degrades_only_that_source(
    client: TestClient, up: Upstream
) -> None:
    sec = section(client.get("/cve/CVE-2024-38063?wait=1").text)
    assert "No affected or fixed releases are recorded for: Red Hat family" in sec
    assert "Red Hat Security Data: retrieved" in sec
    up.redhat_status = 503
    r = client.get(f"/cve/{SSH}?wait=1")
    assert r.status_code == 200 and "Source unavailable" in section(r.text)


def test_api_exposes_redhat_platforms_and_statement(client: TestClient) -> None:
    body = client.get(f"/api/v1/cve/{LOG4J}").json()
    assert body["source_status"]["redhat"]["status"] == "ok"
    assert {p["product"] for p in body["platforms"]} >= {"Red Hat Enterprise Linux", "Rocky Linux"}
    assert {"mitigation", "statement"} <= {
        a["kind"] for a in body["advisories"] if a["source_id"] == "redhat"
    }
