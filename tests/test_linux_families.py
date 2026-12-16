"""TASK-013: SUSE, Photon OS (per-CVE) and the Alpine and Amazon Linux mirrors."""

import io
import json
import re
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from html import unescape
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from helpers import FIX, Upstream, make_client
from sqlalchemy import Engine, text

from secbrief.connectors import amazon as amazon_mod
from secbrief.connectors.alpine import (
    AlpineCveConnector,
    AlpineSecdbConnector,
    alpine_findings,
)
from secbrief.connectors.amazon import (
    AmazonAlasConnector,
    AmazonCveConnector,
    advisory_url,
    alas_rows,
    amazon_findings,
)
from secbrief.connectors.cveorg import CveOrgConnector
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.lifecycle import parse_product
from secbrief.connectors.packages import join_names, split_nvr
from secbrief.connectors.photon import PhotonConnector, parse_photon
from secbrief.connectors.suse import SuseConnector, parse_suse
from secbrief.services.lookup import LookupService
from secbrief.services.platforms import (
    ALPINE_NOTE_TEXT,
    AMAZON_NOTE_TEXT,
    EOL_TEXT,
    SUSE_SCOPE_TEXT,
    suse_platform,
)
from secbrief.storage.alpine import ALPINE_JOB, AlpineStore, secdb_rows
from secbrief.storage.amazon import AMAZON_JOB, AmazonStore
from secbrief.storage.db import open_db
from secbrief.storage.lifecycle import LifecycleStore

NOW = datetime(2026, 12, 12, tzinfo=UTC)
SSH, WEBP, XZ = "CVE-2024-6387", "CVE-2023-4863", "CVE-2024-3094"


def suse(cve: str) -> dict[str, Any]:
    d: dict[str, Any] = json.loads((FIX / f"suse/{cve.lower()}.json").read_text())
    return d


def photon(cve: str) -> dict[str, Any]:
    d: dict[str, Any] = json.loads((FIX / f"photon/{cve}.json").read_text())
    return d


def grouped(rec: Any) -> dict[tuple[str, str], list[Any]]:
    out: dict[tuple[str, str], list[Any]] = {}
    for f in rec.findings:
        out.setdefault((f.product, f.release), []).append(f)
    return out


# --- shared helpers -----------------------------------------------------------------------------
def test_package_name_helpers() -> None:
    assert split_nvr("openssh-clients-9.6p1-150600.6.3.1") == (
        "openssh-clients",
        "9.6p1-150600.6.3.1",
    )
    assert split_nvr("openssh") == ("openssh", None)
    assert join_names({"b", "a"}) == "a, b"
    assert join_names({str(i) for i in range(10)}, limit=3) == "0, 1, 2 and 7 more"


# --- SUSE ----------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("raw", "want"),
    [
        ("SUSE Linux Enterprise Server 15 SP6", ("SUSE Linux Enterprise Server", "15.6")),
        ("SUSE Linux Enterprise Server 15", ("SUSE Linux Enterprise Server", "15.0")),
        ("SUSE Linux Enterprise Server 12 SP5", ("SUSE Linux Enterprise Server", "12.5")),
        ("SUSE Linux Enterprise Server 12 SP5-LTSS", ("SUSE Linux Enterprise Server", "12.5 LTSS")),
        ("SUSE Linux Enterprise Server 15-LTSS", ("SUSE Linux Enterprise Server", "15.0 LTSS")),
        ("SUSE Linux Enterprise Server 16.1", ("SUSE Linux Enterprise Server", "16.1")),
        ("openSUSE Leap 15.6", ("openSUSE Leap", "15.6")),
        ("openSUSE Tumbleweed", None),
        ("SUSE Linux Enterprise Server 15 SP3-ESPOS", None),
        ("SUSE Linux Enterprise Server 12 SP2-BCL", None),
        ("SLES-LTSS-TERADATA 15 SP2", None),
        ("SUSE Linux Enterprise High Performance Computing 15 SP4", None),
        ("SUSE Liberty Linux 9", None),
        ("", None),
    ],
)  # fmt: skip
def test_suse_product_mapping(raw: str, want: tuple[str, str] | None) -> None:
    assert suse_platform(raw) == want


def test_suse_fixed_and_not_affected_rows_with_grouped_packages() -> None:
    m = grouped(parse_suse(suse(SSH), SSH, NOW))
    fixed = next(f for f in m[("SUSE Linux Enterprise Server", "15.6")] if f.status == "fixed")
    assert fixed.remediations[0].fixed_version == "9.6p1-150600.6.3.1"
    assert fixed.remediations[0].url == "https://www.suse.com/security/cve/CVE-2024-6387.html"
    assert (
        "openssh" in fixed.vendor_product and "fixed in 9.6p1-150600.6.3.1" in fixed.vendor_product
    )
    assert any(f.status == "not_affected" for f in m[("SUSE Linux Enterprise Server", "15.6")])
    leap = m[("openSUSE Leap", "15.6")][0]
    assert leap.status == "fixed" and m[("openSUSE Leap", "15.5")][0].status == "not_affected"
    assert (
        m[("SUSE Linux Enterprise Server", "16.0")][0].remediations[0].fixed_version
        == "10.0p2-160000.2.2"
    )


def test_suse_ltss_is_its_own_row_and_other_products_are_ignored() -> None:
    m = grouped(parse_suse(suse(SSH), SSH, NOW))
    assert ("SUSE Linux Enterprise Server", "12.5 LTSS") in m and (
        "SUSE Linux Enterprise Server",
        "12.5",
    ) in m
    assert {p for p, _ in m} == {
        "SUSE Linux Enterprise Server",
        "openSUSE Leap",
    }  # nothing else leaks in
    assert not any(
        "Liberty" in f.vendor_product or "chost" in f.vendor_product
        for fs in m.values()
        for f in fs
    )


def test_suse_affected_and_several_fixes_on_one_release() -> None:
    m = grouped(parse_suse(suse(WEBP), WEBP, NOW))
    assert {f.status for f in m[("SUSE Linux Enterprise Server", "12.4")]} == {"affected"}
    assert (
        "affected, no fix published"
        in m[("SUSE Linux Enterprise Server", "12.4")][0].vendor_product
    )
    fixes = {
        f.remediations[0].fixed_version
        for f in m[("SUSE Linux Enterprise Server", "15.6")]
        if f.remediations
    }
    assert {"1.0.3-150200.3.10.1", "115.2.1-150200.152.105.1", "0.5.0-150000.3.14.1"} <= fixes


def test_suse_unknown_cve_and_bad_shapes() -> None:
    assert not parse_suse(None, "CVE-2099-0001", NOW).found  # type: ignore[attr-defined]
    with pytest.raises(KeyError):
        parse_suse({"vulnerabilities": [{}]}, SSH, NOW)
    big = {
        "vulnerabilities": [
            {"product_status": {"recommended": ["SUSE Linux Enterprise Server 15:x-1-2"] * 20_001}}
        ]
    }
    with pytest.raises(ValueError, match="too many"):
        parse_suse(big, SSH, NOW)


async def test_suse_connector_url_404_and_failures() -> None:
    up = Upstream()
    seen: list[httpx.Request] = []

    async def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return await up(req)

    conn = SuseConnector(SuseConnector.build_client(transport=httpx.MockTransport(handler)))
    [rec] = await conn.fetch(SSH)
    assert rec.found  # type: ignore[attr-defined]
    assert (
        str(seen[0].url)
        == "https://ftp.suse.com/pub/projects/security/csaf-vex/2024/cve-2024-6387.json"
    )
    [none] = await conn.fetch("CVE-2021-44228")
    assert not none.found  # type: ignore[attr-defined]
    with pytest.raises(ValueError):
        await conn.fetch("CVE-2024-6387/../x")
    up.suse_status = 503
    with pytest.raises(UpstreamError, match="HTTP 503"):
        await conn.fetch(SSH)
    up.suse_status = None
    for body in (b"not json", b"[]", b'{"vulnerabilities": []}'):
        up.suse_body[SSH] = body
        with pytest.raises(UpstreamError, match="unexpected response format"):
            await conn.fetch(SSH)
    up.suse_body[SSH] = b"x" * (10 * 1024 * 1024 + 1)
    with pytest.raises(UpstreamError, match="too large"):
        await conn.fetch(SSH)


def test_suse_releases_exist_in_endoflife_data() -> None:
    have = {
        slug: {
            r["release"]
            for r in parse_product(json.loads((FIX / f"endoflife/{slug}.json").read_text()))
        }
        for slug in ("sles", "opensuse")
    }
    for cve in (SSH, WEBP, XZ):
        for prod, rel in grouped(parse_suse(suse(cve), cve, NOW)):
            if rel.endswith("LTSS"):
                continue  # LTSS has no lifecycle row of its own, by design
            slug = "sles" if prod.startswith("SUSE") else "opensuse"
            assert rel in have[slug], (prod, rel)


# --- Photon ----------------------------------------------------------------------------------------
def test_photon_statuses_versions_and_notes() -> None:
    m = grouped(parse_photon(photon(SSH), SSH, NOW))
    assert m[("Photon OS", "5.0")][0].status == "fixed"
    assert m[("Photon OS", "5.0")][0].remediations[0].fixed_version == "9.3p2-9.ph5"
    assert (
        "openssh, openssh-clients, openssh-server, openssh-socket"
        in m[("Photon OS", "5.0")][0].vendor_product
    )
    assert m[("Photon OS", "4.0")][0].status == "not_affected"
    m = grouped(parse_photon(photon("CVE-2023-44487"), "CVE-2023-44487", NOW))
    assert {f.status for f in m[("Photon OS", "4.0")]} == {"not_affected", "under_investigation"}
    assert (
        len([f for f in m[("Photon OS", "5.0")] if f.status == "fixed"]) >= 4
    )  # one per fixed version
    [only] = grouped(parse_photon(photon("CVE-2021-3156"), "CVE-2021-3156", NOW))[
        ("Photon OS", "4.0")
    ]
    assert "Fix already commited commit-id" in only.vendor_product and only.status == "not_affected"


def test_photon_unknown_and_malformed() -> None:
    assert not parse_photon(None, "CVE-2099-0001", NOW).found  # type: ignore[attr-defined]
    data = {"statements": [
        {"status": "weird", "products": [{"@id": "pkg:rpm/photon/a@1?photon=ph5"}]},
        {"status": "fixed", "products": [{"@id": "pkg:deb/other/x@1"}, {"@id": "pkg:rpm/photon/a@1-1.ph9?arch=x&photon=ph9"}]},
    ]}  # fmt: skip
    rec = parse_photon(data, "CVE-2030-0001", NOW)
    assert [(f.release, f.status) for f in rec.findings] == [("9.0", "fixed")]  # type: ignore[attr-defined]
    with pytest.raises(KeyError):
        parse_photon({"statements": [{"products": []}]}, "CVE-2030-0001", NOW)


async def test_photon_connector_request_404_and_failures() -> None:
    up = Upstream()
    seen: list[httpx.Request] = []

    async def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return await up(req)

    conn = PhotonConnector(PhotonConnector.build_client(transport=httpx.MockTransport(handler)))
    [rec] = await conn.fetch(SSH)
    assert rec.found  # type: ignore[attr-defined]
    assert (
        str(seen[0].url)
        == "https://packages.broadcom.com/photon/photon_cve_metadata/cve/2024/CVE-2024-6387.json"
    )
    [none] = await conn.fetch("CVE-2021-44228")
    assert not none.found  # type: ignore[attr-defined]
    up.photon_status = 502
    with pytest.raises(UpstreamError, match="HTTP 502"):
        await conn.fetch(SSH)
    up.photon_status = None
    up.photon_body[SSH] = b"<html>"
    with pytest.raises(UpstreamError, match="unexpected response format"):
        await conn.fetch(SSH)


# --- Alpine --------------------------------------------------------------------------------------------
def alpine_doc(name: str = "v3.20-main.json") -> dict[str, Any]:
    d: dict[str, Any] = json.loads((FIX / f"alpine/{name}").read_text())
    return d


def test_secdb_rows_on_a_real_file() -> None:
    rows = secdb_rows(alpine_doc(), "v3.20", "main")
    assert len(rows) > 2000
    assert {
        "cve_id": SSH,
        "branch": "v3.20",
        "repo": "main",
        "package": "openssh",
        "fixed_version": "9.7_p1-r4",
    } in rows
    assert any(r["fixed_version"] == "0" for r in rows)  # "never affected" entries are kept


def test_secdb_rows_skip_non_cve_ids_and_tolerate_noise() -> None:
    doc = {"packages": [{"pkg": {"name": "x", "secfixes": {
        "1.0-r0": ["CVE-2024-0001 some note", "XSA-123", "cve-lowercase", "CVE-2024-0001"],
        "0": ["CVE-2024-0002"],
    }}}]}  # fmt: skip
    rows = secdb_rows(doc, "v3.20", "main")
    assert {(r["cve_id"], r["fixed_version"]) for r in rows} == {
        ("CVE-2024-0001", "1.0-r0"),
        ("CVE-2024-0002", "0"),
    }
    with pytest.raises(KeyError):
        secdb_rows({"packages": [{"pkg": {"name": "x"}}]}, "v3.20", "main")


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


def mark_synced(engine: Engine, job: str) -> None:
    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO sync_run(job, started_at, finished_at, status, records_changed) VALUES (:j,:t,:t,'ok',1)"
            ),
            {"j": job, "t": NOW.strftime("%Y-%m-%dT%H:%M:%SZ")},
        )


def alpine_sync(engine: Engine, up: Upstream) -> tuple[AlpineSecdbConnector, AlpineStore]:
    store = AlpineStore(engine)
    client = AlpineSecdbConnector.build_client(transport=httpx.MockTransport(up))
    return AlpineSecdbConnector(client, store), store


async def test_alpine_sync_mirrors_every_numbered_branch_and_is_repeatable(engine: Engine) -> None:
    up = Upstream()
    conn, store = alpine_sync(engine, up)
    assert await conn.sync() > 4000  # the mock serves three real files; the other branches 404
    rows = store.rows_for_cve(SSH)
    assert [
        (r["branch"], r["repo"], r["package"], r["fixed_version"])
        for r in rows
        if r["branch"] == "v3.20"
    ] == [("v3.20", "main", "openssh", "9.7_p1-r4")]
    assert not any(r["branch"] == "edge" for r in rows)  # rolling edge is not mirrored
    n = store.row_count()
    await conn.sync()
    assert store.row_count() == n  # re-running replaces rather than duplicates


async def test_alpine_sync_with_all_files_available_succeeds(engine: Engine) -> None:
    up = Upstream()
    up.alpine_files["/"] = b'<a href="v3.20/">v3.20/</a> <a href="edge/">edge/</a>'
    conn, store = alpine_sync(engine, up)
    assert await conn.sync() > 2000  # main + community of the one listed branch; edge is skipped
    assert {r["repo"] for r in store.rows_for_cve("CVE-2024-6387")} == {"main"}
    assert up.calls["alpine"] == 3  # index + main + community


async def test_alpine_refuses_empty_or_tiny_data_and_missing_index(engine: Engine) -> None:
    up = Upstream()
    conn, store = alpine_sync(engine, up)
    up.alpine_files["/"] = b"<html>no branches</html>"
    with pytest.raises(UpstreamError, match="no branches"):
        await conn.sync()
    up.alpine_files["/"] = b'<a href="v3.20/">v3.20/</a>'
    up.alpine_files["/v3.20/main.json"] = json.dumps({"packages": []}).encode()
    up.alpine_files["/v3.20/community.json"] = json.dumps({"packages": []}).encode()
    with pytest.raises(UpstreamError, match="too few rows"):
        await conn.sync()
    assert store.row_count() == 0
    up.alpine_status = 503
    with pytest.raises(UpstreamError, match="HTTP 503"):
        await conn.sync()


async def test_alpine_failed_file_keeps_its_old_rows_and_others_update(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("secbrief.connectors.alpine.MIN_ROWS", 10)
    up = Upstream()
    up.alpine_files["/"] = b'<a href="v3.20/">v3.20/</a> <a href="v3.22/">v3.22/</a>'
    conn, store = alpine_sync(engine, up)
    assert await conn.sync() > 2000
    before = store.row_count()
    up.alpine_files["/v3.22/main.json"] = b"{not json"
    with pytest.raises(UpstreamError, match=r"v3\.22/main: unexpected format"):
        await conn.sync()
    assert store.row_count() == before  # the broken file's previous rows were kept


def test_alpine_findings() -> None:
    rows = [
        {
            "cve_id": SSH,
            "branch": "v3.20",
            "repo": "main",
            "package": "openssh",
            "fixed_version": "9.7_p1-r4",
        },
        {
            "cve_id": SSH,
            "branch": "v3.19",
            "repo": "main",
            "package": "openssh",
            "fixed_version": "0",
        },
    ]
    m = grouped(alpine_findings(rows, SSH, NOW))
    assert m[("Alpine Linux", "3.20")][0].status == "fixed"
    assert (
        m[("Alpine Linux", "3.20")][0].remediations[0].url
        == "https://security.alpinelinux.org/vuln/CVE-2024-6387"
    )
    assert m[("Alpine Linux", "3.19")][0].status == "not_affected"
    assert not alpine_findings([], SSH, NOW).found  # type: ignore[attr-defined]


async def test_alpine_connector_needs_a_synced_mirror(engine: Engine) -> None:
    store = AlpineStore(engine)
    conn = AlpineCveConnector(store)
    with pytest.raises(UpstreamError, match="not synced"):
        await conn.fetch(SSH)
    mark_synced(engine, ALPINE_JOB)
    [none] = await conn.fetch(SSH)
    assert not none.found  # type: ignore[attr-defined]
    with pytest.raises(ValueError):
        await conn.fetch("nope")


def test_alpine_branches_exist_in_endoflife_data() -> None:
    have = {
        r["release"]
        for r in parse_product(json.loads((FIX / "endoflife/alpine-linux.json").read_text()))
    }
    index = (FIX / "alpine/index.html").read_text()
    branches = {b.lstrip("v") for b in re.findall(r'href="(v\d+\.\d+)/"', index)}
    assert {"3.20", "3.22"} <= branches and {"3.20", "3.22", "3.12"} <= have


# --- Amazon Linux ------------------------------------------------------------------------------------------
def test_alas_rows_on_real_updateinfo() -> None:
    rows = list(alas_rows(open(FIX / "amazon/updateinfo-al2023.xml", "rb"), "2023"))
    ssh = [r for r in rows if r["cve_id"] == SSH]
    assert {r["package"] for r in ssh} >= {"openssh", "openssh-clients"}
    assert {(r["advisory"], r["fixed_version"], r["severity"], r["issued"]) for r in ssh} >= {
        ("ALAS2023-2024-649", "8.7p1-8.amzn2023.0.11", "Important", "2024-06-26")
    }
    assert len(
        {(r["cve_id"], r["advisory"], r["package"], r["fixed_version"]) for r in rows}
    ) == len(rows)  # arch collapsed
    assert not any(str(r["package"]).endswith(("-debuginfo", "-debugsource")) for r in rows)
    al2 = list(alas_rows(open(FIX / "amazon/updateinfo-al2.xml", "rb"), "2"))
    assert al2 and all(str(r["advisory"]).startswith("ALAS2-") for r in al2)


def test_alas_rows_skip_advisories_without_cves_and_keep_epochs() -> None:
    xml = b"""<updates>
      <update type="bugfix"><id>ALAS-1</id><issued date="2026-01-01 00:00:00"/>
        <references><reference id="123" type="other"/></references>
        <pkglist><collection><package name="a" version="1" release="1" epoch="0" arch="x86_64"/></collection></pkglist></update>
      <update type="security"><id>ALAS-2</id><severity>Low</severity><issued date="2026-02-03 10:00:00"/>
        <references><reference id="CVE-2026-0001" type="cve"/><reference id="not-a-cve" type="cve"/></references>
        <pkglist><collection>
          <package name="b" version="2.0" release="3.amzn" epoch="1" arch="x86_64"/>
          <package name="b" version="2.0" release="3.amzn" epoch="1" arch="aarch64"/>
        </collection></pkglist></update></updates>"""
    rows = list(alas_rows(io.BytesIO(xml), "2"))
    assert rows == [{"cve_id": "CVE-2026-0001", "release": "2", "advisory": "ALAS-2", "severity": "Low",
                     "issued": "2026-02-03", "package": "b", "fixed_version": "1:2.0-3.amzn"}]  # fmt: skip


def amazon_sync(engine: Engine, up: Upstream) -> tuple[AmazonAlasConnector, AmazonStore]:
    store = AmazonStore(engine)
    client = AmazonAlasConnector.build_client(transport=httpx.MockTransport(up))
    return AmazonAlasConnector(client, store), store


@pytest.fixture
def small_floor(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(amazon_mod, "MIN_ROWS", 10)  # the fixtures are excerpts of the real feeds


@pytest.mark.usefixtures("small_floor")
async def test_amazon_sync_verifies_checksum_and_mirrors_both_releases(engine: Engine) -> None:
    conn, store = amazon_sync(engine, Upstream())
    assert await conn.sync() > 200
    rels = {r["release"] for r in store.rows_for_cve(SSH)}
    assert rels == {"2023"}  # the AL2 excerpt has no CVE-2024-6387 advisory
    assert {r["release"] for r in store.rows_for_cve("CVE-2021-44228")} == {"2"}
    n = len(store.rows_for_cve(SSH))
    await conn.sync()
    assert len(store.rows_for_cve(SSH)) == n  # replaced, not duplicated


@pytest.mark.usefixtures("small_floor")
async def test_amazon_checksum_mismatch_is_refused_and_writes_nothing(engine: Engine) -> None:
    up = Upstream()
    up.amazon_tamper = True
    conn, store = amazon_sync(engine, up)
    with pytest.raises(UpstreamError, match="checksum mismatch"):
        await conn.sync()
    assert store.rows_for_cve(SSH) == []


async def test_amazon_refuses_tiny_data_and_keeps_old_rows(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(amazon_mod, "MIN_ROWS", 10)
    up = Upstream()
    conn, store = amazon_sync(engine, up)
    await conn.sync()
    n = len(store.rows_for_cve(SSH))
    monkeypatch.setattr(amazon_mod, "MIN_ROWS", 100_000)
    with pytest.raises(UpstreamError, match="only .* rows"):
        await conn.sync()
    assert len(store.rows_for_cve(SSH)) == n  # nothing was replaced


@pytest.mark.usefixtures("small_floor")
async def test_amazon_one_failing_release_does_not_block_the_other(engine: Engine) -> None:
    up = Upstream()
    up.amazon_xml["2"] = b"<updates><update"  # truncated XML for AL2
    conn, store = amazon_sync(engine, up)
    with pytest.raises(UpstreamError, match="AL2: "):
        await conn.sync()
    assert store.rows_for_cve(SSH)  # AL2023 was stored


@pytest.mark.usefixtures("small_floor")
async def test_amazon_decompression_bomb_is_refused(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(amazon_mod, "MAX_XML", 1000)
    conn, _ = amazon_sync(engine, Upstream())
    with pytest.raises(UpstreamError, match="too large|ValueError"):
        await conn.sync()


async def test_amazon_unexpected_mirror_list_or_repomd_is_refused(engine: Engine) -> None:
    up = Upstream()
    orig = up.__call__

    async def evil(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("mirror.list"):
            return httpx.Response(200, content=b"https://evil.example.com/x/\n")
        return await orig(req)

    store = AmazonStore(engine)
    conn = AmazonAlasConnector(
        AmazonAlasConnector.build_client(transport=httpx.MockTransport(evil)), store
    )
    with pytest.raises(UpstreamError, match="unexpected mirror list"):
        await conn.sync()


def test_amazon_findings_group_packages_per_advisory_with_links() -> None:
    rows = list(alas_rows(open(FIX / "amazon/updateinfo-al2023.xml", "rb"), "2023"))
    rec = amazon_findings([r for r in rows if r["cve_id"] == SSH], SSH, NOW)
    [f] = [f for f in rec.findings if f.vendor_product.startswith("openssh")]  # type: ignore[attr-defined]
    assert f.status == "fixed" and "fixed by ALAS2023-2024-649" in f.vendor_product
    r = f.remediations[0]
    assert (
        r.url == "https://alas.aws.amazon.com/AL2023/ALAS2023-2024-649.html"
        and r.fixed_version == "8.7p1-8.amzn2023.0.11"
    )
    assert r.text is not None and r.text.startswith(
        "ALAS2023-2024-649 (important, issued 2024-06-26)"
    )
    assert (
        advisory_url("2", "ALAS2-2021-1730")
        == "https://alas.aws.amazon.com/AL2/ALAS2-2021-1730.html"
    )
    assert not amazon_findings([], SSH, NOW).found  # type: ignore[attr-defined]


async def test_amazon_connector_needs_a_synced_mirror(engine: Engine) -> None:
    conn = AmazonCveConnector(AmazonStore(engine))
    with pytest.raises(UpstreamError, match="not synced"):
        await conn.fetch(SSH)
    mark_synced(engine, AMAZON_JOB)
    [none] = await conn.fetch(SSH)
    assert not none.found  # type: ignore[attr-defined]


def test_amazon_releases_exist_in_endoflife_data() -> None:
    have = {
        r["release"]
        for r in parse_product(json.loads((FIX / "endoflife/amazon-linux.json").read_text()))
    }
    assert set(amazon_mod.MIRRORS) <= have


# --- end to end: storage in the platform tables ----------------------------------------------------------------
def make_lookup(engine: Engine, up: Upstream) -> LookupService:
    t = httpx.MockTransport(up)
    return LookupService(
        engine,
        CveOrgConnector(CveOrgConnector.build_client(transport=t)),
        [
            SuseConnector(SuseConnector.build_client(transport=t)),
            PhotonConnector(PhotonConnector.build_client(transport=t)),
            AlpineCveConnector(AlpineStore(engine)),
            AmazonCveConnector(AmazonStore(engine)),
        ],
    )


def cache_cve(engine: Engine, cve: str) -> None:
    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO cve(cve_id, state, cached_at) VALUES (:c, 'published', '2026-12-12T00:00:00Z')"
            ),
            {"c": cve},
        )


@pytest.mark.usefixtures("small_floor")
async def test_all_four_families_land_in_the_platform_tables_and_refresh_cleanly(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    up = Upstream()
    up.alpine_files["/"] = b'<a href="v3.20/">v3.20/</a>'
    monkeypatch.setattr("secbrief.connectors.alpine.MIN_ROWS", 10)
    a_conn, _ = alpine_sync(engine, up)
    await a_conn.sync()
    mark_synced(engine, ALPINE_JOB)
    m_conn, _ = amazon_sync(engine, up)
    await m_conn.sync()
    mark_synced(engine, AMAZON_JOB)

    svc = make_lookup(engine, up)
    cache_cve(engine, SSH)
    await svc.refresh_enrichment(SSH)
    v = svc.view(SSH)
    assert v is not None and {"suse", "photon", "alpine", "amazon"} <= set(v.sources)
    st = {(p["product"], p["release"]): p["status"] for p in v.platforms}
    assert st[("SUSE Linux Enterprise Server", "15.6")] == "fixed"
    assert st[("openSUSE Leap", "15.5")] == "not_affected"
    assert st[("Photon OS", "5.0")] == "fixed" and st[("Photon OS", "4.0")] == "not_affected"
    assert st[("Alpine Linux", "3.20")] == "fixed" and st[("Amazon Linux", "2023")] == "fixed"
    alp = next(p for p in v.platforms if p["product"] == "Alpine Linux")
    assert alp["remediations"][0]["fixed_version"] == "9.7_p1-r4" and alp["is_appliance_base"]

    def counts() -> tuple[Any, ...]:
        with engine.connect() as c:
            return tuple(
                c.execute(
                    text(
                        "SELECT (SELECT count(*) FROM affected_platform),"
                        " (SELECT count(*) FROM remediation), (SELECT count(*) FROM affected_vendor_product)"
                    )
                ).one()
            )

    before = counts()
    with engine.begin() as c:
        c.execute(text("UPDATE cve_source SET retrieved_at='2020-01-01T00:00:00Z'"))
    svc._attempts.clear()  # noqa: SLF001
    await svc.refresh_enrichment(SSH)
    assert counts() == before


# --- page ------------------------------------------------------------------------------------------------------------
@pytest.fixture
def up() -> Upstream:
    u = Upstream()
    u.ubuntu_status = u.redhat_status = 404  # keep the other distros out of these assertions
    return u


@pytest.fixture
def client(tmp_path: Path, up: Upstream) -> Iterator[TestClient]:
    yield from make_client(tmp_path, up)


def section(html: str) -> str:
    raw = html.split('id="platforms-h"')[1].split("</section>")[0]
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", raw)).split())


@pytest.mark.usefixtures("small_floor")
def test_page_shows_the_four_families_with_notes_links_and_lifecycle(
    client: TestClient, up: Upstream, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    engine: Engine = client.app.state.engine  # type: ignore[attr-defined]
    store = LifecycleStore(engine)
    for slug in ("sles", "opensuse", "photon", "alpine-linux", "amazon-linux"):
        store.upsert(parse_product(json.loads((FIX / f"endoflife/{slug}.json").read_text())))
    up.alpine_files["/"] = b'<a href="v3.20/">v3.20/</a>'
    monkeypatch.setattr("secbrief.connectors.alpine.MIN_ROWS", 10)
    asyncio.run(alpine_sync(engine, up)[0].sync())
    mark_synced(engine, ALPINE_JOB)
    asyncio.run(amazon_sync(engine, up)[0].sync())
    mark_synced(engine, AMAZON_JOB)

    html = client.get(f"/cve/{SSH}?wait=1").text
    sec = section(html)
    assert (
        "SUSE Linux Enterprise Server 15 SP6 (fixed)" in sec
        and "openSUSE Leap 15.5 (not affected)" in sec
    )
    assert "fixed in version 9.6p1-150600.6.3.1" in sec and SUSE_SCOPE_TEXT in sec
    assert (
        "Photon OS 5.0 (fixed)" in sec
        and "9.3p2-9.ph5" in sec
        and "Photon OS 4.0 (not affected)" in sec
    )
    assert "Alpine Linux 3.20 (fixed)" in sec and "9.7_p1-r4" in sec and ALPINE_NOTE_TEXT in sec
    assert (
        "Amazon Linux 2023 (fixed)" in sec
        and "ALAS2023-2024-649" in sec
        and AMAZON_NOTE_TEXT in sec
    )
    assert 'href="https://alas.aws.amazon.com/AL2023/ALAS2023-2024-649.html"' in html
    assert 'href="https://security.alpinelinux.org/vuln/CVE-2024-6387"' in html
    assert 'href="https://www.suse.com/security/cve/CVE-2024-6387.html"' in html
    for label in (
        "SUSE Security",
        "Photon OS Security Advisories",
        "Alpine Security Database",
        "Amazon Linux Security Center",
    ):
        assert label in sec  # a source line each
    assert "Amazon Linux 2 (" not in sec or EOL_TEXT in sec


def test_unsynced_mirrors_only_mark_their_own_source_unavailable(client: TestClient) -> None:
    r = client.get(f"/cve/{SSH}?wait=1")
    sec = section(r.text)
    assert r.status_code == 200 and "SUSE Linux Enterprise Server 15 SP6 (fixed)" in sec
    # the Alpine, Amazon and (not synced in this test either) Debian mirrors are unavailable
    assert sec.count("Source unavailable") == 3


def test_cve_unknown_to_every_new_source_says_so(client: TestClient) -> None:
    sec = section(client.get("/cve/CVE-2021-44228?wait=1").text)
    # SUSE and Photon answered with nothing: one folded line, and no link to a page that 404s
    assert "SUSE, Photon OS" in sec and "No affected or fixed releases are recorded for:" in sec
    assert "suse.com/security/cve/" not in sec and "photon_cve_metadata" not in sec


def test_a_due_platform_source_triggers_the_progressive_load_even_if_msrc_is_fresh(
    client: TestClient,
) -> None:
    engine: Engine = client.app.state.engine  # type: ignore[attr-defined]
    client.get(f"/cve/{SSH}?wait=1")  # everything fetched and fresh
    assert "hx-get" not in client.get(f"/cve/{SSH}").text
    with (
        engine.begin() as c
    ):  # only SUSE is stale again, e.g. a source added after this CVE was cached
        c.execute(
            text("UPDATE cve_source SET retrieved_at='2020-01-01T00:00:00Z' WHERE source_id='suse'")
        )
    client.app.state.lookup._attempts.clear()  # type: ignore[attr-defined]  # noqa: SLF001
    html = client.get(f"/cve/{SSH}").text
    assert f'hx-get="/cve/{SSH}/section/platforms"' in html
