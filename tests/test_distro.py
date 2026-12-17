"""TASK-011: Debian Security Tracker mirror, Debian/Raspberry Pi OS findings, Ubuntu connector."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from helpers import FIX, FIXED_NOW, LOG4J, Upstream, make_client, seed_debian
from sqlalchemy import Engine, text

from secbrief.connectors.client import LOOKUP_TIMEOUT_S, SCHEDULED_TIMEOUT_S
from secbrief.connectors.cveorg import CveOrgConnector
from secbrief.connectors.debian import (
    DEBIAN_TIMEOUT_S,
    DebianCveConnector,
    DebianTrackerConnector,
    debian_findings,
    iter_packages,
    mirror_rows,
)
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.lifecycle import parse_product
from secbrief.connectors.ubuntu import UbuntuConnector, parse_ubuntu
from secbrief.services.lookup import UNCACHED_DEADLINE_S, LookupService
from secbrief.services.platforms import (
    APPLIANCE_TEXT,
    DEBIAN_RELEASES,
    EOL_TEXT,
    RASPBERRY_PI_TEXT,
    UBUNTU_RELEASES,
)
from secbrief.storage import debian as debian_mod
from secbrief.storage.db import open_db
from secbrief.storage.debian import DebianStore
from secbrief.storage.lifecycle import LifecycleStore

SAMPLE = FIX / "debian/sample.json"
NOW = FIXED_NOW


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


@pytest.fixture(autouse=True)
def small_mirror(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(debian_mod, "MIN_ROWS", 1)  # the real floor is 50k; fixtures are excerpts


def finding_map(rec: Any) -> dict[tuple[str, str], list[Any]]:
    out: dict[tuple[str, str], list[Any]] = {}
    for f in rec.findings:
        out.setdefault((f.product, f.release), []).append(f)
    return out


# --- streaming parser -----------------------------------------------------------------------------
DOC = {"a": {"x": [1, 2, "é€" * 50]}, "b": {}, "c": {"deep": {"k": "v" * 200_000}}, "d": "tail"}


@pytest.mark.parametrize("size", [1, 7, 4096, 10**7])
def test_stream_parser_matches_json_for_any_chunking(size: int) -> None:
    raw = json.dumps(DOC, indent=1, ensure_ascii=False).encode()
    chunks = (raw[i : i + size] for i in range(0, len(raw), size))
    assert dict(iter_packages(chunks)) == DOC


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a": {"x": 1}',
        b'{"a": {"x": 1}, "b": ',
        b'["not", "an", "object"]',
        b"{'a': 1}",
        b'{"a" 1}',
        b"",
    ],
)
def test_stream_parser_rejects_truncated_or_malformed_input(raw: bytes) -> None:
    with pytest.raises(ValueError):
        list(iter_packages([raw]))


# --- mirror rows and store ---------------------------------------------------------------------------
def test_mirror_rows_skip_sid_and_temp_ids() -> None:
    rows = list(mirror_rows(SAMPLE))
    assert {r["release"] for r in rows} == {"bookworm", "trixie", "forky"}
    assert not any(r["cve_id"].startswith("TEMP-") for r in rows)
    r = next(r for r in rows if r["package"] == "apache-log4j2" and r["release"] == "bookworm")
    assert (r["cve_id"], r["status"], r["fixed_version"]) == (
        "CVE-2021-44228",
        "resolved",
        "2.15.0-1",
    )


def test_unexpected_structure_is_a_value_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"pkg": {"CVE-2021-44228": {"no_releases": 1}}}')
    with pytest.raises(ValueError, match="unexpected tracker structure"):
        list(mirror_rows(bad))


def test_load_is_idempotent_updates_only_changes_and_prunes(engine: Engine, tmp_path: Path) -> None:
    store = DebianStore(engine)
    n = store.load(lambda: mirror_rows(SAMPLE))
    assert n > 0 and store.load(lambda: mirror_rows(SAMPLE)) == 0  # second run changes nothing

    doc = json.loads(SAMPLE.read_text())
    doc["openssh"]["CVE-2024-6387"]["releases"]["bookworm"]["fixed_version"] = "9.9"
    del doc["dnsdist"]  # a package the tracker dropped
    changed = tmp_path / "changed.json"
    changed.write_text(json.dumps(doc))
    assert store.load(lambda: mirror_rows(changed)) == 1 + 3  # 1 updated + 3 dnsdist rows removed
    [bw] = [r for r in store.rows_for_cve("CVE-2024-6387") if r["release"] == "bookworm"]
    assert bw["fixed_version"] == "9.9" and store.rows_for_cve("CVE-2023-44487") == []


def test_implausible_data_is_rejected_before_anything_is_written(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(debian_mod, "MIN_ROWS", 10_000)
    store = DebianStore(engine)
    with pytest.raises(ValueError, match="rejected"):
        store.load(lambda: mirror_rows(SAMPLE))
    assert store.rows_for_cve("CVE-2021-44228") == []


def test_unknown_status_values_are_counted_as_bad(engine: Engine) -> None:
    def rows() -> Iterator[dict[str, Any]]:
        yield from mirror_rows(SAMPLE)
        yield {"cve_id": "CVE-2026-1", "package": "p", "release": "bookworm", "status": "weird"}

    with pytest.raises(ValueError, match="1 invalid"):
        DebianStore(engine).load(rows)  # 1 bad of ~29 is far above the 1% allowance


# --- Debian findings ----------------------------------------------------------------------------------
def findings_for(engine: Engine, cve: str) -> dict[tuple[str, str], list[Any]]:
    return finding_map(debian_findings(DebianStore(engine).rows_for_cve(cve), cve, NOW))


def test_resolved_with_version_is_fixed_with_a_package_remediation(engine: Engine) -> None:
    DebianStore(engine).load(lambda: mirror_rows(SAMPLE))
    f = findings_for(engine, LOG4J)[("Debian", "12")][0]
    assert (f.status, f.vendor_product) == ("fixed", "apache-log4j2: fixed in 2.15.0-1")
    [r] = f.remediations
    assert r.kind == "package_fix" and r.fixed_version == "2.15.0-1"
    assert r.url == "https://security-tracker.debian.org/tracker/CVE-2021-44228"
    assert set(findings_for(engine, LOG4J)) == {
        (p, r) for p in ("Debian", "Raspberry Pi OS") for r in ("12", "13", "14")
    }  # Pi OS follows the Debian base release; unstable (sid) is not listed


def test_fixed_version_zero_means_never_affected(engine: Engine) -> None:
    DebianStore(engine).load(lambda: mirror_rows(SAMPLE))
    [f] = findings_for(engine, "CVE-2012-0833")[("Debian", "12")]
    assert f.status == "not_affected" and f.remediations == ()


@pytest.mark.parametrize(
    ("cve", "release", "status", "summary"),
    [
        ("CVE-2023-1055", "12", "affected", "open (urgency: not yet assigned)"),
        ("CVE-2023-44487", "12", "will_not_fix", "will not be fixed (end of life)"),
        ("CVE-2026-110875", "12", "under_investigation", "under investigation"),
    ],
)
def test_open_end_of_life_and_undetermined_rows(
    engine: Engine, cve: str, release: str, status: str, summary: str
) -> None:
    DebianStore(engine).load(lambda: mirror_rows(SAMPLE))
    [f] = findings_for(engine, cve)[("Debian", release)]
    assert f.status == status and summary in f.vendor_product and f.remediations == ()


def test_unmapped_codename_is_kept_as_the_release() -> None:
    row = {"package": "p", "release": "duke", "status": "open", "fixed_version": None,
           "urgency": "low", "note": None}  # fmt: skip
    assert ("Debian", "duke") in finding_map(debian_findings([row], "CVE-2030-0001", NOW))


# --- Debian per-CVE connector ---------------------------------------------------------------------------
async def test_debian_connector_needs_a_synced_mirror(engine: Engine) -> None:
    conn = DebianCveConnector(DebianStore(engine))
    with pytest.raises(UpstreamError, match="not synced"):
        await conn.fetch(LOG4J)
    seed_debian(engine)
    [rec] = await conn.fetch(LOG4J)
    assert rec.found and rec.source_url.endswith(LOG4J)  # type: ignore[attr-defined]
    [none] = await conn.fetch("CVE-2099-0001")
    assert not none.found and none.findings == ()  # type: ignore[attr-defined]
    with pytest.raises(ValueError):
        await conn.fetch("cve-2021-1")


async def test_tracker_sync_downloads_and_mirrors(engine: Engine) -> None:
    up = Upstream()
    up.debian_body = SAMPLE.read_bytes()
    conn = DebianTrackerConnector(
        DebianTrackerConnector.build_client(transport=httpx.MockTransport(up)), DebianStore(engine)
    )
    assert await conn.sync() > 0
    assert DebianStore(engine).rows_for_cve(LOG4J)


@pytest.mark.parametrize("body", [b"{}", b"not json", b'{"p": {"CVE-2021-44228": {}}}'])
async def test_tracker_sync_refuses_bad_downloads(engine: Engine, body: bytes) -> None:
    up = Upstream()
    up.debian_body = body
    store = DebianStore(engine)
    conn = DebianTrackerConnector(
        DebianTrackerConnector.build_client(transport=httpx.MockTransport(up)), store
    )
    with pytest.raises(UpstreamError):
        await conn.sync()
    assert store.rows_for_cve(LOG4J) == []


# --- Ubuntu ----------------------------------------------------------------------------------------------
def ubuntu(cve: str) -> dict[str, Any]:
    return json.loads((FIX / f"ubuntu/{cve}.json").read_text())  # type: ignore[no-any-return]


def test_ubuntu_parse_maps_releases_statuses_and_esm() -> None:
    m = finding_map(parse_ubuntu(ubuntu(LOG4J), LOG4J, NOW))
    assert ("Ubuntu", "20.04") in m and ("Ubuntu", "22.04") in m
    focal = m[("Ubuntu", "20.04")][0]
    assert focal.status == "fixed" and focal.remediations[0].fixed_version == "2.15.0-0.20.04.1"
    assert m[("Ubuntu", "22.04")][0].status == "not_affected"
    xenial = m[("Ubuntu", "16.04")][0]
    assert "Ubuntu Pro / ESM" in xenial.vendor_product and "ESM" in (
        xenial.remediations[0].text or ""
    )
    assert ("Ubuntu", "14.04") not in m  # DNE: the package never existed there
    assert not any(r == "upstream" for _, r in m)


def test_ubuntu_ignored_and_needs_triage_and_unknown_codename() -> None:
    data = {"packages": [{"name": "firefox", "statuses": [
        {"release_codename": "trusty", "status": "ignored", "description": "end of standard support", "pocket": "security"},
        {"release_codename": "noble", "status": "needs-triage", "description": "", "pocket": "security"},
        {"release_codename": "zesty2", "status": "needed", "description": "", "pocket": "security"},
        {"release_codename": "jammy", "status": "somethingnew", "description": "", "pocket": "security"},
    ]}]}  # fmt: skip
    m = finding_map(parse_ubuntu(data, "CVE-2030-0001", NOW))
    assert m[("Ubuntu", "14.04")][0].status == "will_not_fix"
    assert m[("Ubuntu", "24.04")][0].status == "under_investigation"
    assert m[("Ubuntu", "zesty2")][0].status == "affected"
    assert m[("Ubuntu", "22.04")][0].status == "unknown"


async def test_ubuntu_connector_request_404_and_errors() -> None:
    up = Upstream()
    seen: list[httpx.Request] = []

    async def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return await up(req)

    conn = UbuntuConnector(UbuntuConnector.build_client(transport=httpx.MockTransport(handler)))
    [rec] = await conn.fetch(LOG4J)
    assert rec.found and str(seen[0].url) == f"https://ubuntu.com/security/cves/{LOG4J}.json"  # type: ignore[attr-defined]
    [none] = await conn.fetch("CVE-2099-0001")
    assert not none.found  # type: ignore[attr-defined]
    with pytest.raises(ValueError):
        await conn.fetch("CVE-2021-44228/../x")
    up.ubuntu_status = 504
    with pytest.raises(UpstreamError, match="HTTP 504"):
        await conn.fetch(LOG4J)
    up.ubuntu_status = None
    up.ubuntu_body[LOG4J] = b'{"packages": [{"nope": 1}]}'
    with pytest.raises(UpstreamError, match="unexpected response format"):
        await conn.fetch(LOG4J)


def test_release_maps_agree_with_endoflife_codenames() -> None:
    """Every codename we map must resolve to the release endoflife.date gives that codename."""
    for slug, table in (("debian", DEBIAN_RELEASES), ("ubuntu", UBUNTU_RELEASES)):
        doc = json.loads((FIX / f"endoflife/{slug}.json").read_text())
        by_codename = {
            r["codename"].split()[0].lower(): r["name"]
            for r in doc["result"]["releases"]
            if r.get("codename")
        }
        for codename, release in table.items():
            if codename in by_codename:
                assert by_codename[codename] == release, (slug, codename)
        assert sum(c in by_codename for c in table) >= 8  # the check is not vacuous
        assert set(by_codename) <= set(table)  # the table covers every release endoflife.date lists


# --- end to end ---------------------------------------------------------------------------------------------
def lookup(engine: Engine, up: Upstream) -> LookupService:
    t = httpx.MockTransport(up)
    return LookupService(
        engine,
        CveOrgConnector(CveOrgConnector.build_client(transport=t)),
        [
            DebianCveConnector(DebianStore(engine)),
            UbuntuConnector(UbuntuConnector.build_client(transport=t)),
        ],
    )


def cache_cve(engine: Engine, cve: str) -> None:
    with engine.begin() as c:
        c.execute(
            text("INSERT INTO cve(cve_id, state, cached_at) VALUES (:c, 'published', :t)"),
            {"c": cve, "t": NOW.strftime("%Y-%m-%dT%H:%M:%SZ")},
        )


async def test_debian_and_ubuntu_coexist_and_refresh_replaces(engine: Engine) -> None:
    seed_debian(engine)
    svc = lookup(engine, Upstream())
    cache_cve(engine, LOG4J)
    await svc.refresh_enrichment(LOG4J)
    v = svc.view(LOG4J)
    assert v is not None
    got = {(p["product"], p["release"]): p["status"] for p in v.platforms}
    assert got[("Debian", "12")] == "fixed" and got[("Raspberry Pi OS", "12")] == "fixed"
    assert got[("Ubuntu", "20.04")] == "fixed" and got[("Ubuntu", "22.04")] == "not_affected"
    assert {"debian", "ubuntu"} <= set(v.sources) and v.sources["debian"].status == "ok"
    deb = next(p for p in v.platforms if (p["product"], p["release"]) == ("Debian", "12"))
    assert deb["remediations"][0]["fixed_version"] == "2.15.0-1"
    assert deb["vendor_products"] == ["apache-log4j2: fixed in 2.15.0-1"]

    def counts() -> tuple[int, ...]:
        with engine.connect() as c:
            row = c.execute(
                text(
                    "SELECT (SELECT count(*) FROM affected_platform), (SELECT count(*) FROM remediation),"
                    " (SELECT count(*) FROM affected_vendor_product)"
                )
            ).one()
        return tuple(row)

    before = counts()
    with engine.begin() as c:  # make both sources due again
        c.execute(text("UPDATE cve_source SET retrieved_at='2020-01-01T00:00:00Z'"))
    svc._attempts.clear()  # noqa: SLF001
    await svc.refresh_enrichment(LOG4J)
    assert (
        counts() == before
    )  # replaced, not duplicated, and neither source removed the other's rows


async def test_several_packages_on_one_release_use_the_worst_status(engine: Engine) -> None:
    seed_debian(engine)
    cve = "CVE-2024-36350"  # amd64-microcode open, linux and xen fixed on bookworm and trixie
    svc = lookup(engine, Upstream())
    cache_cve(engine, cve)
    await svc.refresh_enrichment(cve)
    v = svc.view(cve)
    assert v is not None
    deb = {p["release"]: p for p in v.platforms if p["product"] == "Debian"}
    assert deb["12"]["status"] == deb["13"]["status"] == "affected"  # one open package is enough
    assert deb["14"]["status"] == "fixed"  # forky: all three packages fixed
    assert len(deb["12"]["vendor_products"]) == 3
    assert {r["fixed_version"] for r in deb["12"]["remediations"]} == {
        "6.1.147-1", "4.17.5+72-g01140da4e8-1",
    }  # fixes only for the packages that have one  # fmt: skip


async def test_unsynced_mirror_marks_only_debian_unavailable(engine: Engine) -> None:
    svc = lookup(engine, Upstream())
    cache_cve(engine, LOG4J)
    await svc.refresh_enrichment(LOG4J)
    v = svc.view(LOG4J)
    assert v is not None
    assert v.sources["debian"].status == "error" and v.sources["ubuntu"].status == "ok"
    assert {p["product"] for p in v.platforms} == {"Ubuntu"}


# --- page ------------------------------------------------------------------------------------------------------
@pytest.fixture
def up() -> Upstream:
    return Upstream()


@pytest.fixture
def client(tmp_path: Path, up: Upstream) -> Iterator[TestClient]:
    yield from make_client(tmp_path, up)


def section(html: str) -> str:
    from html import unescape

    return unescape(html.split('id="platforms-h"')[1].split("</section>")[0])


def test_page_shows_package_fixes_notes_and_eol(client: TestClient) -> None:
    engine: Engine = client.app.state.engine  # type: ignore[attr-defined]
    store = LifecycleStore(engine)
    for slug in ("debian", "ubuntu"):
        store.upsert(parse_product(json.loads((FIX / f"endoflife/{slug}.json").read_text())))
    seed_debian(engine)
    sec = section(client.get(f"/cve/{LOG4J}?wait=1").text)
    assert "Debian 12" in sec and '<span class="tag tag-ok">Fixed</span>' in sec
    assert "fixed in version" in sec and "2.15.0-1" in sec  # the remediation line says it once
    assert "apache-log4j2: fixed in 2.15.0-1" not in sec  # and the Packages line does not repeat it
    assert (
        'href="https://security-tracker.debian.org/tracker/CVE-2021-44228"'
        in client.get(f"/cve/{LOG4J}").text
    )
    assert "Ubuntu 20.04" in sec and "2.15.0-0.20.04.1" in sec and "Ubuntu Pro / ESM" in sec
    assert (
        RASPBERRY_PI_TEXT in sec and sec.count(RASPBERRY_PI_TEXT) == 1
    )  # once per family, not per release
    assert APPLIANCE_TEXT in sec
    assert EOL_TEXT in sec  # Ubuntu 16.04 is past end of standard support
    assert "Debian Security Tracker" in sec and "Ubuntu Security" in sec  # source lines


def test_cve_unknown_to_both_distros_says_so(client: TestClient, up: Upstream) -> None:
    seed_debian(client.app.state.engine)  # type: ignore[attr-defined]
    up.ubuntu_status = 404
    sec = section(client.get("/cve/CVE-2024-38063?wait=1").text)
    assert "No affected or fixed releases are recorded for: Debian family" in sec
    assert "Debian Security Tracker: retrieved" in sec and "Ubuntu Security: retrieved" in sec


def test_no_remediation_message_for_open_packages(client: TestClient, up: Upstream) -> None:
    seed_debian(client.app.state.engine)  # type: ignore[attr-defined]
    up.ubuntu_status = 404
    sec = section(client.get("/cve/CVE-2023-44487?wait=1").text)  # dnsdist: end-of-life on bookworm
    assert "Will not fix</span>" in sec and "No vendor remediation published (as of " in sec


def test_debian_client_waits_up_to_two_minutes_for_a_slow_tracker() -> None:
    client = DebianTrackerConnector.build_client(timeout_s=DEBIAN_TIMEOUT_S)
    assert DEBIAN_TIMEOUT_S == 120 and client.timeout_s == 120
    assert client._http.timeout.read == 120 and client._http.timeout.connect == 120  # noqa: SLF001


def test_scheduled_pulls_wait_120_s_and_every_per_cve_source_waits_the_same_14_s(
    client: TestClient,
) -> None:
    clients = client.app.state.clients  # type: ignore[attr-defined]
    for name in ("kev", "epss_bulk", "eol", "alpine", "amazon", "debian", "nvd_sync"):
        assert clients[name].timeout_s == SCHEDULED_TIMEOUT_S == 120, name
    for name in ("cve", "nvd", "msrc", "ubuntu", "redhat", "suse", "photon", "epss"):
        assert clients[name].timeout_s == LOOKUP_TIMEOUT_S == 14, name  # one value for all
    assert LOOKUP_TIMEOUT_S < UNCACHED_DEADLINE_S  # a source can time out before the page gives up
    # feeds are polled one after another: a hung one must not stall the rest
    assert clients["news"].timeout_s == 10
