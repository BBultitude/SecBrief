import json
from collections.abc import AsyncIterator
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest
from helpers import FIX, Upstream
from sqlalchemy import Engine, text

from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.lifecycle import (
    LifecycleConnector,
    OverridesError,
    load_overrides,
    overrides_path,
    parse_product,
)
from secbrief.services.platforms import (
    APPLIANCE_BASE_FAMILIES,
    PRODUCT_SLUGS,
    SLUGS,
    is_appliance_base,
    lifecycle_key,
)
from secbrief.storage.db import open_db
from secbrief.storage.lifecycle import LifecycleStore, derive_is_eol

TODAY = date(2026, 12, 12)
EOL_DIR = FIX / "endoflife"


def load(slug: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((EOL_DIR / f"{slug}.json").read_text())
    return data


def rows_of(slug: str) -> dict[str, dict[str, Any]]:
    return {r["release"]: r for r in parse_product(load(slug), TODAY)}


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


@pytest.fixture
def store(engine: Engine) -> LifecycleStore:
    return LifecycleStore(engine)


def count(engine: Engine, sql: str, **params: object) -> int:
    with engine.connect() as c:
        return int(c.execute(text(sql), params).scalar() or 0)


# --- parsing real endoflife.date responses -----------------------------------------------------
@pytest.mark.parametrize("slug", sorted(SLUGS))
def test_every_mapped_product_parses_from_real_data(slug: str) -> None:
    rows = parse_product(load(slug), TODAY)
    assert rows
    for r in rows:
        assert r["product"] == slug and r["release"] and r["origin"] == "endoflife.date"
        assert r["source_url"].startswith("https://")
        assert r["is_eol"] in (0, 1)
        for k in ("support_end", "security_end"):
            assert r[k] is None or date.fromisoformat(r[k])


def test_known_releases_and_eol_derivation() -> None:
    deb = rows_of("debian")
    assert deb["11"]["is_eol"] == 1 and deb["11"]["security_end"] == "2026-08-31"
    assert deb["12"]["is_eol"] == 0 and deb["12"]["security_end"] == "2028-06-30"
    assert deb["12"]["support_end"] == "2026-07-11"
    assert deb["12"]["source_url"] == "https://wiki.debian.org/DebianReleases"  # vendor policy page
    assert rows_of("amazon-linux")["2"]["is_eol"] == 1
    assert rows_of("windows-server")["2025"]["is_eol"] == 0


def test_photon_is_covered_by_endoflife_date_so_p03_needs_no_override() -> None:
    photon = rows_of("photon")
    assert {"5.0", "4.0", "3.0"} <= set(photon)
    assert (
        photon["5.0"]["security_end"] is None and photon["5.0"]["is_eol"] == 0
    )  # supported, no end date
    assert photon["4.0"]["security_end"] == "2027-10-11"
    assert "vmware" in photon["4.0"]["source_url"]


def test_source_url_falls_back_to_the_endoflife_page_without_a_vendor_link() -> None:
    doc = {"result": {"name": "x", "links": {"html": "https://endoflife.date/x"},
                      "releases": [{"name": "1", "eolFrom": None, "isEol": False}]}}  # fmt: skip
    assert parse_product(doc, TODAY)[0]["source_url"] == "https://endoflife.date/x"


@pytest.mark.parametrize(
    "bad",
    [
        "javascript:alert(1)",
        "data:text/html,x",
        "http://insecure.example.com/x",
        "//evil.example.com/x",
        "https://",
        "",
        None,
        5,
    ],
)
def test_unsafe_upstream_policy_urls_never_become_source_links(bad: object) -> None:
    doc = {"result": {"name": "x", "links": {"releasePolicy": bad, "html": "https://endoflife.date/x"},
                      "releases": [{"name": "1", "isEol": False}]}}  # fmt: skip
    assert parse_product(doc, TODAY)[0]["source_url"] == "https://endoflife.date/x"
    doc["result"]["links"]["html"] = "javascript:alert(1)"  # type: ignore[index]
    assert (
        parse_product(doc, TODAY)[0]["source_url"] == "https://endoflife.date/x"
    )  # synthesised, safe


def test_non_date_values_are_treated_as_no_date() -> None:
    doc = {"result": {"name": "x", "links": {"html": "https://e/x"},
                      "releases": [{"name": 1, "eolFrom": True, "eoasFrom": "soon", "isEol": False}]}}  # fmt: skip
    [r] = parse_product(doc, TODAY)
    assert (
        r["release"] == "1"
        and r["security_end"] is None
        and r["support_end"] is None
        and r["is_eol"] == 0
    )


def test_derive_is_eol() -> None:
    assert derive_is_eol("2026-12-11", False, TODAY) and derive_is_eol("2026-12-12", False, TODAY)
    assert not derive_is_eol("2026-12-13", False, TODAY) and not derive_is_eol(None, False, TODAY)
    assert derive_is_eol(None, True, TODAY)  # the source's own flag wins


# --- platform mapping ---------------------------------------------------------------------------
CANONICAL = [  # (family, product, release) that connectors will use -> must exist in real data
    ("windows", "Windows Server", "2022"), ("windows", "Windows Server", "2016"),
    ("windows", "Windows", "11-24h2-w"),
    ("debian", "Debian", "12"), ("debian", "Ubuntu", "24.04"), ("debian", "Raspberry Pi OS", "12"),
    ("redhat", "Red Hat Enterprise Linux", "9"), ("redhat", "Rocky Linux", "9"),
    ("redhat", "AlmaLinux", "9"), ("redhat", "Oracle Linux", "9"),
    ("suse", "SUSE Linux Enterprise Server", "15.6"), ("suse", "openSUSE Leap", "15.6"),
    ("photon", "Photon OS", "4.0"), ("alpine", "Alpine Linux", "3.20"),
    ("amazon", "Amazon Linux", "2023"), ("amazon", "Amazon Linux", "2"),
]  # fmt: skip


@pytest.mark.parametrize(("family", "product", "release"), CANONICAL)
def test_mapping_resolves_to_a_real_lifecycle_release(
    family: str, product: str, release: str
) -> None:
    key = lifecycle_key(family, product, release)
    assert key is not None
    slug, cycle = key
    assert cycle in rows_of(slug), f"{slug} has no release {cycle!r} in the real data"


def test_every_mapped_slug_has_recorded_data_and_every_family_is_a_valid_platform_family() -> None:
    for slug in SLUGS:
        assert (EOL_DIR / f"{slug}.json").exists()
    assert {f for f, _ in PRODUCT_SLUGS} == {
        "windows",
        "debian",
        "redhat",
        "suse",
        "photon",
        "alpine",
        "amazon",
    }


def test_mapping_edge_cases() -> None:
    assert lifecycle_key("debian", "Raspberry Pi OS", " 12 ") == (
        "debian",
        "12",
    )  # Pi OS uses its Debian base
    assert lifecycle_key("debian", "Unknown OS", "1") is None
    assert lifecycle_key("debian", "Debian", "  ") is None
    assert lifecycle_key("windows", "Debian", "12") is None  # family must match


def test_appliance_flag_covers_the_six_linux_families_not_windows() -> None:
    assert APPLIANCE_BASE_FAMILIES == {"debian", "redhat", "suse", "photon", "alpine", "amazon"}
    assert all(is_appliance_base(f) for f in APPLIANCE_BASE_FAMILIES) and not is_appliance_base(
        "windows"
    )


# --- overrides file ------------------------------------------------------------------------------
def write(tmp: Path, body: str, name: str = "lifecycle-overrides.yaml") -> Path:
    p = tmp / name
    p.write_text(body)
    return p


GOOD = """
overrides:
  - product: photon
    release: "6.0"
    support_end: 2030-01-31
    security_end: "2030-06-30"
    source_url: https://vendor.example.com/lifecycle
"""


def test_valid_override_loads_with_derived_eol(tmp_path: Path) -> None:
    [r] = load_overrides(write(tmp_path, GOOD), TODAY)
    assert r == {"product": "photon", "release": "6.0", "support_end": "2030-01-31",
                 "security_end": "2030-06-30", "is_eol": 0,
                 "source_url": "https://vendor.example.com/lifecycle", "origin": "override"}  # fmt: skip
    past = GOOD.replace("2030-06-30", "2020-06-30")
    assert load_overrides(write(tmp_path, past), TODAY)[0]["is_eol"] == 1


def test_missing_empty_and_default_files_are_fine(tmp_path: Path) -> None:
    assert load_overrides(None) == [] and load_overrides(tmp_path / "absent.yaml") == []
    assert (
        load_overrides(write(tmp_path, "")) == []
        and load_overrides(write(tmp_path, "overrides: []")) == []
    )
    assert load_overrides(write(tmp_path, "overrides:\n")) == []
    assert load_overrides(overrides_path(tmp_path)) == []  # the shipped default is valid and empty


@pytest.mark.parametrize(
    ("body", "fragment"),
    [
        ("overrides:\n  - {product: p, release: '1'}", "'source_url'"),  # no vendor URL
        (
            "overrides:\n  - {product: p, release: '1', source_url: http://insecure.example.com/x}",
            "'source_url'",
        ),
        (
            "overrides:\n  - {product: p, release: 5.0, source_url: https://vendor.example.com/x}",
            "'release'",
        ),
        ("overrides:\n  - {release: '1', source_url: https://vendor.example.com/x}", "'product'"),
        (
            "overrides:\n  - {product: p, release: '1', source_url: https://vendor.example.com/x, security_end: soon}",
            "'security_end'",
        ),
        (
            "overrides:\n  - {product: p, release: '1', source_url: https://vendor.example.com/x, eol: yes}",
            "unknown key 'eol'",
        ),
        ("overrides:\n  - just a string", "must be a mapping"),
        ("overrides: not-a-list", "'overrides' list"),
        ("- a\n- b", "'overrides' list"),
        ("overrides: [unclosed", "YAML"),
    ],
)
def test_invalid_overrides_are_rejected(tmp_path: Path, body: str, fragment: str) -> None:
    with pytest.raises(OverridesError, match="lifecycle-overrides.yaml") as ei:
        load_overrides(write(tmp_path, body))
    assert fragment in str(ei.value)


def test_all_problems_are_reported_together_and_nothing_is_half_applied(tmp_path: Path) -> None:
    body = GOOD + "  - {product: a, release: '1'}\n  - {product: b, release: '2'}\n"
    with pytest.raises(OverridesError) as ei:
        load_overrides(write(tmp_path, body))
    msg = str(ei.value)
    assert "entry 2" in msg and "entry 3" in msg and "entry 1" not in msg


def test_data_dir_file_replaces_the_default(tmp_path: Path) -> None:
    custom = write(tmp_path, GOOD)
    assert overrides_path(tmp_path) == custom


# --- store -------------------------------------------------------------------------------------
def test_upsert_keeps_row_ids_stable_and_updates_values(
    store: LifecycleStore, engine: Engine
) -> None:
    store.upsert(list(rows_of("debian").values()))
    ids = {
        r[0]: r[1]
        for r in engine.connect().execute(text("SELECT release, lifecycle_id FROM lifecycle"))
    }
    changed = [{**rows_of("debian")["12"], "security_end": "2029-01-01"}]
    store.upsert(changed)
    with engine.connect() as c:
        row = c.execute(
            text("SELECT lifecycle_id, security_end FROM lifecycle WHERE release='12'")
        ).one()
    assert row[0] == ids["12"] and row[1] == "2029-01-01"


def test_prune_removes_only_vanished_rows_of_the_synced_products(
    store: LifecycleStore, engine: Engine
) -> None:
    store.upsert([*rows_of("debian").values(), *rows_of("photon").values()])
    keep = {("debian", r) for r in rows_of("debian") if r != "3.0"}
    assert store.prune("endoflife.date", {"debian"}, keep) == 1
    assert (
        count(engine, "SELECT count(*) FROM lifecycle WHERE product='debian' AND release='3.0'")
        == 0
    )
    assert count(engine, "SELECT count(*) FROM lifecycle WHERE product='photon'") == 5  # untouched


def test_ensure_platform_is_idempotent_flags_appliances_and_links_lifecycle(
    store: LifecycleStore, engine: Engine
) -> None:
    store.upsert(list(rows_of("debian").values()))
    a = store.ensure_platform("debian", "Debian", "11")
    assert store.ensure_platform("debian", "Debian", "11") == a
    w = store.ensure_platform(
        "windows", "Windows Server", "2022"
    )  # mapped, but no lifecycle synced yet
    x = store.ensure_platform("debian", "Mystery OS", "1")  # unmapped
    with engine.connect() as c:
        rows = {
            r[0]: r[1:]
            for r in c.execute(
                text("SELECT platform_id, is_appliance_base, lifecycle_id FROM platform")
            )
        }
    assert rows[a][0] == 1 and rows[a][1] is not None
    assert rows[w] == (0, None) and rows[x] == (1, None)
    assert count(engine, "SELECT count(*) FROM platform") == 3


def test_link_platforms_connects_existing_platforms_after_a_later_sync(
    store: LifecycleStore, engine: Engine
) -> None:
    pid = store.ensure_platform("photon", "Photon OS", "4.0")
    assert (
        count(engine, "SELECT lifecycle_id IS NULL FROM platform WHERE platform_id=:p", p=pid) == 1
    )
    store.upsert(list(rows_of("photon").values()))
    assert store.link_platforms() == 1 and store.link_platforms() == 0  # second run changes nothing
    assert (
        count(engine, "SELECT lifecycle_id IS NOT NULL FROM platform WHERE platform_id=:p", p=pid)
        == 1
    )


def test_platforms_for_cve_derives_eol_at_read_time(store: LifecycleStore, engine: Engine) -> None:
    store.upsert(
        [{**rows_of("debian")["12"], "security_end": "2026-01-01", "is_eol": 0}]
    )  # date passed, flag stale
    pid = store.ensure_platform("debian", "Debian", "12")
    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO cve(cve_id,state,cached_at) VALUES ('CVE-2024-1','published','2026-01-01T00:00:00Z')"
            )
        )
        c.execute(
            text("INSERT INTO affected_platform VALUES ('CVE-2024-1', :p, 'affected')"), {"p": pid}
        )
    [p] = store.platforms_for_cve("CVE-2024-1", TODAY)
    assert p["is_eol"] is True and p["has_lifecycle"] and p["is_appliance_base"] is True
    assert p["status"] == "affected" and p["source_url"].startswith("https://")
    assert store.platforms_for_cve("CVE-2024-2") == []


# --- connector ---------------------------------------------------------------------------------
@pytest.fixture
def up() -> Upstream:
    return Upstream()


async def run_sync(engine: Engine, up: Upstream, data_dir: Path) -> int:
    async with LifecycleConnector.build_client(transport=httpx.MockTransport(up)) as client:
        return await LifecycleConnector(client, LifecycleStore(engine), data_dir).sync()


async def test_sync_loads_every_product_and_links_platforms(
    engine: Engine, up: Upstream, tmp_path: Path
) -> None:
    store = LifecycleStore(engine)
    pid = store.ensure_platform("debian", "Debian", "11")
    total = sum(len(parse_product(load(s))) for s in SLUGS)
    assert await run_sync(engine, up, tmp_path) == total
    assert up.calls["eol"] == len(SLUGS)
    assert count(engine, "SELECT count(*) FROM lifecycle") == total
    assert (
        count(engine, "SELECT lifecycle_id IS NOT NULL FROM platform WHERE platform_id=:p", p=pid)
        == 1
    )
    assert await run_sync(engine, up, tmp_path) == total  # idempotent
    assert count(engine, "SELECT count(*) FROM lifecycle") == total


async def test_one_failing_product_keeps_the_rest_and_the_old_data_of_the_failed_one(
    engine: Engine, up: Upstream, tmp_path: Path
) -> None:
    await run_sync(engine, up, tmp_path)
    before = count(engine, "SELECT count(*) FROM lifecycle WHERE product='debian'")
    up.eol_status["debian"] = 503
    with pytest.raises(UpstreamError, match=r"1 of \d+ products failed: debian"):
        await run_sync(engine, up, tmp_path)
    assert (
        count(engine, "SELECT count(*) FROM lifecycle WHERE product='debian'") == before
    )  # not pruned


async def test_malformed_product_response_is_isolated(
    engine: Engine, up: Upstream, tmp_path: Path
) -> None:
    up.eol_body["photon"] = b'{"result": {"nope": 1}}'
    with pytest.raises(UpstreamError, match="photon: unexpected response format"):
        await run_sync(engine, up, tmp_path)
    assert (
        count(engine, "SELECT count(*) FROM lifecycle WHERE product='debian'") > 0
    )  # others still stored
    assert count(engine, "SELECT count(*) FROM lifecycle WHERE product='photon'") == 0


async def test_releases_that_disappear_upstream_are_removed(
    engine: Engine, up: Upstream, tmp_path: Path
) -> None:
    await run_sync(engine, up, tmp_path)
    doc = load("photon")
    doc["result"]["releases"] = [r for r in doc["result"]["releases"] if r["name"] != "1.0"]
    up.eol_body["photon"] = json.dumps(doc).encode()
    await run_sync(engine, up, tmp_path)
    assert (
        count(engine, "SELECT count(*) FROM lifecycle WHERE product='photon' AND release='1.0'")
        == 0
    )
    assert count(engine, "SELECT count(*) FROM lifecycle WHERE product='photon'") == 4


async def test_override_never_replaces_endoflife_data(
    engine: Engine, up: Upstream, tmp_path: Path
) -> None:
    write(tmp_path, GOOD.replace('"6.0"', '"4.0"').replace("2030-06-30", "2031-01-01"))
    await run_sync(engine, up, tmp_path)
    with engine.connect() as c:
        row = c.execute(
            text(
                "SELECT origin, security_end FROM lifecycle WHERE product='photon' AND release='4.0'"
            )
        ).one()
    assert row == ("endoflife.date", "2027-10-11")  # synced data wins; override ignored


async def test_override_gives_way_when_endoflife_gains_the_release(
    engine: Engine, up: Upstream, tmp_path: Path
) -> None:
    write(tmp_path, GOOD)  # photon 6.0 is a gap, so the override is stored
    await run_sync(engine, up, tmp_path)
    doc = load("photon")
    doc["result"]["releases"].append(
        {**doc["result"]["releases"][0], "name": "6.0", "eolFrom": "2040-01-01"}
    )
    up.eol_body["photon"] = json.dumps(doc).encode()
    await run_sync(engine, up, tmp_path)
    with engine.connect() as c:
        row = c.execute(
            text("SELECT origin FROM lifecycle WHERE product='photon' AND release='6.0'")
        ).one()
    assert row == ("endoflife.date",)


async def test_override_can_add_a_release_endoflife_does_not_have(
    engine: Engine, up: Upstream, tmp_path: Path
) -> None:
    write(tmp_path, GOOD)  # photon 6.0 does not exist upstream
    await run_sync(engine, up, tmp_path)
    assert (
        count(
            engine,
            "SELECT count(*) FROM lifecycle WHERE product='photon' AND release='6.0' AND origin='override'",
        )
        == 1
    )


async def test_invalid_overrides_file_fails_before_any_network_call(
    engine: Engine, up: Upstream, tmp_path: Path
) -> None:
    write(tmp_path, "overrides:\n  - {product: p, release: '1'}")
    with pytest.raises(OverridesError):
        await run_sync(engine, up, tmp_path)
    assert not up.calls and count(engine, "SELECT count(*) FROM lifecycle") == 0


# --- extended support (TASK-049, P-09: endoflife.date `eoesFrom`) ---------------------------------
def test_eoes_from_is_read_as_a_date_or_null_for_ubuntu_and_sles() -> None:
    ubuntu, sles = rows_of("ubuntu"), rows_of("sles")
    assert (
        ubuntu["22.04"]["extended_end"] == "2032-04-21"
        and ubuntu["18.04"]["extended_end"] == "2028-04-26"
    )
    assert ubuntu["25.10"]["extended_end"] is None  # interim releases have none (null upstream)
    assert sles["15.6"]["extended_end"] == "2028-12-31"
    odd = {"result": {"name": "x", "releases": [{"name": "1", "eoesFrom": True}, {"name": "2", "eoesFrom": "soon"}]}}  # fmt: skip
    assert [r["extended_end"] for r in parse_product(odd)] == [None, None]  # not dates: no date


def seed_cve(engine: Engine, store: LifecycleStore, family: str, product: str, release: str, status: str = "affected") -> None:  # fmt: skip
    pid = store.ensure_platform(family, product, release)
    with engine.begin() as c:
        c.execute(text("INSERT OR IGNORE INTO cve(cve_id,state,cached_at) VALUES ('CVE-2024-1','published','2026-01-01T00:00:00Z')"))  # fmt: skip
        c.execute(text("INSERT INTO affected_platform VALUES ('CVE-2024-1', :p, :s)"), {"p": pid, "s": status})  # fmt: skip


def test_resync_updates_extended_end_and_the_read_side_names_the_programme(
    store: LifecycleStore, engine: Engine
) -> None:
    ubuntu = rows_of("ubuntu")
    store.upsert([{**ubuntu["18.04"], "extended_end": None}])
    seed_cve(engine, store, "debian", "Ubuntu", "18.04")
    [p] = store.platforms_for_cve("CVE-2024-1", TODAY)
    assert p["extended_end"] is None and p["extended_programme"] is None
    store.upsert([ubuntu["18.04"]])  # the next daily sync brings the date
    [p] = store.platforms_for_cve("CVE-2024-1", TODAY)
    assert p["extended_end"] == "2028-04-26" and p["extended_programme"] == "Ubuntu Pro (ESM)"
    assert p["is_eol"] is True  # the verdict is untouched


def test_extended_programme_needs_a_future_date_a_mapped_product_and_endoflife_data(
    store: LifecycleStore, engine: Engine
) -> None:
    store.upsert(
        [*rows_of("ubuntu").values(), *rows_of("sles").values(), *rows_of("debian").values()]
    )
    seed_cve(engine, store, "debian", "Ubuntu", "16.04")  # EOL; ESM ended 2026-04-02
    seed_cve(
        engine, store, "suse", "SUSE Linux Enterprise Server", "15.4"
    )  # EOL; LTSS to 2026-12-31
    seed_cve(engine, store, "debian", "Debian", "11")  # EOL, but not a mapped programme
    by = {r["product"]: r for r in store.platforms_for_cve("CVE-2024-1", TODAY)}
    assert (
        by["Ubuntu"]["extended_end"] == "2026-04-02" and by["Ubuntu"]["extended_programme"] is None
    )
    assert by["SUSE Linux Enterprise Server"]["extended_programme"] == "SUSE LTSS"
    assert by["Debian"]["extended_programme"] is None
    by = {r["product"]: r for r in store.platforms_for_cve("CVE-2024-1", date(2027, 1, 1))}
    assert by["SUSE Linux Enterprise Server"]["extended_programme"] is None  # the date has passed
    by = {r["product"]: r for r in store.platforms_for_cve("CVE-2024-1", date(2026, 12, 31))}
    assert (
        by["SUSE Linux Enterprise Server"]["extended_programme"] == "SUSE LTSS"
    )  # last day counts


def test_an_override_never_sets_or_clears_extended_end(
    store: LifecycleStore, engine: Engine, tmp_path: Path
) -> None:
    path = write(tmp_path, GOOD)
    overrides = load_overrides(path, TODAY)
    assert all("extended_end" not in r for r in overrides)
    store.upsert([rows_of("ubuntu")["18.04"]])
    gap = {**overrides[0], "product": "ubuntu", "release": "18.04"}
    store.upsert([gap], only_over="override")  # an override only fills gaps, never replaces data
    store.upsert([{**overrides[0], "product": "newproduct", "release": "1"}], only_over="override")
    with engine.connect() as c:
        got = {
            r[0]: r[1]
            for r in c.execute(
                text("SELECT product || '/' || release, extended_end FROM lifecycle")
            )
        }
    assert got["ubuntu/18.04"] == "2028-04-26" and got["newproduct/1"] is None
