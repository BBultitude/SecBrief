import json
import re
from collections.abc import Iterator, Mapping
from html import unescape
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from helpers import FIX, LOG4J, Upstream, make_client
from sqlalchemy import Engine, text

from secbrief.config import Settings
from secbrief.connectors.lifecycle import OverridesError, parse_product
from secbrief.services.platforms import (
    APPLIANCE_TEXT,
    EOL_TEXT,
    FAMILY_LABELS,
    FAMILY_ORDER,
    RASPBERRY_PI_TEXT,
)
from secbrief.storage.lifecycle import LifecycleStore
from secbrief.web.app import create_app


@pytest.fixture
def up() -> Upstream:
    u = Upstream()
    u.ubuntu_status = 404  # these tests seed their own platforms; keep real distro data out
    u.redhat_status = 404
    return u


@pytest.fixture
def client(tmp_path: Path, up: Upstream) -> Iterator[TestClient]:
    yield from make_client(tmp_path, up)


def seed(c: TestClient, *platforms: tuple[str, str, str, str]) -> None:
    """Cache the CVE, load real lifecycle data for the products used, and mark platforms affected."""
    assert c.get(f"/cve/{LOG4J}?wait=1").status_code == 200
    engine: Engine = c.app.state.engine  # type: ignore[attr-defined]
    store = LifecycleStore(engine)
    for slug in ("debian", "windows-server", "photon"):
        store.upsert(parse_product(json.loads((FIX / f"endoflife/{slug}.json").read_text())))
    ids = [
        (store.ensure_platform(f, p, r), st) for f, p, r, st in platforms
    ]  # own transactions first
    with engine.begin() as conn:
        for pid, status in ids:
            conn.execute(
                text("INSERT INTO affected_platform VALUES (:c,:p,:s)"),
                {"c": LOG4J, "p": pid, "s": status},
            )


def section(html: str) -> str:
    """The platforms section as text a user would read (HTML entities decoded)."""
    return unescape(html.split('id="platforms-h"')[1].split("</section>")[0])


def test_no_platforms_says_so_instead_of_an_empty_list(client: TestClient) -> None:
    sec = section(client.get(f"/cve/{LOG4J}?wait=1").text)
    # Windows answered with nothing: said so; the other quiet families fold into one summary line
    assert "lists no Windows products" in sec
    assert "No affected or fixed releases are recorded for:" in sec


def test_eol_banner_with_exact_text_and_vendor_source_link(client: TestClient) -> None:
    seed(client, ("debian", "Debian", "11", "affected"))
    sec = section(client.get(f"/cve/{LOG4J}").text)
    assert "Debian 11" in sec and '<span class="tag tag-affected">Affected</span>' in sec
    assert EOL_TEXT in sec and "This OS no longer receives security updates." in sec
    assert "Upgrading is recommended over remediating individual CVEs." in sec
    assert "Security support ended 2026-08-31" in sec
    assert re.search(
        r'<a href="https://wiki\.debian\.org/DebianReleases"[^>]*>Lifecycle source</a>', sec
    )


def test_eol_platform_not_affected_by_this_cve_gets_no_upgrade_banner(client: TestClient) -> None:
    seed(
        client,
        ("debian", "Debian", "11", "not_affected"),
        ("debian", "Debian", "10", "will_not_fix"),
    )
    sec = section(client.get(f"/cve/{LOG4J}").text)
    not_affected = sec.split("Debian 11")[1].split("</li>")[0]
    assert "Security support ended 2026-08-31; this CVE does not affect it" in not_affected
    assert EOL_TEXT not in not_affected and "End of life." not in not_affected
    will_not_fix = sec.split("Debian 10")[1].split("</li>")[0]
    assert EOL_TEXT in will_not_fix  # still affected, so the advice applies


def test_supported_release_shows_end_date_not_a_banner(client: TestClient) -> None:
    seed(client, ("debian", "Debian", "12", "fixed"))
    sec = section(client.get(f"/cve/{LOG4J}").text)
    assert (
        "Security support until 2028-06-30" in sec
        and '<span class="tag tag-ok">Fixed</span>' in sec
    )
    assert EOL_TEXT not in sec and "End of life." not in sec


def test_supported_release_without_end_date(client: TestClient) -> None:
    seed(client, ("photon", "Photon OS", "5.0", "affected"))
    sec = section(client.get(f"/cve/{LOG4J}").text)
    assert "Currently supported (no end date published)" in sec and EOL_TEXT not in sec


def test_appliance_note_for_linux_families_but_not_windows(client: TestClient) -> None:
    seed(client, ("debian", "Debian", "12", "affected"), ("photon", "Photon OS", "4.0", "affected"),
         ("windows", "Windows Server", "2022", "affected"))  # fmt: skip
    sec = section(client.get(f"/cve/{LOG4J}").text)
    assert sec.count(APPLIANCE_TEXT) == 2  # Debian + Photon, not Windows
    windows = sec.split("Windows Server 2022")[1].split("</li>")[0]
    assert APPLIANCE_TEXT not in windows and "Security support until 2031-10-14" in windows


def test_unmapped_platform_is_listed_without_lifecycle_claims(client: TestClient) -> None:
    seed(client, ("debian", "Mystery OS", "7", "unknown"))
    sec = section(client.get(f"/cve/{LOG4J}").text)
    assert (
        "Mystery OS 7" in sec and "Lifecycle source" not in sec and "supported" not in sec.lower()
    )
    assert EOL_TEXT not in sec


def test_eol_is_derived_from_dates_not_only_the_stored_flag(client: TestClient) -> None:
    seed(client, ("debian", "Debian", "12", "affected"))
    engine: Engine = client.app.state.engine  # type: ignore[attr-defined]
    with engine.begin() as c:  # the stored flag is stale (0) but the security date has passed
        c.execute(
            text(
                "UPDATE lifecycle SET is_eol=0, security_end='2020-01-01' WHERE product='debian' AND release='12'"
            )
        )
    assert EOL_TEXT in client.get(f"/cve/{LOG4J}").text


def test_hostile_platform_text_is_escaped(client: TestClient) -> None:
    seed(client, ("debian", "<script>alert(1)</script>", "<b>1</b>", "affected"))
    html = client.get(f"/cve/{LOG4J}").text
    assert "<script>alert" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_api_unaffected_by_lifecycle_section(client: TestClient) -> None:
    seed(client, ("debian", "Debian", "11", "affected"))
    assert client.get(f"/api/v1/cve/{LOG4J}").status_code == 200


# --- start-up validation and schedule -----------------------------------------------------------
def test_invalid_overrides_file_stops_startup_with_a_clear_error(tmp_path: Path) -> None:
    (tmp_path / "lifecycle-overrides.yaml").write_text("overrides:\n  - {product: p, release: '1'}")
    with (
        pytest.raises(OverridesError, match="source_url"),
        TestClient(create_app(Settings(data_dir=tmp_path))),
    ):
        pass


def test_valid_custom_overrides_file_starts_fine(tmp_path: Path, up: Upstream) -> None:
    (tmp_path / "lifecycle-overrides.yaml").write_text(
        "overrides:\n  - {product: photon, release: '6.0', source_url: https://vendor.example.com/x}"
    )
    for c in make_client(tmp_path, up):
        assert c.get("/healthz").status_code == 200


def test_a_tampered_source_url_is_never_rendered_as_a_link(client: TestClient) -> None:
    """Defence in depth: even if a bad URL reached the database, the page must not link it."""
    seed(client, ("debian", "Debian", "11", "affected"), ("debian", "Debian", "12", "affected"))
    engine: Engine = client.app.state.engine  # type: ignore[attr-defined]
    with engine.begin() as c:
        c.execute(
            text("UPDATE lifecycle SET source_url='javascript:alert(1)' WHERE product='debian'")
        )
    html = client.get(f"/cve/{LOG4J}").text
    assert 'href="javascript:' not in html and html.count("Lifecycle source unavailable") == 2


# --- grouping by family and friendly names (TASK-025) ----------------------------------------------------------
def test_platforms_are_grouped_by_family_in_a_fixed_order(client: TestClient) -> None:
    seed(client, ("photon", "Photon OS", "4.0", "affected"), ("debian", "Debian", "12", "affected"),
         ("windows", "Windows Server", "2022", "affected"))  # fmt: skip
    sec = section(client.get(f"/cve/{LOG4J}?wait=1").text)
    heads = re.findall(r'class="platform-family">\s*<h3>([^<]+)</h3>', sec)
    ordered = [FAMILY_LABELS[f] for f in FAMILY_ORDER]
    assert heads == [h for h in ordered if h in heads]  # fixed order, whatever the seed order
    assert {"Windows", "Debian family", "Photon OS"} <= set(heads)
    assert sec.index("Windows Server 2022") < sec.index("Debian 12") < sec.index("Photon OS 4.0")


def test_family_notes_appear_once_per_family_not_per_row(client: TestClient) -> None:
    seed(client, ("debian", "Debian", "12", "affected"), ("debian", "Debian", "13", "affected"),
         ("debian", "Ubuntu", "24.04", "affected"), ("debian", "Raspberry Pi OS", "12", "affected"),
         ("debian", "Raspberry Pi OS", "13", "affected"), ("photon", "Photon OS", "4.0", "affected"),
         ("photon", "Photon OS", "5.0", "affected"))  # fmt: skip
    sec = section(client.get(f"/cve/{LOG4J}?wait=1").text)
    assert sec.count(APPLIANCE_TEXT) == 2  # one for the Debian family, one for Photon OS
    assert sec.count(RASPBERRY_PI_TEXT) == 1
    debian_group = sec.split("<h3>Debian family</h3>")[1].split("<h3>Photon OS</h3>")[0]
    assert debian_group.count(APPLIANCE_TEXT) == 1 and "Ubuntu 24.04" in debian_group


def test_friendly_name_is_shown_with_the_raw_release_identifier(client: TestClient) -> None:
    seed(client, ("windows", "Windows Server", "2008-r2-sp1", "affected"),
         ("debian", "Debian", "12", "affected"))  # fmt: skip
    sec = section(client.get(f"/cve/{LOG4J}?wait=1").text)
    win = sec.split("Windows Server 2008 R2 SP1")[1].split("</li>")[0]
    assert "Release identifier: 2008-r2-sp1" in win
    assert (
        "Debian 12 (bookworm)" in sec and "Release identifier: 12" not in sec
    )  # already in the name


# --- one clear line per platform (TASK-057) ---------------------------------------------------------
def test_status_is_a_badge_with_words(client: TestClient) -> None:
    seed(
        client,
        ("debian", "Debian", "12", "fixed"),
        ("debian", "Debian", "11", "affected"),
        ("debian", "Debian", "10", "will_not_fix"),
        ("photon", "Photon OS", "5.0", "under_investigation"),
        ("photon", "Photon OS", "4.0", "unknown"),
        ("photon", "Photon OS", "3.0", "not_affected"),
    )
    sec = section(client.get(f"/cve/{LOG4J}?wait=1").text)
    for cls, word in (
        ("tag-ok", "Fixed"),
        ("tag-affected", "Affected"),
        ("tag-degraded", "Will not fix"),
        ("tag-degraded", "Under investigation"),
        ("tag-degraded", "Unknown"),
        ("tag-never", "Not affected"),
    ):
        assert f'<span class="tag {cls}">{word}</span>' in sec, word
    assert "(affected)" not in sec and "(fixed)" not in sec  # no grey bracket any more


def test_rows_are_ordered_by_status_and_not_affected_rows_are_one_compact_line(
    client: TestClient,
) -> None:
    seed(
        client,
        ("debian", "Debian", "10", "not_affected"),
        ("debian", "Debian", "12", "fixed"),
        ("debian", "Debian", "11", "affected"),
    )
    sec = section(client.get(f"/cve/{LOG4J}?wait=1").text)
    order = [sec.index(n) for n in ("Debian 11", "Debian 12", "Debian 10")]
    assert order == sorted(order)  # affected, then fixed, then not affected last
    assert '<li class="na">' in sec and sec.count('<li class="na">') == 1
    na = sec.split('<li class="na">')[1].split("</li>")[0]
    assert "Debian 10" in na and "Not affected" in na and "<h" not in na


def test_families_with_rows_come_before_families_without(client: TestClient) -> None:
    seed(client, ("photon", "Photon OS", "5.0", "affected"))
    sec = section(client.get(f"/cve/{LOG4J}?wait=1").text)
    assert sec.index("<h3>Photon OS</h3>") < sec.index("<h3>Windows</h3>")


def test_the_summary_tiles_say_what_epss_means_and_break_down_the_platforms(
    client: TestClient,
) -> None:
    seed(
        client,
        ("debian", "Debian", "12", "fixed"),
        ("debian", "Debian", "11", "affected"),
        ("debian", "Debian", "10", "not_affected"),
    )
    engine: Engine = client.app.state.engine  # type: ignore[attr-defined]
    with engine.begin() as conn:
        conn.execute(
            text("INSERT OR REPLACE INTO epss_latest VALUES (:c, 0.9951, 0.99, '2026-12-16')"),
            {"c": LOG4J},
        )
    html = client.get(f"/cve/{LOG4J}?wait=1").text
    strip = html.split('<dl class="verdict"')[1].split("</dl>")[0]
    assert "99.51%" in strip and "chance of exploitation in the next 30 days" in strip
    assert '<span class="tag vs-high">High chance</span>' in strip
    assert "3 listed" in strip and "1 affected, 1 fixed, 1 not affected" in strip
    assert "none affected" not in strip


def test_eol_banner_and_neutral_line_are_unchanged_inside_groups(client: TestClient) -> None:
    seed(client, ("windows", "Windows Server", "2008-r2-sp1", "affected"),
         ("windows", "Windows Server", "2008-sp2", "not_affected"))  # fmt: skip
    sec = section(client.get(f"/cve/{LOG4J}?wait=1").text)
    affected = sec.split("Windows Server 2008 R2 SP1")[1].split("</li>")[0]
    neutral = sec.split("Windows Server 2008 SP2")[1].split("</li>")[0]
    assert EOL_TEXT in affected and "End of life." in affected
    assert "this CVE does not affect it" in neutral and EOL_TEXT not in neutral


def test_wait_and_htmx_section_render_the_same_platforms(client: TestClient) -> None:
    seed(client, ("windows", "Windows Server", "2022", "affected"),
         ("debian", "Debian", "12", "affected"), ("photon", "Photon OS", "4.0", "affected"))  # fmt: skip
    full = client.get(f"/cve/{LOG4J}?wait=1").text
    partial = client.get(f"/cve/{LOG4J}/section/platforms").text

    def norm(h: str) -> str:
        return re.sub(r"\s+", " ", h.split('<section id="platforms"')[1].split("</section>")[0])

    assert norm(full) == norm(partial) and "platform-family" in norm(partial)


def test_guidance_without_release_rows_is_not_called_no_entry(client: TestClient) -> None:
    """Red Hat may publish a mitigation for a CVE it lists no releases for: not 'no data'."""
    client.get(f"/cve/{LOG4J}?wait=1")  # caches the CVE and its sources first
    with client.app.state.engine.begin() as c:  # type: ignore[attr-defined]
        c.execute(
            text(
                "INSERT INTO cve_advisory (cve_id, source_id, kind, ordinal, text) "
                "VALUES (:c, 'redhat', 'mitigation', 0, 'Bind the server to localhost.')"
            ),
            {"c": LOG4J},
        )
    sec = section(client.get(f"/cve/{LOG4J}?wait=1").text)
    assert "published guidance for this CVE but records no affected or fixed releases" in sec
    assert "Bind the server to localhost." in sec
    assert "has no entry for this CVE" not in sec


# --- extended-support line in the EOL notice (TASK-049) -----------------------------------------
UBUNTU = ("debian", "Ubuntu", "18.04", "affected")  # EOL since 2023
SLES = ("suse", "SUSE Linux Enterprise Server", "15.4", "affected")  # general support ended 2023
FAR = {("ubuntu", "18.04"): "2099-12-31", ("sles", "15.4"): "2099-06-30"}
UBUNTU_LINE = (
    "Extended security support (Ubuntu Pro (ESM)) available to subscribers until 2099-12-31."
)
SLES_LINE = "Extended security support (SUSE LTSS) available to subscribers until 2099-06-30."


def seed_extended(
    c: TestClient,
    *platforms: tuple[str, str, str, str],
    dates: Mapping[tuple[str, str], str | None],
) -> None:
    """Real Ubuntu, SLES and Debian lifecycle rows, then explicit `extended_end` dates so the tests
    do not depend on today's date, then the platforms."""
    assert c.get(f"/cve/{LOG4J}?wait=1").status_code == 200
    engine: Engine = c.app.state.engine  # type: ignore[attr-defined]
    store = LifecycleStore(engine)
    for slug in ("ubuntu", "sles", "debian"):
        store.upsert(parse_product(json.loads((FIX / f"endoflife/{slug}.json").read_text())))
    with engine.begin() as conn:
        for (product, release), value in dates.items():
            conn.execute(
                text("UPDATE lifecycle SET extended_end=:d WHERE product=:p AND release=:r"),
                {"d": value, "p": product, "r": release},
            )
    ids = [(store.ensure_platform(f, p, r), st) for f, p, r, st in platforms]
    with engine.begin() as conn:
        for pid, status in ids:
            conn.execute(
                text("INSERT INTO affected_platform VALUES (:c,:p,:s)"),
                {"c": LOG4J, "p": pid, "s": status},
            )


def test_eol_notice_adds_the_ubuntu_and_sles_extended_support_line(client: TestClient) -> None:
    seed_extended(client, UBUNTU, SLES, dates=FAR)
    sec = section(client.get(f"/cve/{LOG4J}").text)
    assert EOL_TEXT in sec and UBUNTU_LINE in sec and SLES_LINE in sec
    assert sec.count("Extended security support") == 2


def test_the_line_changes_nothing_else_in_the_notice(client: TestClient) -> None:
    seed_extended(client, UBUNTU, SLES, dates=FAR)
    with_line = section(client.get(f"/cve/{LOG4J}").text)
    with client.app.state.engine.begin() as conn:  # type: ignore[attr-defined]
        conn.execute(text("UPDATE lifecycle SET extended_end = NULL"))
    without = section(client.get(f"/cve/{LOG4J}").text)
    assert "Extended security support" not in without
    stripped = with_line.replace(UBUNTU_LINE + " ", "").replace(SLES_LINE + " ", "")
    assert stripped == without  # verdict, banner text and class, lifecycle link all identical
    assert 'class="notice eol"' in with_line and with_line.count("Lifecycle source") == 2


def test_no_line_for_a_past_date_a_supported_release_or_a_platform_this_cve_does_not_affect(
    client: TestClient,
) -> None:
    seed_extended(
        client,
        UBUNTU,
        ("suse", "SUSE Linux Enterprise Server", "15.4", "not_affected"),
        ("debian", "Ubuntu", "22.04", "affected"),
        dates={**FAR, ("ubuntu", "22.04"): "2099-01-01", ("ubuntu", "18.04"): "2000-01-01"},
    )
    with client.app.state.engine.begin() as conn:  # type: ignore[attr-defined]
        conn.execute(  # a release with a long-future security end date is plainly supported
            text(
                "UPDATE lifecycle SET security_end='2099-01-01', is_eol=0 WHERE product='ubuntu' AND release='22.04'"
            )
        )
    sec = section(client.get(f"/cve/{LOG4J}").text)
    assert "Extended security support" not in sec  # past date, not_affected, and supported
    assert "Security support until 2099-01-01" in sec and "does not affect it" in sec


def test_no_line_for_products_without_a_programme_even_with_a_date(client: TestClient) -> None:
    seed_extended(
        client, ("debian", "Debian", "11", "affected"), dates={("debian", "11"): "2099-01-01"}
    )
    sec = section(client.get(f"/cve/{LOG4J}").text)
    assert EOL_TEXT in sec and "Extended security support" not in sec


def test_the_line_renders_the_same_through_wait_and_the_htmx_section(client: TestClient) -> None:
    seed_extended(client, UBUNTU, dates=FAR)
    for url in (f"/cve/{LOG4J}?wait=1", f"/cve/{LOG4J}/section/platforms"):
        assert UBUNTU_LINE in section(client.get(url).text), url


def test_api_platforms_gain_the_extended_fields_without_changing_the_old_ones(
    client: TestClient,
) -> None:
    seed_extended(client, UBUNTU, dates=FAR)
    [p] = client.get(f"/api/v1/cve/{LOG4J}").json()["platforms"]
    assert p["is_eol"] is True and p["security_end"] == "2023-05-31" and p["status"] == "affected"
    assert p["extended_end"] == "2099-12-31" and p["extended_programme"] == "Ubuntu Pro (ESM)"
