"""TASK-038: the /weekly summary page (stored data only, printable, cached briefly)."""

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from helpers import FIXED_NOW, Clock, Upstream, kev_entry, make_client
from test_web_exploited import RECENT, TODAY, mark_synced, seed_kev, seed_news, story

from secbrief.news.feeds import Feed
from secbrief.news.store import NewsStore, ParsedItem
from secbrief.web import routes_weekly

CSS = (Path(__file__).resolve().parent.parent / "src/secbrief/web/static/app.css").read_text()


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    yield from make_client(tmp_path, Upstream())


@pytest.fixture(autouse=True)
def no_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(routes_weekly, "CACHE_TTL_S", 0)  # tests seed between requests


def day(n: int) -> str:
    return (TODAY + timedelta(days=n)).isoformat()


def seed_week(c: TestClient) -> None:
    seed_kev(
        c,
        kev_entry("CVE-2026-0601", RECENT, vendor="Cisco", product="IOS", due=day(-2), ransom="Known"),
        kev_entry("CVE-2026-0602", RECENT, vendor="Cisco", product="ASA", due=day(3)),
        kev_entry("CVE-2026-0603", day(-3), vendor="Cisco", product="FMC", due=day(20)),
        kev_entry("CVE-2026-0604", day(-5), vendor="Fortinet", product="FortiOS", due=day(-1), ransom="Known"),
        kev_entry("CVE-2026-0605", day(-20), vendor="Old Corp", product="Thing", due=day(-9), ransom="Known"),
    )  # fmt: skip
    mark_synced(c, "kev_sync")


def section(html: str, hid: str) -> str:
    return html.split(f'id="{hid}"')[1].split("</section>")[0]


def test_weekly_counts_cover_only_the_last_seven_days(client: TestClient) -> None:
    seed_week(client)
    html = client.get("/weekly").text
    glance = html.split('aria-label="This week at a glance"')[1].split("</dl>")[0]
    values = re.findall(r"<dt>(.*?)</dt><dd>(\d+)</dd>", glance)
    got = {re.sub(r"<[^>]+>", "", k): int(v) for k, v in values}
    assert got["Added to KEV"] == 4  # the 20-day-old entry is outside the week
    assert got["Known ransomware use"] == 2 and got["Past CISA date"] == 2
    assert got["Due within 7 days"] == 1
    added = section(html, "added-h")
    assert "CVE-2026-0601" in added and "CVE-2026-0604" in added and "CVE-2026-0605" not in added
    assert 'href="/cve/CVE-2026-0601"' in added


def test_weekly_ranks_top_vendors(client: TestClient) -> None:
    seed_week(client)
    vendors = section(client.get("/weekly").text, "vendors-h")
    assert re.findall(r"<th scope=\"row\">(.*?)</th><td>(\d+)</td>", vendors) == [
        ("Cisco", "3"),
        ("Fortinet", "1"),
    ]


def test_weekly_shows_movers_trending_and_acsc_alerts(client: TestClient) -> None:
    seed_news(
        client,
        {"a": [story(1, ("CVE-2026-0701",))], "b": [story(2, ("CVE-2026-0701",))]},
    )
    s: NewsStore = client.app.state.news_store  # type: ignore[attr-defined]
    s.sync_sources(
        [
            Feed(
                "acsc-alerts",
                "ACSC Alerts",
                "https://www.cyber.gov.au/x",
                "AU",
                "Government advisory",
            )
        ]
    )
    now = datetime.now(UTC).replace(microsecond=0)
    s.store_items(
        "acsc-alerts",
        [ParsedItem("x1", "https://www.cyber.gov.au/a/1", "Critical alert one", "", now, None, ())],
        now,
        0.99,
    )
    html = client.get("/weekly").text
    assert "CVE-2026-0701" in section(html, "trending-h") and "In KEV" not in section(
        html, "trending-h"
    )
    alerts = section(html, "alerts-h")
    assert "Critical alert one" in alerts and 'href="/news?source=acsc-alerts"' in alerts
    assert "EPSS data has not been synced yet" in section(html, "movers-h")


def test_weekly_has_honest_empty_states(client: TestClient) -> None:
    html = client.get("/weekly").text
    assert "No entries were added to KEV in the last 7 days." in html
    assert "nothing was added this week" in html and "No ACSC alerts have been fetched yet" in html
    assert "No CVE has been cited by two or more sources" in html
    assert "KEV data may be out of date: it has not been synced yet" in html


def test_weekly_caps_the_list_and_links_to_the_full_window(client: TestClient) -> None:
    bulk = [kev_entry(f"CVE-2026-{n:05d}", RECENT, vendor="Bulk") for n in range(2000, 2030)]
    seed_kev(client, *bulk)
    mark_synced(client, "kev_sync")
    html = client.get("/weekly").text
    assert "Showing the newest 25 of 30" in html
    assert (
        f'href="/exploited?since={(datetime.now(UTC).date() - timedelta(days=6)).isoformat()}"'
        in html
    )
    assert (
        len(re.findall(r'<th scope="row" class="nw"><a href="/cve/', section(html, "added-h")))
        == 25
    )


def test_weekly_is_cached_briefly_and_makes_no_upstream_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(routes_weekly, "CACHE_TTL_S", 300)
    up = Upstream()
    for c in make_client(tmp_path, up):
        seed_week(c)
        first = c.get("/weekly").text
        seed_kev(c, kev_entry("CVE-2026-0699", RECENT, vendor="Late Corp"))
        assert c.get("/weekly").text == first and "CVE-2026-0699" not in first  # served from cache
        monkeypatch.setattr(routes_weekly, "CACHE_TTL_S", 0)
        assert "CVE-2026-0699" in c.get("/weekly").text  # expired: rebuilt
    assert not up.calls


def test_weekly_is_in_the_navigation_and_the_page_is_indexable(client: TestClient) -> None:
    html = client.get("/").text
    assert 'href="/weekly"' in html.split('aria-label="Main"')[1].split("</nav>")[0]
    w = client.get("/weekly")
    assert w.status_code == 200 and "<h1>Weekly <span" in w.text and "Last 7 days" in w.text


def test_print_stylesheet_forces_white_paper_and_hides_the_site_chrome() -> None:
    block = CSS[CSS.index("@media print") :]
    assert "--bg: #fff" in block and "--text: #000" in block and "color-scheme: light" in block
    for hidden in ("header", "footer", "nav", "#theme-toggle", ".skip"):
        assert hidden in block.split("display: none !important")[0]
    assert "break-inside: avoid" in block and "overflow: visible" in block


def test_kev_table_does_not_repeat_a_vendor_that_equals_its_product(client: TestClient) -> None:
    seed_kev(client, kev_entry("CVE-2026-0801", RECENT, vendor="Vite", product="Vite"))
    mark_synced(client, "kev_sync")
    added = section(client.get("/weekly").text, "added-h")
    assert "<td>Vite</td>" in added and "Vite Vite" not in added


# --- week on week (TASK-050) -----------------------------------------------------------------------
def glance(html: str) -> dict[str, tuple[int, str]]:
    block = html.split('aria-label="This week at a glance"')[1].split("</dl>")[0]
    found = re.findall(r"<dt>(.*?)</dt><dd>(\d+)</dd>(?:<dd class=\"delta\">(.*?)</dd>)?", block)
    return {re.sub(r"<[^>]+>", "", k): (int(v), d) for k, v, d in found}


def seed_days(c: TestClient, today: datetime, *offsets: tuple[int, str]) -> None:
    """KEV rows added `n` days before `today`; the second item is the ransomware flag."""
    entries = [
        kev_entry(f"CVE-2026-{2000 + i}", (today - timedelta(days=n)).date().isoformat(),
                  vendor="V", ransom=r)
        for i, (n, r) in enumerate(offsets)
    ]  # fmt: skip
    seed_kev(c, *entries)
    mark_synced(c, "kev_sync")


def test_weekly_windows_are_exactly_seven_dates_each(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: Clock
) -> None:
    monkeypatch.setattr(routes_weekly, "_now", clock)
    for c in make_client(tmp_path, Upstream()):
        # day 0 and 6 are this week; 7 and 13 the week before; 14 is in neither
        seed_days(
            c, FIXED_NOW, (0, "Known"), (6, ""), (7, "Known"), (7, ""), (13, ""), (14, "Known")
        )
        html = c.get("/weekly").text
        tiles = glance(html)
        assert tiles["Added to KEV"] == (2, "3 the week before")
        assert tiles["Known ransomware use"] == (1, "1 the week before")
        assert (
            "Past CISA date" in tiles and tiles["Past CISA date"][1] == ""
        )  # no comparison on due counts
        assert "2026-12-06 to 2026-12-12" in html


def test_weekly_windows_follow_the_display_time_zone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: Clock
) -> None:
    clock.advance(hours=14, minutes=30)  # 14:30 UTC on the 12th is 01:30 on the 13th in Sydney
    monkeypatch.setattr(routes_weekly, "_now", clock)
    for c in make_client(tmp_path, Upstream(), display_tz="Australia/Sydney"):
        seed_days(c, FIXED_NOW, (0, ""), (6, ""), (7, ""))  # dates the 12th, 6th, 5th
        html = c.get("/weekly").text
        assert "2026-12-07 to 2026-12-13" in html  # Sydney's today is the 13th
        # Sydney's week is the 7th to the 13th: the 12th is in, the 6th and 5th are the week before
        assert glance(html)["Added to KEV"] == (1, "2 the week before")


def test_weekly_says_so_when_there_is_no_previous_week_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: Clock
) -> None:
    monkeypatch.setattr(routes_weekly, "_now", clock)
    for c in make_client(tmp_path, Upstream()):
        assert glance(c.get("/weekly").text)["Added to KEV"] == (
            0,
            "No KEV data for the previous week",
        )
        mark_synced(c, "kev_sync")  # synced, nothing in either week
        tiles = glance(c.get("/weekly").text)
        assert tiles["Added to KEV"] == (0, "0 the week before")
        assert tiles["Known ransomware use"] == (0, "0 the week before")
