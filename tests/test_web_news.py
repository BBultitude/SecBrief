"""TASK-015: /news, /api/v1/news and the dashboard headlines."""

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from html import unescape
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient
from helpers import Upstream, make_client
from sqlalchemy import Engine, text

from secbrief.news.feeds import Feed
from secbrief.news.store import NewsStore, ParsedItem
from secbrief.news.text import fts_query

NOW = datetime.now(UTC).replace(microsecond=0)
FEEDS = [
    Feed("itn", "iTnews Security", "https://www.itnews.com.au/x", "AU", "News"),
    Feed("acsc", "ACSC Alerts", "https://www.cyber.gov.au/x", "AU", "Government advisory"),
    Feed("krebs", "Krebs on Security", "https://krebsonsecurity.com/x", "Global", "News"),
    Feed("le", "Let's Encrypt", "https://letsencrypt.org/x", "Global", "PKI/Certificates"),
]


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    yield from make_client(tmp_path, Upstream())


def store(c: TestClient) -> NewsStore:
    s: NewsStore = c.app.state.news_store  # type: ignore[attr-defined]
    return s


def post(
    n: int,
    *,
    title: str | None = None,
    desc: str = "",
    age_h: float = 0,
    cves: tuple[str, ...] = (),
    updated: datetime | None = None,
    url: str | None = None,
) -> ParsedItem:
    return ParsedItem(
        guid=f"g{n}",
        url=url or f"https://news.example.com/a/{n}",
        title=title or f"Story number {n}",
        description=desc,
        published=NOW - timedelta(hours=age_h),
        updated=updated,
        cves=cves,
    )


def seed(c: TestClient, by_source: dict[str, list[ParsedItem]], sim: float = 0.6) -> None:
    s = store(c)
    s.sync_sources(FEEDS)
    for sid, items in by_source.items():
        s.store_items(sid, items, NOW, sim)


def titles(html: str) -> list[str]:
    return [unescape(t) for t in re.findall(r'<h3><a href="[^"]*"[^>]*>(.*?)</a></h3>', html)]


def api(c: TestClient, **params: Any) -> dict[str, Any]:
    r = c.get("/api/v1/news", params=params)
    assert r.status_code == 200, r.text
    body: dict[str, Any] = r.json()
    return body


# --- empty and basic ------------------------------------------------------------------------------
def test_empty_state_says_news_has_not_been_fetched(client: TestClient) -> None:
    html = client.get("/news").text
    assert "No news has been fetched yet" in html and "it has not been fetched yet" in html
    body = api(client)
    assert (body["total"], body["items"], body["stale"], body["synced_at"]) == (0, [], True, None)
    assert body["pages"] == 1


def test_news_page_lists_newest_first_with_source_links_and_details(client: TestClient) -> None:
    seed(client, {
        "itn": [post(1, title="Older story", desc="Plain description one.", age_h=5)],
        "krebs": [post(2, title="Newest story", desc="Second description.", age_h=1,
                       cves=("CVE-2024-3400", "CVE-2021-44228"))],
    })  # fmt: skip
    html = client.get("/news").text
    assert titles(html) == ["Newest story", "Older story"]
    assert (
        'href="https://news.example.com/a/2"' in html
        and 'rel="noopener noreferrer nofollow"' in html
    )
    assert "Krebs on Security · Global · News" in html and "Plain description one." in html
    assert '<a href="/cve/CVE-2024-3400">CVE-2024-3400</a>' in html and "CVE-2021-44228" in html
    assert "2 stories" in html and "<form" in html and 'method="get"' in html
    assert 'href="/news"' in html  # nav link
    assert "News may be out of date" in html  # no poll has run in this test


def test_updated_tag_is_text_not_colour(client: TestClient) -> None:
    seed(client, {"itn": [post(1, title="Changing story")]})
    s = store(client)
    s.store_items("itn", [post(1, title="Changing story (revised)")], NOW + timedelta(hours=1), 0.6)
    html = client.get("/news").text
    assert 'class="tag">Updated ' in html and "Changing story (revised)" in html
    [item] = api(client)["items"]
    assert item["updated"] is True and item["updated_at"]
    seed_plain = api(client)["items"][0]
    assert seed_plain["title"] == "Changing story (revised)"


# --- filters -------------------------------------------------------------------------------------------
@pytest.fixture
def mixed(client: TestClient) -> TestClient:
    seed(client, {
        "itn": [post(1, title="Ransomware hits Australian hospital", desc="Patients diverted.", age_h=1)],
        "acsc": [post(2, title="Critical Exchange vulnerability", desc="Patch CVE-2026-1.", age_h=2)],
        "krebs": [post(3, title="Breach at payment processor", desc="Cards exposed.", age_h=3)],
        "le": [post(4, title="Certificate lifetimes will shorten", desc="Ransomware not involved.", age_h=4)],
    })  # fmt: skip
    return client


@pytest.mark.parametrize(
    ("params", "want"),
    [
        ({"region": "AU"}, ["Ransomware hits Australian hospital", "Critical Exchange vulnerability"]),
        ({"region": "Global"}, ["Breach at payment processor", "Certificate lifetimes will shorten"]),
        ({"category": "PKI/Certificates"}, ["Certificate lifetimes will shorten"]),
        ({"source": "krebs"}, ["Breach at payment processor"]),
        ({"q": "ransomware"}, ["Ransomware hits Australian hospital", "Certificate lifetimes will shorten"]),
        ({"q": "RANSOMWARE hospital"}, ["Ransomware hits Australian hospital"]),  # words are ANDed
        ({"region": "Global", "q": "ransomware"}, ["Certificate lifetimes will shorten"]),
        ({"region": "AU", "category": "News"}, ["Ransomware hits Australian hospital"]),
        ({"region": "AU", "source": "krebs"}, []),
        ({"q": "nothingmatchesthis"}, []),
        ({"region": "", "category": "", "source": "", "q": ""}, None),  # empty = unfiltered
    ],
)  # fmt: skip
def test_filters_combine(mixed: TestClient, params: dict[str, str], want: list[str] | None) -> None:
    got = [i["title"] for i in api(mixed, **params)["items"]]
    if want is None:
        assert len(got) == 4
    else:
        assert got == want
    assert titles(mixed.get("/news", params=params).text) == got


def test_filter_controls_reflect_the_chosen_values(mixed: TestClient) -> None:
    html = mixed.get("/news", params={"region": "AU", "q": "exchange", "source": "acsc"}).text
    assert 'value="exchange"' in html and '<option value="AU" selected>' in html
    assert '<option value="acsc" selected>' in html and "Clear filters" in html
    assert "iTnews Security" in html and "Government advisory" in html  # options come from the data


@pytest.mark.parametrize(
    "params",
    [
        {"region": "EU"}, {"category": "Nope"}, {"source": "nope"}, {"source": "' OR 1=1 --"},
        {"q": "x" * 201}, {"page": "0"}, {"page": "-3"}, {"page": "abc"}, {"page": "99999"},
    ],
)  # fmt: skip
def test_invalid_filters_are_rejected_with_400(mixed: TestClient, params: dict[str, str]) -> None:
    assert mixed.get("/news", params=params).status_code == 400
    r = mixed.get("/api/v1/news", params=params)
    assert r.status_code == 400 and r.json()["error"] == "invalid_request"


@pytest.mark.parametrize(
    "q",
    ['"', "'", "ransomware OR hospital", "NEAR(a b)", "title:ransomware", "ran*", "(", "a AND NOT b",
     "' OR 1=1 --", "\\", "ｒａｎｓｏｍｗａｒｅ", "\x00", "-ransomware", "^a", "{a}"],
)  # fmt: skip
def test_search_syntax_cannot_break_or_alter_the_query(mixed: TestClient, q: str) -> None:
    r = mixed.get("/news", params={"q": q})
    assert r.status_code == 200 and "Traceback" not in r.text
    assert api(mixed, q=q)["total"] <= 4


def test_text_without_searchable_words_matches_nothing(mixed: TestClient) -> None:
    body = api(mixed, q="!!! ???")
    assert body["total"] == 0 and "No stories match" in mixed.get("/news", params={"q": "!!!"}).text


def test_fts_query_builder_quotes_every_word() -> None:
    assert fts_query("Ransomware OR NEAR(x) *") == '"ransomware" "or" "near" "x"'
    assert fts_query("CVE-2024-3400") == '"cve" "2024" "3400"'
    assert fts_query("!!!") is None and fts_query("") is None
    assert fts_query('a" OR "b').count('"') == 6 and len(fts_query("w " * 50).split()) == 10  # type: ignore[union-attr]


# --- grouping, pagination -----------------------------------------------------------------------------
def test_a_group_is_one_story_with_the_rest_listed_beneath(client: TestClient) -> None:
    seed(client, {
        "krebs": [post(1, title="Zero-day exploited in Foo gateway", age_h=6)],
        "itn": [post(2, title="Foo gateway zero-day exploited", age_h=2)],
        "acsc": [post(3, title="Foo gateway zero-day exploited now", age_h=1), post(4, title="Unrelated", age_h=9)],
    })  # fmt: skip
    html = client.get("/news").text
    assert titles(html).count("Zero-day exploited in Foo gateway") == 1  # the primary, once
    assert "Foo gateway zero-day exploited" not in titles(html)  # members are not separate rows
    assert "Also covered by:" in html and "iTnews Security: " in html and "ACSC Alerts: " in html
    assert "2 stories" in html  # the group and the unrelated item
    story = next(i for i in api(client)["items"] if i["title"].startswith("Zero-day"))
    assert {o["source"] for o in story["also_covered_by"]} == {"iTnews Security", "ACSC Alerts"}


def test_filtering_shows_the_earliest_matching_member_as_the_story(client: TestClient) -> None:
    seed(client, {
        "krebs": [post(1, title="Zero-day exploited in Foo gateway", age_h=6)],
        "itn": [post(2, title="Foo gateway zero-day exploited", age_h=2)],
    })  # fmt: skip
    [it] = api(client, source="itn")["items"]
    assert it["title"] == "Foo gateway zero-day exploited" and it["source"]["id"] == "itn"
    assert [o["source"] for o in it["also_covered_by"]] == ["Krebs on Security"]
    assert api(client, source="itn")["total"] == 1 and api(client)["total"] == 1


def test_pagination_is_stable_and_complete(client: TestClient) -> None:
    items = [post(n, title=f"Item {n:03d}", age_h=n // 3) for n in range(45)]  # ties in time
    seed(client, {"itn": items})
    seen: list[str] = []
    for p in (1, 2, 3):
        body = api(client, page=p)
        assert (body["total"], body["pages"], body["per_page"], body["page"]) == (45, 3, 20, p)
        seen += [i["title"] for i in body["items"]]
    assert len(seen) == 45 and len(set(seen)) == 45  # no gaps, no overlaps
    assert seen == [i["title"] for i in api(client, page=1)["items"]] + seen[20:]
    assert api(client, page=4)["items"] == []
    html = client.get("/news", params={"page": 2, "region": "AU"}).text
    assert 'rel="prev"' in html and 'rel="next"' in html and "region=AU" in html
    assert "page 2 of 3" in html
    last = client.get("/news", params={"page": 3}).text
    assert 'rel="next"' not in last and 'rel="prev"' in last
    beyond = client.get("/news", params={"page": 9})
    assert beyond.status_code == 200 and "no stories on this page" in beyond.text


# --- safety ---------------------------------------------------------------------------------------------
def test_story_text_is_escaped_and_unsafe_links_are_not_rendered(client: TestClient) -> None:
    seed(
        client,
        {
            "itn": [
                post(
                    1,
                    title="<script>alert(1)</script> & <b>bold</b>",
                    desc="<img src=x onerror=alert(2)>",
                )
            ]
        },
    )
    html = client.get("/news").text
    assert "<script>alert" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x" not in html and "&lt;img src=x onerror=alert(2)&gt;" in html
    engine: Engine = client.app.state.engine  # type: ignore[attr-defined]
    with engine.begin() as c:  # a tampered database value must still not become a link
        c.execute(text("UPDATE news_item SET canonical_url='javascript:alert(3)'"))
    html = client.get("/news").text
    assert "javascript:" not in html and "alert(1)" in unescape(html)


# --- dashboard ----------------------------------------------------------------------------------------------
def test_dashboard_shows_eight_headlines_and_holds_four_more_for_the_balancer(
    client: TestClient,
) -> None:
    html = client.get("/").text
    assert "Latest security news" in html and "No news has been fetched yet" in html
    seed(client, {"itn": [post(n, title=f"Headline {n}", age_h=n) for n in range(15)]})
    html = client.get("/").text
    articles = re.findall(
        r'<article class="news-item compact"( hidden)?>\s*<h3><a [^>]*>(Headline \d+)</a>', html
    )
    assert [t for _, t in articles] == [f"Headline {n}" for n in range(12)]  # 12 sent, never 15
    # without JavaScript only the first 8 show; /static/balance.js reveals the rest when they fit
    assert [bool(h) for h, _ in articles] == [False] * 8 + [True] * 4
    assert '<script src="/static/balance.js" defer></script>' in html
    assert 'href="/news"' in html and 'action="/search"' in html


TODAY_TAG = '<span class="tag">Today</span>'


def local_midnight_utc(tz: str) -> datetime:
    zone = ZoneInfo(tz)
    return datetime.now(zone).replace(hour=0, minute=0, second=0, microsecond=0).astimezone(UTC)


def test_today_tag_only_on_articles_published_today(client: TestClient) -> None:
    seed(client, {"itn": [post(1, title="Fresh", age_h=0), post(2, title="Old", age_h=72)]})
    for path in ("/", "/news"):  # compact (dashboard) and full layouts
        html = client.get(path).text
        assert html.count(TODAY_TAG) == 1, path
        assert re.search(r"Fresh.*?" + TODAY_TAG, html, re.S) and html.index("Old") > html.index(
            TODAY_TAG
        )


def test_today_follows_the_display_timezone(tmp_path: Path) -> None:
    tz = "Australia/Sydney"
    start = local_midnight_utc(tz)
    for c in make_client(tmp_path, Upstream(), display_tz=tz):
        # one minute after local midnight is today; one minute before is yesterday
        items = [
            ParsedItem(f"g{n}", f"https://news.example.com/a/{n}", f"Story {n}", "", when, None, ())
            for n, when in ((1, start + timedelta(minutes=1)), (2, start - timedelta(minutes=1)))
        ]
        seed(c, {"itn": items})
        html = c.get("/").text
        assert html.count(TODAY_TAG) == 1
        assert html.index("Story 1") < html.index(TODAY_TAG) < html.index("Story 2")


# --- API shape ----------------------------------------------------------------------------------------------
def test_api_payload_shape_and_filter_echo(client: TestClient) -> None:
    seed(client, {"acsc": [post(1, title="Alert", desc="d", cves=("CVE-2026-1111",))]})
    body = api(client, region="AU", q="alert")
    assert body["filters"] == {"region": "AU", "category": None, "source": None, "q": "alert"}
    [it] = body["items"]
    assert set(it) == {"id", "title", "description", "url", "source", "region", "category",
                       "published_at", "updated", "updated_at", "cves", "also_covered_by"}  # fmt: skip
    assert it["source"] == {"id": "acsc", "name": "ACSC Alerts"} and it["cves"] == ["CVE-2026-1111"]
    assert it["updated"] is False and it["updated_at"] is None
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", it["published_at"])
