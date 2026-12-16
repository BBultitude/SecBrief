"""TASK-014: news ingester (feeds file, text helpers, identity, updates, grouping, health)."""

import asyncio
from collections.abc import AsyncIterator, Callable
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from xml.sax.saxutils import escape

import httpx
import pytest
from helpers import FIX, FIXED_NOW
from sqlalchemy import Engine, text

from secbrief.config import Settings
from secbrief.connectors.errors import UpstreamError
from secbrief.news import ingester as ingester_mod
from secbrief.news.feeds import DEFAULT_FEEDS, Feed, FeedsError, feeds_path, load_feeds
from secbrief.news.ingester import NewsIngester, build_client, parse_feed
from secbrief.news.store import NewsStore
from secbrief.news.text import (
    canonical_url,
    cve_ids,
    jaccard,
    plain_text,
    title_tokens,
    truncate,
)
from secbrief.storage.db import open_db

NOW = FIXED_NOW.replace(hour=6)


def iso(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


# --- text helpers ------------------------------------------------------------------------------
def test_plain_text_strips_all_html_and_decodes_entities() -> None:
    raw = (
        "<p>Hi &amp; <b>bye</b></p><script>alert(1)</script><style>x{}</style> &lt;x&gt;<!-- c -->"
    )
    assert plain_text(raw) == "Hi & bye <x>"
    assert plain_text(None) == "" and plain_text("  a \n\t b  ") == "a b"


def test_truncate_cuts_at_a_word_boundary_within_the_limit() -> None:
    long = "alpha beta gamma " * 40
    out = truncate(long, 300)
    assert len(out) <= 300 and out.endswith("…") and not out[:-1].endswith(("alp", "alph", "bet"))
    assert truncate("short text") == "short text"
    assert len(truncate("x" * 1000, 300)) == 300  # one unbroken word is cut hard, still <= 300


@pytest.mark.parametrize(
    ("raw", "want"),
    [
        ("HTTPS://Www.ITnews.com.au/news/x?utm_source=feed&id=3&utm_campaign=a#frag",
         "https://www.itnews.com.au/news/x?id=3"),
        ("https://example.com", "https://example.com/"),
        ("https://example.com/a?fbclid=1&gclid=2", "https://example.com/a"),
        ("http://example.com:8080/a", "http://example.com:8080/a"),
        ("javascript:alert(1)", None),
        ("data:text/html,<b>x</b>", None),
        ("ftp://example.com/x", None),
        ("https://user:pw@example.com/", None),
        ("", None),
        (None, None),
    ],
)  # fmt: skip
def test_canonical_url(raw: str | None, want: str | None) -> None:
    assert canonical_url(raw) == want


def test_cve_extraction_and_similarity() -> None:
    assert cve_ids("see cve-2024-3400", "and CVE-2024-3400, CVE-2021-44228") == [
        "CVE-2024-3400", "CVE-2021-44228",
    ]  # fmt: skip
    assert cve_ids("CVE-2024-1", "xCVE-2024-12345") == []  # too short / not a word boundary
    a, b = (
        title_tokens("Critical flaw in Foo exploited"),
        title_tokens("Foo critical flaw exploited"),
    )
    assert jaccard(a, b) == 1.0 and jaccard(a, title_tokens("Something else entirely")) < 0.2
    assert jaccard(frozenset(), a) == 0.0


# --- feeds file ---------------------------------------------------------------------------------
def test_shipped_feed_list_is_valid_and_matches_the_p02_outcome() -> None:
    feeds = load_feeds(DEFAULT_FEEDS)
    enabled = [f for f in feeds if f.enabled]
    assert len(feeds) == 16 and len(enabled) == 16  # TASK-026: both retired seeds replaced
    assert {"msrc-update-guide", "csoonline"} <= {f.id for f in enabled}
    assert not {"msrc-blog", "cso-australia"} & {f.id for f in feeds}
    assert all(f.url.startswith("https://") for f in feeds)
    assert {"AU", "Global"} == {f.region for f in feeds}
    assert {"PKI/Certificates"} <= {f.category for f in feeds}


GOOD = (
    "feeds:\n  - {id: a-1, name: A, url: 'https://a.example.com/rss', region: AU, category: News}\n"
)


def write(tmp: Path, body: str) -> Path:
    p = tmp / "feeds.yaml"
    p.write_text(body)
    return p


def test_valid_feed_loads_with_defaults(tmp_path: Path) -> None:
    [f] = load_feeds(write(tmp_path, GOOD))
    assert (f.id, f.enabled, f.host, f.region) == ("a-1", True, "a.example.com", "AU")
    assert load_feeds(None) == [] and load_feeds(tmp_path / "absent.yaml") == []
    assert load_feeds(write(tmp_path, "")) == [] and load_feeds(write(tmp_path, "feeds:")) == []


@pytest.mark.parametrize(
    ("body", "fragment"),
    [
        ("feeds:\n  - {id: a, name: A, url: 'http://x.example.com', region: AU, category: N}", "https URL"),
        ("feeds:\n  - {id: a, name: A, url: 'https://x.example.com', region: NZ, category: N}", "region"),
        ("feeds:\n  - {id: A_1, name: A, url: 'https://x.example.com', region: AU, category: N}", "'id'"),
        ("feeds:\n  - {id: a, url: 'https://x.example.com', region: AU, category: N}", "'name'"),
        ("feeds:\n  - {id: a, name: A, url: 'https://x.example.com', region: AU}", "'category'"),
        ("feeds:\n  - {id: a, name: A, url: 'https://x.example.com', region: AU, category: N, enabled: yes please}", "enabled"),
        ("feeds:\n  - {id: a, name: A, url: 'https://x.example.com', region: AU, category: N, tags: x}", "unknown key"),
        ("feeds:\n  - {id: a, name: A, url: 'https://u:p@x.example.com', region: AU, category: N}", "https URL"),
        ("feeds:\n  - just a string", "must be a mapping"),
        ("feeds: not-a-list", "'feeds' list"),
        ("- a\n- b", "'feeds' list"),
        ("feeds: [unclosed", "YAML"),
    ],
)  # fmt: skip
def test_invalid_feeds_files_are_rejected(tmp_path: Path, body: str, fragment: str) -> None:
    with pytest.raises(FeedsError, match="feeds.yaml") as ei:
        load_feeds(write(tmp_path, body))
    assert fragment in str(ei.value)


def test_all_problems_are_listed_and_duplicates_rejected(tmp_path: Path) -> None:
    body = GOOD + "  - {id: a-1, name: B, url: 'http://b.example.com', region: XX, category: N}\n"
    with pytest.raises(FeedsError) as ei:
        load_feeds(write(tmp_path, body))
    msg = str(ei.value)
    assert "duplicate id" in msg and "https URL" in msg and "region" in msg


def test_data_dir_file_replaces_the_shipped_default(tmp_path: Path) -> None:
    assert feeds_path(tmp_path) == DEFAULT_FEEDS
    custom = write(tmp_path, GOOD)
    assert feeds_path(tmp_path) == custom


def test_invalid_data_feeds_file_stops_start_up(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    from secbrief.web.app import create_app

    write(tmp_path, "feeds:\n  - {id: a}")
    with pytest.raises(FeedsError), TestClient(create_app(Settings(data_dir=tmp_path))):
        pass


def test_settings_defaults_and_validation() -> None:
    s = Settings.from_env({})
    assert (s.news_retention_days, s.news_poll_minutes, s.news_group_similarity) == (360, 30, 0.6)
    s = Settings.from_env(
        {"SECBRIEF_NEWS_POLL_MINUTES": "5", "SECBRIEF_NEWS_GROUP_SIMILARITY": "0.8"}
    )
    assert (s.news_poll_minutes, s.news_group_similarity) == (5, 0.8)
    for bad in ({"SECBRIEF_NEWS_RETENTION_DAYS": "0"}, {"SECBRIEF_NEWS_GROUP_SIMILARITY": "1.5"},
                {"SECBRIEF_NEWS_POLL_MINUTES": "x"}):  # fmt: skip
        with pytest.raises(ValueError):
            Settings.from_env(bad)


# --- parsing real feeds --------------------------------------------------------------------------
def fx(name: str) -> bytes:
    return (FIX / f"news/{name}").read_bytes()


def test_real_rss_feed_parses_to_plain_text_items() -> None:
    items = parse_feed(fx("acsc-alerts.xml"), NOW)
    assert len(items) == 5 and all(i.url.startswith("https://") for i in items)
    assert all(len(i.description) <= 300 and "<" not in i.title for i in items)
    assert items[0].guid and items[0].published <= NOW


def test_real_atom_feed_parses_and_long_html_content_is_truncated() -> None:
    items = parse_feed(fx("google-atom.xml"), NOW)
    assert len(items) == 5 and all(i.guid and i.guid.startswith("tag:blogger.com") for i in items)
    assert all(len(i.description) <= 300 and "<" not in i.description for i in items)


def test_feed_without_guids_and_with_tracking_params() -> None:
    cso = parse_feed(fx("cso-noguid.xml"), NOW)
    assert len(cso) == 5 and all(i.guid is None for i in cso)  # identity falls back to the URL
    itn = parse_feed(fx("itnews.xml"), NOW)
    assert itn and not any("utm_" in i.url for i in itn)


def test_msrc_update_guide_feed_parses_one_cve_per_item() -> None:
    items = parse_feed(fx("msrc-update-guide.xml"), NOW)
    assert len(items) == 8 and all(i.guid and i.guid.startswith("CVE-") for i in items)
    assert all(cve_ids(i.title) for i in items)


@pytest.mark.parametrize("body", [b"<html><body>Not a feed</body></html>", b"", b"{}", b"<rss"])
def test_non_feeds_are_rejected(body: bytes) -> None:
    with pytest.raises(ValueError, match="not a valid feed"):
        parse_feed(body, NOW)


# --- ingestion ---------------------------------------------------------------------------------------
def rss(*items: dict[str, str]) -> bytes:
    def one(i: dict[str, str]) -> str:
        parts = [f"<title>{escape(i['title'])}</title>", f"<link>{escape(i['link'])}</link>"]
        if "guid" in i:
            parts.append(f"<guid>{escape(i['guid'])}</guid>")
        if "date" in i:
            parts.append(f"<pubDate>{i['date']}</pubDate>")
        if "upd" in i:
            parts.append(f"<atom:updated>{i['upd']}</atom:updated>")
        parts.append(f"<description>{escape(i.get('desc', ''))}</description>")
        return "<item>" + "".join(parts) + "</item>"

    return (
        '<?xml version="1.0"?><rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">'
        f"<channel><title>t</title>{''.join(one(i) for i in items)}</channel></rss>"
    ).encode()


def item(n: int, **kw: str) -> dict[str, str]:
    base = {"title": f"Item {n}", "link": f"https://news.example.com/{n}", "guid": f"g{n}",
            "date": "Fri, 11 Dec 2026 10:00:00 +0000", "desc": f"Description {n}"}  # fmt: skip
    return {**base, **kw}


class Hosts:
    """Mock feed servers: url -> body (or a callable), with ETag support and a request log."""

    def __init__(self) -> None:
        self.bodies: dict[str, bytes | Callable[[httpx.Request], httpx.Response]] = {}
        self.etags: dict[str, str] = {}
        self.requests: list[httpx.Request] = []

    async def __call__(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        url = str(req.url)
        body = self.bodies.get(url)
        if body is None:
            return httpx.Response(404)
        if callable(body):
            return body(req)
        etag = self.etags.get(url)
        if etag and req.headers.get("if-none-match") == etag:
            return httpx.Response(304)
        return httpx.Response(200, content=body, headers={"etag": etag} if etag else {})


def feed(fid: str, host: str = "a.example.com", **kw: Any) -> Feed:
    return Feed(fid, fid.upper(), f"https://{host}/{fid}.xml", "Global", "News", **kw)


class Rig:
    def __init__(self, engine: Engine, feeds: list[Feed], hosts: Hosts, sim: float = 0.6) -> None:
        self.engine, self.hosts, self.now = engine, hosts, NOW
        self.store = NewsStore(engine)
        self.ing = NewsIngester(
            self.store,
            build_client(feeds, httpx.MockTransport(hosts)),
            feeds,
            sim,
            now=lambda: self.now,
        )

    def q(self, sql: str, **p: Any) -> list[Any]:
        with self.engine.connect() as c:
            return list(c.execute(text(sql), p).all())


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


def rig(engine: Engine, *fids: str, sim: float = 0.6) -> Rig:
    hosts = Hosts()
    feeds = [feed(f, host=f"{f}.example.com") for f in fids]
    return Rig(engine, feeds, hosts, sim)


def serve(r: Rig, fid: str, *items: dict[str, str]) -> None:
    r.hosts.bodies[f"https://{fid}.example.com/{fid}.xml"] = rss(*items)


async def test_repolling_an_unchanged_feed_creates_nothing(engine: Engine) -> None:
    r = rig(engine, "a")
    serve(r, "a", item(1), item(2))
    assert await r.ing.poll() == 2
    ids = r.q("SELECT item_id, first_seen_at FROM news_item ORDER BY item_id")
    r.now += timedelta(minutes=30)
    assert await r.ing.poll() == 0  # server ignores validators: identical body, nothing changes
    assert r.q("SELECT item_id, first_seen_at FROM news_item ORDER BY item_id") == ids
    assert r.q("SELECT count(*) FROM news_item WHERE is_updated = 1") == [(0,)]


async def test_conditional_requests_use_the_stored_validators(engine: Engine) -> None:
    r = rig(engine, "a")
    serve(r, "a", item(1))
    r.hosts.etags["https://a.example.com/a.xml"] = '"v1"'
    await r.ing.poll()
    assert "if-none-match" not in r.hosts.requests[0].headers
    assert await r.ing.poll() == 0
    assert r.hosts.requests[1].headers["if-none-match"] == '"v1"'
    [(fails, err)] = r.q("SELECT consecutive_failures, last_error FROM news_source")
    assert (fails, err) == (0, None)  # a 304 is a success
    assert r.q("SELECT etag FROM news_source") == [('"v1"',)]  # and keeps the validators


async def test_changed_article_updates_in_place_with_updated_flag(engine: Engine) -> None:
    r = rig(engine, "a")
    serve(r, "a", item(1))
    await r.ing.poll()
    [(published,)] = r.q("SELECT published_at FROM news_item")
    r.now += timedelta(hours=1)
    serve(
        r,
        "a",
        item(1, title="Item 1 (revised)", desc="New text", date="Fri, 11 Dec 2026 11:30:00 +0000"),
    )
    assert await r.ing.poll() == 1
    [row] = r.q("SELECT title, description, published_at, is_updated, updated_at FROM news_item")
    assert row[0] == "Item 1 (revised)" and row[1] == "New text"
    assert row[2] == published  # the original published date is kept
    assert row[3] == 1 and row[4] == iso(NOW + timedelta(hours=1))
    assert r.q("SELECT count(*) FROM news_item") == [(1,)]
    assert await r.ing.poll() == 0  # unchanged again: no further update


async def test_a_later_feed_updated_timestamp_marks_an_update(engine: Engine) -> None:
    r = rig(engine, "a")
    serve(r, "a", item(1, upd="2026-12-11T10:00:00Z"))
    await r.ing.poll()
    assert r.q("SELECT is_updated FROM news_item") == [(0,)]
    serve(r, "a", item(1, upd="2026-12-11T12:00:00Z"))  # same text, feed says it was touched
    assert await r.ing.poll() == 1
    assert r.q("SELECT is_updated, updated_at FROM news_item") == [(1, "2026-12-11T12:00:00Z")]


async def test_items_without_guid_dedupe_on_canonical_url(engine: Engine) -> None:
    r = rig(engine, "a")
    no_guid = {k: v for k, v in item(1).items() if k != "guid"}
    serve(r, "a", {**no_guid, "link": "https://news.example.com/1?utm_source=feed"})
    await r.ing.poll()
    serve(r, "a", {**no_guid, "link": "HTTPS://NEWS.example.com/1?utm_campaign=other"})
    assert await r.ing.poll() == 0
    assert r.q("SELECT guid, canonical_url FROM news_item") == [
        (None, "https://news.example.com/1")
    ]


async def test_same_article_in_two_feeds_is_kept_per_source(engine: Engine) -> None:
    r = rig(engine, "a", "b")
    serve(r, "a", item(1))
    serve(r, "b", item(1))  # same guid and URL, different source
    await r.ing.poll()
    assert r.q("SELECT count(*) FROM news_item") == [(2,)]


async def test_unsafe_links_future_dates_and_hostile_text(engine: Engine) -> None:
    r = rig(engine, "a")
    serve(
        r, "a",
        item(1, link="javascript:alert(1)"),
        item(2, title="<img src=x onerror=alert(1)>Hello <b>World</b>", desc="<script>alert(2)</script>safe &amp; sound"),
        item(3, date="Fri, 11 Dec 2030 10:00:00 +0000"),
    )  # fmt: skip
    await r.ing.poll()
    rows = {row[0]: row for row in r.q("SELECT title, description, published_at FROM news_item")}
    assert len(rows) == 2  # the javascript: item is dropped
    assert rows["Hello World"][1] == "safe & sound"
    assert max(r[2] for r in rows.values()) <= iso(NOW)  # future date clamped to now


async def test_cve_ids_are_extracted_and_replaced_on_update(engine: Engine) -> None:
    r = rig(engine, "a")
    serve(r, "a", item(1, title="Attackers hit CVE-2024-3400", desc="Also cve-2021-44228."))
    await r.ing.poll()
    assert sorted(x[0] for x in r.q("SELECT cve_id FROM news_item_cve")) == [
        "CVE-2021-44228", "CVE-2024-3400",
    ]  # fmt: skip
    serve(r, "a", item(1, title="Attackers hit CVE-2024-3400", desc="Only this one now."))
    await r.ing.poll()
    assert r.q("SELECT cve_id FROM news_item_cve") == [("CVE-2024-3400",)]


async def test_full_text_index_follows_inserts_and_updates(engine: Engine) -> None:
    r = rig(engine, "a")
    serve(r, "a", item(1, title="Ransomware gang hits hospital"))
    await r.ing.poll()
    assert r.q("SELECT rowid FROM news_fts WHERE news_fts MATCH 'ransomware'") != []
    serve(r, "a", item(1, title="Phishing kit sold online"))
    await r.ing.poll()
    assert r.q("SELECT rowid FROM news_fts WHERE news_fts MATCH 'ransomware'") == []
    assert r.q("SELECT rowid FROM news_fts WHERE news_fts MATCH 'phishing'") != []


# --- grouping ------------------------------------------------------------------------------------------
def groups(r: Rig) -> list[tuple[str, int | None]]:
    return r.q("SELECT title, group_id FROM news_item ORDER BY title")


async def test_similar_titles_from_different_sources_are_grouped_earliest_is_primary(
    engine: Engine,
) -> None:
    r = rig(engine, "a", "b")
    serve(
        r,
        "a",
        item(
            1,
            title="Critical Foo flaw exploited in the wild",
            date="Fri, 11 Dec 2026 10:00:00 +0000",
        ),
    )
    serve(
        r,
        "b",
        item(
            2,
            title="Foo critical flaw exploited in the wild",
            date="Fri, 11 Dec 2026 04:00:00 +0000",
        ),
    )
    await r.ing.poll()
    gids = {g for _, g in groups(r)}
    assert len(gids) == 1 and None not in gids
    [(primary,)] = r.q("SELECT primary_item_id FROM news_group")
    assert r.q("SELECT title FROM news_item WHERE item_id = :i", i=primary) == [
        ("Foo critical flaw exploited in the wild",)
    ]


async def test_shared_cve_groups_unrelated_titles(engine: Engine) -> None:
    r = rig(engine, "a", "b")
    serve(r, "a", item(1, title="Patch Tuesday roundup", desc="Includes CVE-2026-1111."))
    serve(r, "b", item(2, title="Attackers abuse new bug", desc="Tracked as CVE-2026-1111."))
    await r.ing.poll()
    assert len({g for _, g in groups(r)}) == 1 and groups(r)[0][1] is not None


async def test_roundups_citing_many_cves_do_not_chain_unrelated_stories(engine: Engine) -> None:
    r = rig(engine, "a", "b", "c")
    serve(r, "a", item(1, title="Fortinet flaw exploited", desc="CVE-2026-1001"))
    serve(r, "b", item(2, title="Cisco gateway bug abused", desc="CVE-2026-1002"))
    serve(
        r, "c",
        item(3, title="Agency adds four known exploited vulnerabilities",
             desc="CVE-2026-1001, CVE-2026-1002, CVE-2026-1003, CVE-2026-1004"),
    )  # fmt: skip
    await r.ing.poll()
    assert {g for _, g in groups(r)} == {None}  # the roundup bridges nothing
    serve(r, "c", item(4, title="Agency note on one flaw", desc="CVE-2026-1001 only"))
    await r.ing.poll()  # a story citing a single CVE still groups with the one that shares it
    by_title = dict(groups(r))
    assert by_title["Agency note on one flaw"] == by_title["Fortinet flaw exploited"] is not None
    assert by_title["Cisco gateway bug abused"] is None


@pytest.mark.parametrize(
    ("second_date", "same_source", "title2"),
    [
        ("Mon, 07 Dec 2026 10:00:00 +0000", False, "Critical Foo flaw exploited in the wild"),  # > 72 h apart
        ("Fri, 11 Dec 2026 11:00:00 +0000", True, "Critical Foo flaw exploited in the wild"),  # same source
        ("Fri, 11 Dec 2026 11:00:00 +0000", False, "Weekly roundup of unrelated gardening tips"),
    ],
)  # fmt: skip
async def test_not_grouped(
    engine: Engine, second_date: str, same_source: bool, title2: str
) -> None:
    r = rig(engine, "a", "b")
    serve(r, "a", item(1, title="Critical Foo flaw exploited in the wild"))
    other = "a" if same_source else "b"
    if same_source:
        serve(
            r,
            "a",
            item(1, title="Critical Foo flaw exploited in the wild"),
            item(2, title=title2, date=second_date),
        )
    else:
        serve(r, other, item(2, title=title2, date=second_date))
    await r.ing.poll()
    assert {g for _, g in groups(r)} == {None}
    assert r.q("SELECT count(*) FROM news_group") == [(0,)]


async def test_threshold_is_configurable(engine: Engine) -> None:
    pair = ("Foo flaw exploited widely", "Foo flaw exploited somewhere else entirely today")
    for sim, grouped in ((0.3, True), (0.95, False)):
        e = open_db(Path(str(engine.url.database)).parent / f"t{sim}")
        try:
            r = rig(e, "a", "b", sim=sim)
            serve(r, "a", item(1, title=pair[0]))
            serve(r, "b", item(2, title=pair[1]))
            await r.ing.poll()
            assert (
                len({g for _, g in groups(r)}) == 1 and None not in {g for _, g in groups(r)}
            ) is grouped
        finally:
            e.dispose()


async def test_a_bridging_item_merges_groups_and_primary_is_recomputed(engine: Engine) -> None:
    r = rig(engine, "a", "b", "c", "d", sim=0.4)
    serve(
        r, "a", item(1, title="Alpha bravo charlie delta", date="Fri, 11 Dec 2026 06:00:00 +0000")
    )
    serve(
        r,
        "b",
        item(2, title="Alpha bravo charlie delta echo", date="Fri, 11 Dec 2026 07:00:00 +0000"),
    )
    serve(r, "c", item(3, title="Zulu yankee xray whiskey", date="Fri, 11 Dec 2026 08:00:00 +0000"))
    serve(
        r,
        "d",
        item(4, title="Zulu yankee xray whiskey victor", date="Fri, 11 Dec 2026 09:00:00 +0000"),
    )
    await r.ing.poll()
    assert r.q("SELECT count(*) FROM news_group") == [(2,)]
    bridge = Rig(engine, [feed("e", "e.example.com")], r.hosts, sim=0.4)
    r.hosts.bodies["https://e.example.com/e.xml"] = rss(
        item(
            5,
            title="Alpha bravo charlie delta zulu yankee xray whiskey",
            desc="CVE-2026-9",
            date="Fri, 11 Dec 2026 10:00:00 +0000",
        )
    )
    bridge.now = NOW
    await bridge.ing.poll()
    assert bridge.q("SELECT count(*) FROM news_group") == [(1,)]
    assert len({g for _, g in groups(bridge)}) == 1
    [(primary,)] = bridge.q("SELECT primary_item_id FROM news_group")
    assert bridge.q("SELECT title FROM news_item WHERE item_id = :i", i=primary) == [
        ("Alpha bravo charlie delta",)
    ]


# --- retention -------------------------------------------------------------------------------------------
async def test_purge_removes_old_items_and_tidies_groups(engine: Engine) -> None:
    r = rig(engine, "a", "b")
    # cutoff for 360 days before NOW is 2025-12-17T06:00Z: item 1 falls just before it, item 3 after
    serve(
        r, "a",
        item(1, title="Critical Foo flaw exploited", desc="CVE-2025-1111", date="Tue, 16 Dec 2025 23:00:00 +0000"),
        item(2, title="Quiet note"),
    )  # fmt: skip
    serve(
        r, "b", item(3, title="Critical Foo flaw exploited", date="Wed, 17 Dec 2025 07:00:00 +0000")
    )
    await r.ing.poll()
    assert r.q("SELECT count(*) FROM news_group") == [(1,)]
    assert await asyncio.to_thread(r.store.purge, 360, NOW) == 1
    assert {t for (t,) in r.q("SELECT title FROM news_item")} == {
        "Critical Foo flaw exploited",
        "Quiet note",
    }
    assert r.q("SELECT count(*) FROM news_group") == [(0,)]  # one member left: no group
    assert r.q("SELECT count(*) FROM news_item WHERE group_id IS NOT NULL") == [(0,)]
    assert r.q("SELECT count(*) FROM news_item_cve") == [(0,)]  # the old item's CVE rows went too
    assert r.q("SELECT rowid FROM news_fts WHERE news_fts MATCH 'foo'") != []  # index kept in step
    assert await asyncio.to_thread(r.store.purge, 360, NOW) == 0  # idempotent


# --- health and failure isolation ------------------------------------------------------------------------
async def test_one_failing_feed_does_not_stop_the_others(engine: Engine) -> None:
    r = rig(engine, "good", "bad")
    serve(r, "good", item(1))
    r.hosts.bodies["https://bad.example.com/bad.xml"] = lambda req: httpx.Response(503)
    assert await r.ing.poll() == 1
    assert r.q("SELECT count(*) FROM news_item") == [(1,)]
    bad = r.q(
        "SELECT consecutive_failures, last_error, last_success_at FROM news_source WHERE source_id='bad'"
    )
    assert bad[0][0] == 1 and "HTTP 503" in bad[0][1] and bad[0][2] is None
    [good] = r.q(
        "SELECT consecutive_failures, last_success_at FROM news_source WHERE source_id='good'"
    )
    assert good == (0, iso(NOW))
    r.hosts.bodies["https://bad.example.com/bad.xml"] = rss(item(2))  # recovers
    await r.ing.poll()
    assert r.q(
        "SELECT consecutive_failures, last_error FROM news_source WHERE source_id='bad'"
    ) == [(0, None)]


async def test_unhealthy_means_failing_for_24_hours_or_never_worked(engine: Engine) -> None:
    r = rig(engine, "good", "stale", "never")
    serve(r, "good", item(1))
    serve(r, "stale", item(2))
    r.hosts.bodies["https://never.example.com/never.xml"] = lambda req: httpx.Response(500)
    await r.ing.poll()
    assert [s["source_id"] for s in r.store.unhealthy(NOW)] == ["never"]
    r.hosts.bodies["https://stale.example.com/stale.xml"] = lambda req: httpx.Response(500)
    r.now = NOW + timedelta(hours=23)
    await r.ing.poll()  # stale has failed for 23 h since its last success: not yet flagged
    assert [s["source_id"] for s in r.store.unhealthy(r.now)] == ["never"]
    r.now = NOW + timedelta(hours=25)
    await r.ing.poll()
    flagged = {s["source_id"] for s in r.store.unhealthy(r.now)}
    assert flagged == {"never", "stale"}  # good keeps succeeding, so it is never flagged


async def test_poll_raises_only_when_every_feed_failed(engine: Engine) -> None:
    r = rig(engine, "a", "b")
    with pytest.raises(UpstreamError, match="all 2 feeds failed"):
        await r.ing.poll()  # nothing is served: both 404
    assert r.q("SELECT sum(consecutive_failures) FROM news_source") == [(2,)]


async def test_disabled_feeds_are_not_polled_and_removed_feeds_are_disabled(engine: Engine) -> None:
    hosts = Hosts()
    feeds = [feed("on", "on.example.com"), feed("off", "off.example.com", enabled=False)]
    r = Rig(engine, feeds, hosts)
    serve_to = "https://on.example.com/on.xml"
    hosts.bodies[serve_to] = rss(item(1))
    await r.ing.poll()
    assert [str(q.url) for q in hosts.requests] == [serve_to]
    r2 = Rig(engine, [feed("other", "other.example.com")], hosts)  # 'on' dropped from feeds.yaml
    hosts.bodies["https://other.example.com/other.xml"] = rss(item(2))
    await r2.ing.poll()
    assert r2.q("SELECT enabled FROM news_source WHERE source_id='on'") == [(0,)]
    assert r2.q("SELECT count(*) FROM news_item") == [
        (2,)
    ]  # articles are never deleted by a config edit


async def test_redirects_outside_the_feed_hosts_are_refused(engine: Engine) -> None:
    r = rig(engine, "a", "b")
    serve(r, "b", item(9))
    r.hosts.bodies["https://a.example.com/a.xml"] = lambda req: httpx.Response(
        302, headers={"location": "https://evil.example.net/feed.xml"}
    )
    await r.ing.poll()
    assert not any(q.url.host == "evil.example.net" for q in r.hosts.requests)
    [(fails, err)] = r.q(
        "SELECT consecutive_failures, last_error FROM news_source WHERE source_id='a'"
    )
    assert fails == 1 and "not allowed" in err
    # a redirect between listed hosts is followed
    r.hosts.bodies["https://a.example.com/a.xml"] = lambda req: httpx.Response(
        301, headers={"location": "https://b.example.com/b.xml"}
    )
    await r.ing.poll()
    assert r.q("SELECT consecutive_failures FROM news_source WHERE source_id='a'") == [(0,)]


async def test_http_scheme_feeds_are_refused(engine: Engine) -> None:
    hosts = Hosts()
    f = Feed("h", "H", "http://h.example.com/x.xml", "Global", "News")
    r = Rig(engine, [f, feed("ok", "ok.example.com")], hosts)
    hosts.bodies["https://ok.example.com/ok.xml"] = rss(item(1))
    await r.ing.poll()
    assert not any(q.url.scheme == "http" for q in hosts.requests)
    assert r.q("SELECT consecutive_failures FROM news_source WHERE source_id='h'") == [(1,)]


async def test_oversize_and_non_feed_responses_are_failures(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    r = rig(engine, "big", "html")
    serve(r, "big", item(1))
    r.hosts.bodies["https://html.example.com/html.xml"] = b"<html><body>Sign in</body></html>"
    monkeypatch.setattr(ingester_mod, "MAX_FEED_BYTES", 200)
    with pytest.raises(UpstreamError):
        await r.ing.poll()  # both failed
    errs = dict(r.q("SELECT source_id, last_error FROM news_source"))
    assert "too large" in errs["big"] and "not a valid feed" in errs["html"]
    assert r.q("SELECT count(*) FROM news_item") == [(0,)]


async def test_real_fixture_feeds_ingest_end_to_end(engine: Engine) -> None:
    hosts = Hosts()
    feeds = [
        Feed("acsc", "ACSC", "https://www.cyber.gov.au/rss/alerts", "AU", "Government advisory"),
        Feed(
            "itn",
            "iTnews",
            "https://www.itnews.com.au/RSS/rss.ashx?type=Category&ID=32",
            "AU",
            "News",
        ),
        Feed(
            "goog",
            "Google",
            "https://feeds.feedburner.com/GoogleOnlineSecurityBlog",
            "Global",
            "PKI/Certificates",
        ),
        Feed("cso", "CSO", "https://www.csoonline.com/feed/", "Global", "News"),
    ]
    for f, name in zip(feeds, ("acsc-alerts", "itnews", "google-atom", "cso-noguid"), strict=True):
        hosts.bodies[f.url] = fx(f"{name}.xml")
    r = Rig(engine, feeds, hosts)
    assert await r.ing.poll() == 20
    assert await r.ing.poll() == 0
    assert r.q("SELECT count(*) FROM news_item WHERE canonical_url LIKE '%utm_%'") == [(0,)]
    assert r.q("SELECT count(*) FROM news_item WHERE length(description) > 300") == [(0,)]


# --- jobs ------------------------------------------------------------------------------------------------
STUB: Any = SimpleNamespace(sync=lambda: 0)  # register_jobs only binds `.sync` at registration


def test_news_jobs_follow_the_configured_intervals(engine: Engine) -> None:
    from secbrief.scheduler.runner import Scheduler
    from secbrief.services.jobs import register_jobs

    r = rig(engine, "a")
    sched = Scheduler(engine)
    register_jobs(
        sched, STUB, STUB, STUB, STUB, None, None, 30,  # type: ignore[arg-type]
        news=r.ing, news_store=r.store, news_poll_minutes=10, news_retention_days=90,
    )  # fmt: skip
    jobs = sched._jobs  # noqa: SLF001
    assert jobs["news_poll"].interval == timedelta(minutes=10)
    assert jobs["news_purge"].interval == timedelta(days=1)
    assert jobs["news_poll"].dataset == jobs["news_purge"].dataset == "news"


async def test_news_poll_job_records_a_sync_run(engine: Engine) -> None:
    from secbrief.scheduler.runner import Scheduler
    from secbrief.services.jobs import register_jobs

    r = rig(engine, "a")
    serve(r, "a", item(1))
    sched = Scheduler(engine)
    register_jobs(
        sched, STUB, STUB, STUB, STUB, None, None, 30,  # type: ignore[arg-type]
        news=r.ing, news_store=r.store,
    )  # fmt: skip
    await sched.run("news_poll")
    assert r.q("SELECT status, records_changed FROM sync_run WHERE job='news_poll'") == [("ok", 1)]


def test_start_up_applies_the_feed_list_to_the_database(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    from secbrief.web.app import create_app

    (tmp_path / "feeds.yaml").write_text(
        "feeds:\n"
        "  - {id: one, name: One, url: 'https://one.example.com/rss', region: AU, category: News}\n"
        "  - {id: two, name: Two, url: 'https://two.example.com/rss', region: Global, category: News, enabled: false}\n"
    )
    with TestClient(create_app(Settings(data_dir=tmp_path))) as client:
        engine: Engine = client.app.state.engine  # type: ignore[attr-defined]
        with engine.connect() as c:
            rows = c.execute(
                text("SELECT source_id, enabled FROM news_source ORDER BY source_id")
            ).all()
        assert rows == [("one", 1), ("two", 0)]  # present before any poll has run
        statuses = {
            s["id"]: s["status"]
            for s in client.get("/api/v1/sources/status").json()["sources"]
            if s["kind"] == "feed"
        }
        assert statuses == {"one": "never", "two": "disabled"}
