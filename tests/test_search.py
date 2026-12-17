"""TASK-016: /search across cached CVEs and news."""

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from html import unescape
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from helpers import Upstream, kev_entry, make_client
from sqlalchemy import Engine, event, text

from secbrief.connectors.kev import parse_kev
from secbrief.connectors.nvd_list import NvdRecord
from secbrief.news.feeds import Feed
from secbrief.news.store import NewsStore, ParsedItem
from secbrief.services.search import CVE_LIMIT, search_cves
from secbrief.storage.datasets import Datasets
from secbrief.storage.lifecycle import LifecycleStore
from secbrief.storage.nvd_mirror import NvdMirrorStore
from secbrief.storage.timeutil import to_utc_iso

NOW = datetime.now(UTC).replace(microsecond=0)


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    yield from make_client(tmp_path, Upstream())


def engine_of(c: TestClient) -> Engine:
    e: Engine = c.app.state.engine  # type: ignore[attr-defined]
    return e


def add_cve(
    c: TestClient,
    cve_id: str,
    desc: str,
    *,
    state: str = "published",
    cna: str | None = "acme",
    product: tuple[str, str, str] | None = None,
) -> None:
    store = LifecycleStore(engine_of(c))
    pid = store.ensure_platform(*product) if product else None
    with engine_of(c).begin() as conn:
        conn.execute(
            text("INSERT INTO cve(cve_id, state, description, cna, published_at, cached_at) "
                 "VALUES (:i, :s, :d, :n, '2026-01-02T03:04:05Z', '2026-12-12T00:00:00Z')"),
            {"i": cve_id, "s": state, "d": desc, "n": cna},
        )  # fmt: skip
        if pid:
            conn.execute(
                text("INSERT INTO affected_platform VALUES (:i, :p, 'affected')"),
                {"i": cve_id, "p": pid},
            )


def add_news(c: TestClient, items: dict[str, list[tuple[str, str]]]) -> None:
    s: NewsStore = c.app.state.news_store  # type: ignore[attr-defined]
    s.sync_sources([
        Feed("a", "Source A", "https://a.example.com/x", "AU", "News"),
        Feed("b", "Source B", "https://b.example.com/x", "Global", "News"),
    ])  # fmt: skip
    n = 0
    for sid, rows in items.items():
        parsed = []
        for title, desc in rows:
            n += 1
            parsed.append(ParsedItem(f"g{n}", f"https://news.example.com/{n}", title, desc,
                                     NOW - timedelta(hours=n), None, ()))  # fmt: skip
        s.store_items(sid, parsed, NOW, 0.6)


def seed_nvd(c: TestClient, *records: NvdRecord) -> None:
    """A complete, fresh NVD index holding `records` (none by default)."""
    ts = to_utc_iso(datetime.now(UTC))
    NvdMirrorStore(engine_of(c)).write_page(
        list(records), ts, mode="incremental", total_results=len(records),
        last_success_at=ts, last_attempt_at=ts, last_error=None,
    )  # fmt: skip


def page(c: TestClient, q: str) -> str:
    """The page text with match highlighting removed (highlighting has its own tests)."""
    r = c.get("/search", params={"q": q})
    assert r.status_code == 200, r.text
    return re.sub(r"</?mark>", "", str(r.text))


def cve_ids(html: str) -> list[str]:
    return re.findall(r'<li>\s*<a href="/cve/(CVE-[\d-]+)">', html)


def news_titles(html: str) -> list[str]:
    return [unescape(t) for t in re.findall(r'<h3><a href="[^"]*"[^>]*>(.*?)</a></h3>', html)]


@pytest.fixture
def stocked(client: TestClient) -> TestClient:
    add_cve(client, "CVE-2024-0001", "Heap overflow in the OpenSSH server allows remote code execution.",
            product=("debian", "Debian", "12"))  # fmt: skip
    add_cve(client, "CVE-2024-0002", "Log4j JNDI lookup flaw lets attackers run code.")
    add_cve(client, "CVE-2024-0003", "Use after free in the Windows kernel.",
            product=("windows", "Windows Server", "2022"))  # fmt: skip
    add_cve(
        client, "CVE-2023-9999", "REJECTED: duplicate of another entry.", state="rejected", cna=None
    )
    add_news(client, {
        "a": [("Ransomware gang abuses OpenSSH flaw", "Patch now."), ("Quiet note", "Nothing to see")],
        "b": [("Windows kernel zero-day exploited", "A use after free bug."), ("Log4j still lurking", "x")],
    })  # fmt: skip
    return client


# --- results ---------------------------------------------------------------------------------------
def test_form_and_scope_note_without_a_query(client: TestClient) -> None:
    html = client.get("/search").text
    assert 'action="/search"' in html and 'maxlength="200"' in html and "<label" in html
    assert "opens that CVE directly" in html and "CVEs (" not in html and "Stored CVEs" not in html
    assert 'id="site-q"' in html and 'href="/search"' not in html  # header search, no Search tab


def test_results_are_grouped_as_cves_and_news_with_correct_links(stocked: TestClient) -> None:
    html = page(stocked, "openssh")
    assert "Full CVE records (1)" in html and "News (1)" in html
    assert cve_ids(html) == ["CVE-2024-0001"]
    assert news_titles(html) == ["Ransomware gang abuses OpenSSH flaw"]
    assert (
        'href="https://news.example.com/1"' in html and 'rel="noopener noreferrer nofollow"' in html
    )
    assert "Heap overflow in the OpenSSH server" in html and "published 2026-01-02" in html
    assert html.index("Full CVE records (") < html.index("News (")


def test_matches_description_cve_id_and_product_names(stocked: TestClient) -> None:
    assert cve_ids(page(stocked, "jndi")) == ["CVE-2024-0002"]
    assert cve_ids(page(stocked, "debian")) == ["CVE-2024-0001"]  # product names are indexed
    assert cve_ids(page(stocked, "windows server")) == ["CVE-2024-0003"]  # words are ANDed
    assert cve_ids(page(stocked, "kernel")) == ["CVE-2024-0003"]
    assert cve_ids(page(stocked, "OPENSSH Server")) == ["CVE-2024-0001"]  # case-insensitive
    r = stocked.get("/search", params={"q": "CVE-2024-0002"}, follow_redirects=False)
    assert (r.status_code, r.headers["location"]) == (
        303,
        "/cve/CVE-2024-0002",
    )  # a bare ID opens the CVE


def test_a_cached_cve_id_is_always_first_even_among_other_matches(client: TestClient) -> None:
    add_cve(client, "CVE-2024-1111", "A flaw related to CVE-2024-2222 in another product.")
    add_cve(client, "CVE-2024-2222", "Unrelated text.")
    from secbrief.services.search import search_cves

    # `/search` redirects a bare ID to its CVE page, so the ranking is checked in the service it still uses
    for q in ("cve-2024-2222", " CVE-2024-2222 "):
        _, rows = search_cves(client.app.state.engine, q)  # type: ignore[attr-defined]
        assert rows[0]["cve_id"] == "CVE-2024-2222"


def test_rejected_cve_is_tagged_and_missing_description_is_fine(stocked: TestClient) -> None:
    html = page(stocked, "duplicate")
    assert cve_ids(html) == ["CVE-2023-9999"] and ">Rejected</span>" in html


def test_empty_results_say_so_for_each_section(stocked: TestClient) -> None:
    html = page(stocked, "nonexistentterm")
    assert "records (0)" not in html and "News (0)" not in html  # empty groups have no box
    assert "No matches in Known exploited, Full CVE records or News." in html


def test_long_lists_are_limited_with_a_notice_and_a_link_to_all_news(client: TestClient) -> None:
    for n in range(CVE_LIMIT + 5):
        add_cve(client, f"CVE-2024-{n + 100:04d}", f"Buffer overflow number {n} in libfoo.")
    add_news(client, {"a": [(f"libfoo story {n}", "") for n in range(14)]})
    html = page(client, "libfoo")
    assert f"Full CVE records ({CVE_LIMIT + 5})" in html and len(cve_ids(html)) == CVE_LIMIT
    assert f"Showing the best {CVE_LIMIT} of {CVE_LIMIT + 5} matches" in html
    assert "News (14)" in html and len(news_titles(html)) == 10
    assert 'href="/news?q=libfoo"' in html and "See all 14 matching stories" in html


def test_long_descriptions_are_excerpted(client: TestClient) -> None:
    add_cve(client, "CVE-2024-5555", "overflow " + "word " * 200)
    html = page(client, "overflow")
    excerpt = re.search(r"<p>(overflow word.*?)</p>", html, re.S)
    assert excerpt and len(excerpt[1]) <= 240 and excerpt[1].endswith("…")


def test_search_follows_inserts_updates_and_deletes(client: TestClient) -> None:
    add_cve(client, "CVE-2024-7777", "Initial wording with zebra.")
    assert cve_ids(page(client, "zebra")) == ["CVE-2024-7777"]
    with engine_of(client).begin() as c:
        c.execute(
            text(
                "UPDATE cve SET description='Revised wording with giraffe' WHERE cve_id='CVE-2024-7777'"
            )
        )
    assert cve_ids(page(client, "zebra")) == [] and cve_ids(page(client, "giraffe")) == [
        "CVE-2024-7777"
    ]
    with engine_of(client).begin() as c:
        c.execute(text("DELETE FROM cve WHERE cve_id='CVE-2024-7777'"))
    assert cve_ids(page(client, "giraffe")) == []


# --- safety ------------------------------------------------------------------------------------------
HOSTILE = [
    '"', "'", "OR", "ransomware OR openssh", "NEAR(a b)", "title:ransomware", "cve_id:CVE-2024-0001",
    "descr*", "(", ")", "a AND NOT b", "' OR 1=1 --", "\\", "ｏｐｅｎｓｓｈ", "\x00", "-openssh", "^a", "{a}",
    "openssh\"", "\"openssh", "* *", ":::", "NOT", "AND", "col:", "x" * 200,
]  # fmt: skip


@pytest.mark.parametrize("q", HOSTILE)
def test_search_syntax_cannot_break_or_alter_the_query(stocked: TestClient, q: str) -> None:
    r = stocked.get("/search", params={"q": q})
    assert r.status_code == 200 and "Traceback" not in r.text and "fts5" not in r.text.lower()


def test_operator_words_are_plain_words_not_operators(stocked: TestClient) -> None:
    assert cve_ids(page(stocked, "openssh OR kernel")) == []  # a literal "or" must also match
    total, rows = search_cves(engine_of(stocked), "description:zzz openssh")
    assert total == 0 and rows == []  # "description:zzz" is just two words, not a column filter


def test_a_search_does_not_reflect_the_schema(client: TestClient) -> None:
    """Re-reading the table layout on every request cost 84 ms for one exact-id query (audit)."""
    engine, seen = engine_of(client), []

    def record(_conn: object, _cur: object, statement: str, *_rest: object) -> None:
        seen.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        search_cves(engine, "CVE-2021-44228 openssh")
    finally:
        event.remove(engine, "before_cursor_execute", record)
    assert seen  # the search did run
    assert not [x for x in seen if x.lstrip().upper().startswith("PRAGMA") or "sqlite_master" in x]


def test_text_with_no_words_matches_nothing(stocked: TestClient) -> None:
    html = page(stocked, "!!! ???")
    assert 'id="cve-h"' not in html and 'id="news-h"' not in html


def test_overlong_query_is_rejected_with_400(stocked: TestClient) -> None:
    r = stocked.get("/search", params={"q": "x" * 201})
    assert r.status_code == 400 and "at most 200 characters" in r.text
    assert stocked.get("/search", params={"q": "x" * 200}).status_code == 200


def test_the_query_is_escaped_everywhere_it_is_echoed(stocked: TestClient) -> None:
    html = page(stocked, "<script>alert(1)</script>")
    assert "<script>alert" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    html = page(stocked, '"><img src=x onerror=alert(1)>')
    assert "<img src=x" not in html


def test_stored_text_with_search_syntax_characters_is_harmless(client: TestClient) -> None:
    add_cve(
        client, "CVE-2024-8888", 'Weird "quoted" NEAR(x) title:foo * (text) \\ with <b>html</b>'
    )
    html = page(client, "weird quoted")
    assert cve_ids(html) == ["CVE-2024-8888"] and "<b>html</b>" not in html


def test_a_query_that_is_only_a_cve_id_opens_that_cve(client: TestClient) -> None:
    r = client.get("/search", params={"q": " cve-2021-44228 "}, follow_redirects=False)
    assert (r.status_code, r.headers["location"]) == (303, "/cve/CVE-2021-44228")
    # text that merely mentions a CVE id is still a search, not a redirect
    r = client.get("/search", params={"q": "CVE-2021-44228 log4j"}, follow_redirects=False)
    assert r.status_code == 200 and "No matches in" in r.text


# --- collapsible groups in one column (TASK-031) ---------------------------------------------------
GROUP = '<details class="panel fold" open>'


def test_non_empty_groups_are_open_details_with_the_heading_inside_the_summary(
    stocked: TestClient,
) -> None:
    html = page(stocked, "openssh")
    assert html.count(GROUP) == 3  # full CVE records, news and the NVD group
    assert '<summary><h2 id="cve-h">Full CVE records (1)</h2></summary>' in html
    assert '<summary><h2 id="news-h">News (1)</h2></summary>' in html
    assert '<summary><h2 id="nvd-kw-h">NVD CVE list' in html


def test_empty_groups_are_flat_with_no_details(stocked: TestClient) -> None:
    html = page(stocked, "nonexistentterm")
    assert html.count(GROUP) == 1  # only the NVD group
    assert 'id="cve-h"' not in html and 'id="news-h"' not in html


def test_long_groups_show_five_rows_and_keep_the_rest_behind_show_more(client: TestClient) -> None:
    for i in range(7):
        add_cve(client, f"CVE-2024-{1000 + i}", "zebra flaw")
    add_news(client, {"a": [(f"Zebra story number {i}", "x") for i in range(7)]})
    html = page(client, "zebra")
    assert "Show 2 more full CVE records" in html and "Show 2 more stories" in html
    assert len(cve_ids(html)) == 7 and len(news_titles(html)) == 7  # nothing is dropped
    cve_part = html.split("Show 2 more full CVE records</summary>")[1].split("</details>")[0]
    assert len(cve_ids(cve_part)) == 2
    news_part = html.split("Show 2 more stories</summary>")[1].split("</details>")[0]
    assert len(news_titles(news_part)) == 2


def test_results_are_one_column_with_no_side_by_side_grid(stocked: TestClient) -> None:
    html = page(stocked, "openssh")
    assert '<div class="stack">' in html and 'class="dash"' not in html


# --- Known exploited (KEV) group (TASK-042) ----------------------------------------------------
def seed_kev(c: TestClient, *entries: dict[str, object]) -> None:
    Datasets(engine_of(c)).upsert_kev(parse_kev({"vulnerabilities": list(entries)}), min_rows=1)


def kev_ids(html: str) -> list[str]:
    if 'id="kev-h"' not in html:
        return []  # an empty group has no box
    section = html.split('id="kev-h"')[1].split("</details>\n")[0]
    return re.findall(r'<a href="/cve/(CVE-[\d-]+)">', section)


def test_kev_group_matches_vendor_product_name_and_notes(client: TestClient) -> None:
    seed_kev(
        client,
        kev_entry("CVE-2026-0001", "2026-12-01", vendor="Apache", product="Log4j2",
                  name="Remote Code Execution Vulnerability", notes="Seen in ransom campaigns"),
        kev_entry("CVE-2026-0002", "2026-12-02", vendor="Other", product="Thing", name="Flaw", notes="n"),
    )  # fmt: skip
    for q in ("apache", "LOG4J2", "execution vulnerability", "ransom campaigns", "apache remote"):
        assert kev_ids(page(client, q)) == ["CVE-2026-0001"], q
    assert kev_ids(page(client, "apache thing")) == []  # every word must match within one row
    html = page(client, "apache")
    assert "Known exploited (1)" in html and "Remote Code Execution Vulnerability" in html
    assert 'class="tag due-' in html.split('id="kev-h"')[1]  # the due chip


def test_kev_underscore_is_literal_not_a_wildcard(client: TestClient) -> None:
    seed_kev(
        client,
        kev_entry("CVE-2026-0003", "2026-12-01", vendor="snake_case"),
        kev_entry("CVE-2026-0004", "2026-12-02", vendor="snakeXcase"),
    )
    assert kev_ids(page(client, "snake_case")) == ["CVE-2026-0003"]


def test_kev_group_holds_25_shows_5_newest_first(client: TestClient) -> None:
    seed_kev(client, *[
        kev_entry(f"CVE-2026-{n:04d}", f"2026-11-{n % 28 + 1:02d}", vendor="Bulkvendor")
        for n in range(1, 31)
    ])  # fmt: skip
    html = page(client, "bulkvendor")
    ids = kev_ids(html)
    assert "Known exploited (30)" in html and len(ids) == 25
    assert "Show 20 more known exploited CVEs" in html and "Showing the newest 25 of 30" in html
    added = re.findall(r"added (\d{4}-\d{2}-\d{2})", html.split('id="kev-h"')[1])
    assert added == sorted(added, reverse=True)


def test_groups_appear_in_the_design_order_and_kev_has_a_jump_link(stocked: TestClient) -> None:
    seed_kev(stocked, kev_entry("CVE-2026-0010", "2026-12-01", vendor="OpenSSH"))
    html = page(stocked, "openssh")
    heads = [html.index(f'id="{h}"') for h in ("kev-h", "cve-h", "news-h", "nvd-kw-h")]
    assert heads == sorted(heads)
    assert 'href="#kev-h"' in html


def test_empty_kev_group_has_no_box_and_is_named_in_the_empty_line(stocked: TestClient) -> None:
    html = page(stocked, "openssh")
    assert 'id="kev-h"' not in html and "No matches in Known exploited." in html


# --- results first, plain labels (TASK-055) ----------------------------------------------------
def test_groups_with_matches_come_first_and_empty_ones_fold_into_one_line(
    stocked: TestClient,
) -> None:
    html = page(stocked, "openssh")  # stored CVE and news match; KEV does not
    assert 'id="kev-h"' not in html and "Known exploited (0)" not in html
    heads = [html.index(f'id="{h}"') for h in ("cve-h", "news-h", "nvd-kw-h")]
    assert heads == sorted(heads)
    assert html.count("No matches in Known exploited.") == 1
    seed_kev(stocked, kev_entry("CVE-2026-0010", "2026-12-01", vendor="OpenSSH"))
    html = page(stocked, "openssh")  # exploited first, then records, news, then the NVD list
    heads = [html.index(f'id="{h}"') for h in ("kev-h", "cve-h", "news-h", "nvd-kw-h")]
    assert heads == sorted(heads) and "No matches in" not in html


def test_the_empty_line_names_only_the_empty_groups(stocked: TestClient) -> None:
    html = page(stocked, "heap")  # one full CVE record only
    assert "No matches in Known exploited or News." in html
    assert "Full CVE records" not in html.split("No matches in")[1].split("</p>")[0]


def test_nothing_anywhere_gives_a_next_step_when_the_index_is_complete(client: TestClient) -> None:
    seed_nvd(client)
    html = page(client, "zzzqqxx")
    assert 'Nothing matched "zzzqqxx"' in html and "CVE-2021-44228" in html
    assert "No match does not mean no vulnerabilities" in html
    assert 'id="nvd-kw-h"' not in html and 'aria-label="Jump to results"' not in html


def test_nothing_anywhere_while_the_index_is_building_keeps_the_building_notice(
    client: TestClient,
) -> None:
    html = page(client, "zzzqqxx")  # empty index: building
    assert "Search index still building" in html and "Nothing matched" not in html


def test_jump_chips_link_only_to_groups_that_have_results(stocked: TestClient) -> None:
    html = page(stocked, "openssh")
    assert 'href="#cve-h"' in html and 'href="#news-h"' in html and 'href="#nvd-jump"' not in html
    assert 'href="#kev-h"' not in html
    assert '<span class="muted">Known exploited <span class="count">0</span></span>' in html
    assert html.index('href="#cve-h"') < html.index('href="#news-h"')  # chips follow the page order


def test_labels_and_one_line_descriptions(stocked: TestClient) -> None:
    seed_kev(stocked, kev_entry("CVE-2026-0010", "2026-12-01", vendor="OpenSSH"))
    html = page(stocked, "openssh")
    assert '<h2 id="kev-h">Known exploited (1)</h2>' in html
    assert '<h2 id="cve-h">Full CVE records (1)</h2>' in html
    assert "added from the CISA KEV list, with fixes and scores" in html
    assert "exploitation in the wild is confirmed" in html
    assert "Stored CVEs" not in html and "(KEV)" not in html.split('id="kev-h"')[1][:40]


# --- aliases on the page and in the APIs (TASK-044) -------------------------------------------
def test_an_alias_term_also_searches_the_groups_other_terms(client: TestClient) -> None:
    add_cve(client, "CVE-2024-0100", "ConnectWise Control authentication bypass.")
    seed_kev(
        client, kev_entry("CVE-2026-0020", "2026-12-01", vendor="ConnectWise", product="Control")
    )
    add_news(client, {"a": [("ConnectWise Control exploited", "patch")]})
    html = page(client, "screenconnect")
    assert "Also searched: connectwise control." in html
    assert "CVE-2024-0100" in cve_ids(html) and kev_ids(html) == ["CVE-2026-0020"]
    assert news_titles(html) == ["ConnectWise Control exploited"]
    assert "Also searched" not in page(client, "openssh")


def test_news_page_search_uses_aliases_too(client: TestClient) -> None:
    add_news(client, {"a": [("ConnectWise Control exploited", "patch")]})
    html = client.get("/news", params={"q": "screenconnect"}).text
    assert "ConnectWise Control exploited" in html


def test_keyword_api_lists_also_searched_and_finds_alias_matches(client: TestClient) -> None:
    j = client.get("/api/v1/keyword", params={"q": "screenconnect"}).json()
    assert j["also_searched"] == ["connectwise control"]
    assert client.get("/api/v1/keyword", params={"q": "openssh"}).json()["also_searched"] == []


# --- highlighting (TASK-046) -------------------------------------------------------------------
def test_matches_are_marked_and_nothing_else_is_added(stocked: TestClient) -> None:
    html = stocked.get("/search", params={"q": "openssh"}).text
    assert (
        "<mark>OpenSSH</mark>" in html
        and "Heap overflow in the <mark>OpenSSH</mark> server" in html
    )


def test_hostile_text_stays_escaped_and_only_mark_is_added(client: TestClient) -> None:
    from markupsafe import escape

    from secbrief.web.routes_search import _excerpt

    desc = "<script>alert(1)</script> AT&T <b>bold</b> &amp; &lt; &gt; &#39; 'q' \"x\" amp lt"
    add_cve(client, "CVE-2024-0200", desc)
    for q in ("script", "alert", "bold", "amp", "lt", "at", "t", "b", "x", "q"):
        html = client.get("/search", params={"q": q}).text
        body = html.split('id="cve-h"')[1].split("</details>")[0]
        assert "<script>alert" not in body and "<b>" not in body, q
        shown = re.search(r"<p>(.*?)</p>", body, re.S)
        assert shown, q
        assert re.sub(r"</?mark>", "", shown[1]) == str(escape(_excerpt(desc))), q
        assert set(re.findall(r"</?(\w+)", shown[1])) <= {"mark"}, q
    body = client.get("/search", params={"q": "script"}).text
    assert "&lt;<mark>script</mark>&gt;alert(1)&lt;/<mark>script</mark>&gt;" in body


def test_highlighting_never_splits_the_entities_that_escaping_produces() -> None:
    from markupsafe import escape

    from secbrief.web.highlight import highlight

    text = '<a href="x">AT&T</a> \'q\' "x" & < > amp lt gt quot 39 x'
    terms = ["amp", "lt", "gt", "quot", "39", "x", "a", "t", "href", "q", "&", "<"]
    out = str(highlight(text, terms))
    assert re.sub(r"</?mark>", "", out) == str(escape(text))
    assert not re.search(r"&#?\w*<mark>", out)  # no entity has a mark inside it


def test_highlight_filter_directly() -> None:
    from secbrief.web.highlight import highlight, terms_of

    assert (
        str(highlight("A&B <i>x</i>", ["a", "i"]))
        == "<mark>A</mark>&amp;B &lt;<mark>i</mark>&gt;x&lt;/<mark>i</mark>&gt;"
    )
    assert str(highlight("plain", [])) == "plain" and str(highlight(None, ["x"])) == ""
    assert terms_of([("ab", "abcd"), ("ab",)]) == ("abcd", "ab")


# --- /api/v1/search (TASK-046) -----------------------------------------------------------------
def test_search_api_has_the_documented_shape(stocked: TestClient) -> None:
    seed_kev(
        stocked, kev_entry("CVE-2026-0030", "2026-12-01", vendor="OpenSSH", name="OpenSSH flaw")
    )
    r = stocked.get("/api/v1/search", params={"q": "openssh"})
    assert r.status_code == 200
    j = r.json()
    assert set(j) == {"query", "also_searched", "index", "groups"} and j["query"] == "openssh"
    assert set(j["index"]) >= {"state", "records_held", "total_results", "last_success_at", "stale"}
    g = j["groups"]
    assert set(g) == {"stored_cves", "kev", "news", "nvd_index"}
    assert g["stored_cves"]["items"][0].keys() == {"cve_id", "published_at", "description"}
    assert g["kev"]["items"][0] == {"cve_id": "CVE-2026-0030", "vendor": "OpenSSH", "product": "Widget",
                                    "name": "OpenSSH flaw", "date_added": "2026-12-01", "due_date": "2030-01-01"}  # fmt: skip
    assert g["news"]["items"][0].keys() == {"title", "url", "source", "published_at"}
    assert g["nvd_index"]["eligible"] is True and g["nvd_index"]["reason"] is None


def test_search_api_returns_plain_text_with_no_markup(client: TestClient) -> None:
    add_cve(client, "CVE-2024-0300", "<b>bold</b> overflow")
    j = client.get("/api/v1/search", params={"q": "overflow"}).json()
    assert (
        j["groups"]["stored_cves"]["items"][0]["description"] == "<b>bold</b> overflow"
    )  # raw text
    assert "<mark>" not in str(j)


def test_search_api_limits_and_errors(client: TestClient) -> None:
    assert client.get("/api/v1/search", params={"q": "x" * 201}).status_code == 400
    assert client.get("/api/v1/search", params={"q": "x" * 200}).status_code == 200
    assert client.get("/api/v1/search", params={"q": "  "}).status_code == 400
    assert client.get("/api/v1/search").status_code == 400


def test_search_api_reports_ineligible_keywords_and_alias_terms(client: TestClient) -> None:
    j = client.get("/api/v1/search", params={"q": "bad!word"}).json()
    assert j["groups"]["nvd_index"]["eligible"] is False and j["groups"]["nvd_index"]["reason"]
    assert client.get("/api/v1/search", params={"q": "ahv"}).json()["also_searched"] == [
        "acropolis hypervisor",
        "nutanix ahv",
    ]


def test_search_api_answers_a_cve_id_from_stored_data_or_the_nvd_index(client: TestClient) -> None:
    add_cve(client, "CVE-2024-0400", "stored one")
    with engine_of(client).begin() as c:
        c.execute(text(
            "INSERT INTO nvd_cve(cve_id, description, published_at, last_modified_at, vuln_status, "
            "is_rejected, synced_at) VALUES ('CVE-2024-0401', 'mirror only', '2026-01-01T00:00:00Z', "
            "'2026-01-01T00:00:00Z', 'Analyzed', 0, '2026-01-01T00:00:00Z')"))  # fmt: skip
    stored = client.get("/api/v1/search", params={"q": "CVE-2024-0400"}).json()["groups"]
    assert [i["cve_id"] for i in stored["stored_cves"]["items"]] == ["CVE-2024-0400"]
    assert stored["nvd_index"]["items"] == []
    mirror = client.get("/api/v1/search", params={"q": "cve-2024-0401"}).json()["groups"]
    assert mirror["stored_cves"]["items"] == []
    assert [i["cve_id"] for i in mirror["nvd_index"]["items"]] == ["CVE-2024-0401"]
