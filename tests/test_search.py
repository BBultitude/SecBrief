"""TASK-016: /search across cached CVEs and news."""

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from html import unescape
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from helpers import Upstream, make_client
from sqlalchemy import Engine, text

from secbrief.news.feeds import Feed
from secbrief.news.store import NewsStore, ParsedItem
from secbrief.services.search import CVE_LIMIT, search_cves
from secbrief.storage.lifecycle import LifecycleStore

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


def page(c: TestClient, q: str) -> str:
    r = c.get("/search", params={"q": q})
    assert r.status_code == 200, r.text
    return str(r.text)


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
    assert "already looked up on this site" in html and "copy of the NVD CVE list" in html
    assert "CVEs (" not in html
    assert 'id="site-q"' in html and 'href="/search"' not in html  # header search, no Search tab


def test_results_are_grouped_as_cves_and_news_with_correct_links(stocked: TestClient) -> None:
    html = page(stocked, "openssh")
    assert "CVEs (1)" in html and "News (1)" in html
    assert cve_ids(html) == ["CVE-2024-0001"]
    assert news_titles(html) == ["Ransomware gang abuses OpenSSH flaw"]
    assert (
        'href="https://news.example.com/1"' in html and 'rel="noopener noreferrer nofollow"' in html
    )
    assert "Heap overflow in the OpenSSH server" in html and "published 2026-01-02" in html
    assert html.index("CVEs (") < html.index("News (")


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
    assert "CVEs (0)" in html and "News (0)" in html
    assert (
        'No stored CVE matches "nonexistentterm"' in html
        and 'No news story matches "nonexistentterm"' in html
    )


def test_long_lists_are_limited_with_a_notice_and_a_link_to_all_news(client: TestClient) -> None:
    for n in range(CVE_LIMIT + 5):
        add_cve(client, f"CVE-2024-{n + 100:04d}", f"Buffer overflow number {n} in libfoo.")
    add_news(client, {"a": [(f"libfoo story {n}", "") for n in range(14)]})
    html = page(client, "libfoo")
    assert f"CVEs ({CVE_LIMIT + 5})" in html and len(cve_ids(html)) == CVE_LIMIT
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


def test_text_with_no_words_matches_nothing(stocked: TestClient) -> None:
    html = page(stocked, "!!! ???")
    assert "CVEs (0)" in html and "News (0)" in html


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
    assert r.status_code == 200 and "Stored CVEs (" in r.text


# --- collapsible groups in one column (TASK-031) ---------------------------------------------------
GROUP = '<details class="panel fold" open>'


def test_non_empty_groups_are_open_details_with_the_heading_inside_the_summary(
    stocked: TestClient,
) -> None:
    html = page(stocked, "openssh")
    assert html.count(GROUP) == 3  # stored CVEs, news and the NVD group
    assert '<summary><h2 id="cve-h">Stored CVEs (1)</h2></summary>' in html
    assert '<summary><h2 id="news-h">News (1)</h2></summary>' in html
    assert '<summary><h2 id="nvd-kw-h">All CVEs (NVD index)' in html


def test_empty_groups_are_flat_with_no_details(stocked: TestClient) -> None:
    html = page(stocked, "nonexistentterm")
    assert html.count(GROUP) == 1  # only the NVD group
    assert '<h2 id="cve-h">Stored CVEs (0)</h2>' in html and '<h2 id="news-h">News (0)</h2>' in html


def test_long_groups_show_five_rows_and_keep_the_rest_behind_show_more(client: TestClient) -> None:
    for i in range(7):
        add_cve(client, f"CVE-2024-{1000 + i}", "zebra flaw")
    add_news(client, {"a": [(f"Zebra story number {i}", "x") for i in range(7)]})
    html = page(client, "zebra")
    assert "Show 2 more stored CVEs" in html and "Show 2 more stories" in html
    assert len(cve_ids(html)) == 7 and len(news_titles(html)) == 7  # nothing is dropped
    cve_part = html.split("Show 2 more stored CVEs</summary>")[1].split("</details>")[0]
    assert len(cve_ids(cve_part)) == 2
    news_part = html.split("Show 2 more stories</summary>")[1].split("</details>")[0]
    assert len(news_titles(news_part)) == 2


def test_results_are_one_column_with_no_side_by_side_grid(stocked: TestClient) -> None:
    html = page(stocked, "openssh")
    assert '<div class="stack">' in html and 'class="dash"' not in html
