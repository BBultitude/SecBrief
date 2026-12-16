"""TASK-030: search-engine configuration. `SECBRIEF_PUBLIC_URL` switches indexing on; empty keeps the site out."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from helpers import Upstream, make_client

from secbrief.config import Settings

URL = "https://security.example.com"


@pytest.fixture
def up() -> Upstream:
    return Upstream()


@pytest.fixture
def indexed(tmp_path: Path, up: Upstream) -> Iterator[TestClient]:
    yield from make_client(tmp_path, up, public_url=URL)


@pytest.fixture
def private(tmp_path: Path, up: Upstream) -> Iterator[TestClient]:
    yield from make_client(tmp_path, up)


@pytest.mark.parametrize(
    "raw",
    ["https://security.example.com", "https://security.example.com/", "http://localhost:8080", ""],
)
def test_public_url_accepts_an_origin_and_empty(raw: str) -> None:
    assert Settings.from_env({"SECBRIEF_PUBLIC_URL": raw}).public_url == raw.rstrip("/")


@pytest.mark.parametrize(
    "raw",
    ["security.example.com", "https://x.example.com/path", "ftp://x.example.com", "https://a b"],
)
def test_public_url_rejects_anything_else(raw: str) -> None:
    with pytest.raises(ValueError, match="SECBRIEF_PUBLIC_URL"):
        Settings.from_env({"SECBRIEF_PUBLIC_URL": raw})


def test_pages_carry_canonical_description_and_social_tags(indexed: TestClient) -> None:
    html = indexed.get("/").text
    assert f'<link rel="canonical" href="{URL}/">' in html
    assert '<meta name="description" content="' in html and 'property="og:title"' in html
    assert f'property="og:url" content="{URL}/"' in html and 'name="twitter:card"' in html
    assert 'name="robots" content="noindex' not in html
    assert f'<link rel="canonical" href="{URL}/exploited">' in indexed.get("/exploited").text


@pytest.mark.parametrize("path", ["/search?q=log4j", "/watchlist", "/sources", "/nope"])
def test_pages_that_should_not_be_indexed_say_so(indexed: TestClient, path: str) -> None:
    assert '<meta name="robots" content="noindex' in indexed.get(path).text


def test_filtered_news_is_noindex_follow_but_the_plain_list_is_indexable(
    indexed: TestClient,
) -> None:
    assert '<meta name="robots" content="noindex,follow">' in indexed.get("/news?q=x").text
    assert "noindex" not in indexed.get("/news").text


def test_robots_and_sitemap_when_a_public_url_is_set(indexed: TestClient) -> None:
    robots = indexed.get("/robots.txt")
    assert robots.status_code == 200 and robots.headers["content-type"].startswith("text/plain")
    assert f"Sitemap: {URL}/sitemap.xml" in robots.text and "Disallow: /search" in robots.text
    assert "Disallow: /\n" not in robots.text.replace("Disallow: /search", "")
    sm = indexed.get("/sitemap.xml")
    assert sm.status_code == 200 and "xml" in sm.headers["content-type"]
    for p in ("/", "/news", "/exploited", "/weekly", "/about"):
        assert f"<loc>{URL}{p}</loc>" in sm.text


def test_without_a_public_url_everything_is_kept_out(private: TestClient) -> None:
    assert private.get("/robots.txt").text == "User-agent: *\nDisallow: /\n"
    assert "<loc>" not in private.get("/sitemap.xml").text
    html = private.get("/").text
    assert '<meta name="robots" content="noindex">' in html and "canonical" not in html
