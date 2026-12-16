"""TASK-017: the summary endpoint, the watchlist page and the CSP-safety of its JavaScript."""

import re
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from helpers import LOG4J, Upstream, make_client, script_tags
from sqlalchemy import Engine, text

from secbrief.storage.lifecycle import LifecycleStore
from secbrief.web.security import SECURITY_HEADERS

STATIC = Path(__file__).parents[1] / "src/secbrief/web/static"


@pytest.fixture
def up() -> Upstream:
    u = Upstream()
    u.ubuntu_status = u.redhat_status = (
        404  # no recorded distro platforms: these tests seed their own
    )
    return u


@pytest.fixture
def client(tmp_path: Path, up: Upstream) -> Iterator[TestClient]:
    yield from make_client(tmp_path, up)


def engine_of(c: TestClient) -> Engine:
    e: Engine = c.app.state.engine  # type: ignore[attr-defined]
    return e


def summaries(c: TestClient, ids: str) -> list[dict[str, object]]:
    r = c.get("/api/v1/cve/summary", params={"ids": ids})
    assert r.status_code == 200, r.text
    out: list[dict[str, object]] = r.json()["summaries"]
    return out


def mark_synced(c: TestClient, job: str) -> None:
    with engine_of(c).begin() as conn:
        conn.execute(
            text("INSERT INTO sync_run(job, started_at, finished_at, status, records_changed) "
                 "VALUES (:j, '2026-12-12T00:00:00Z', '2026-12-12T00:00:00Z', 'ok', 1)"),
            {"j": job},
        )  # fmt: skip


# --- summary endpoint --------------------------------------------------------------------------------
def test_uncached_cve_is_reported_as_not_cached_without_any_upstream_call(
    client: TestClient, up: Upstream
) -> None:
    assert summaries(client, "CVE-2024-0001") == [{"cve_id": "CVE-2024-0001", "cached": False}]
    assert not up.calls  # read-only: the endpoint never reaches an upstream source


def test_cached_cve_summary_has_every_compared_field(client: TestClient, up: Upstream) -> None:
    assert client.get(f"/cve/{LOG4J}?wait=1").status_code == 200
    calls = dict(up.calls)
    [s] = summaries(client, LOG4J)
    assert s["cached"] is True and s["state"] == "published"
    assert s["kev"] is None  # the KEV catalogue has not been synced: unknown, not "not listed"
    assert isinstance(s["epss"], float)  # the recorded per-CVE EPSS fallback response
    assert s["remediation_count"] == 0 and s["eol"] is False
    assert isinstance(s["last_modified_at"], str) and s["last_modified_at"].endswith("Z")
    assert s["refresh_due"] is False
    assert dict(up.calls) == calls  # still no upstream calls
    body = client.get("/api/v1/cve/summary", params={"ids": LOG4J}).json()
    assert body["epss_threshold"] == 0.1


def test_kev_epss_remediation_and_eol_come_from_stored_data(client: TestClient) -> None:
    client.get(f"/cve/{LOG4J}?wait=1")
    mark_synced(client, "kev_sync")
    assert summaries(client, LOG4J)[0]["kev"] is False  # synced, not listed
    store = LifecycleStore(engine_of(client))
    eol = store.ensure_platform("windows", "Windows Server", "2008-sp2")
    fine = store.ensure_platform("debian", "Debian", "12")
    with engine_of(client).begin() as c:
        c.execute(text("INSERT INTO kev(cve_id, vendor, product, date_added, due_date, known_ransomware_use,"
                       " required_action, notes) VALUES (:c, 'Apache', 'Log4j', '2021-12-10', '2021-12-24',"
                       " 'Known', 'Patch', '')"), {"c": LOG4J})  # fmt: skip
        c.execute(
            text("INSERT OR REPLACE INTO epss_latest VALUES (:c, 0.975, 0.999, '2026-12-11')"),
            {"c": LOG4J},
        )
        c.execute(text("INSERT INTO lifecycle(product, release, support_end, security_end, is_eol, source_url, origin)"
                       " VALUES ('windows-server', '2008-sp2', '2020-01-14', '2020-01-14', 1, 'https://x.example.com', 'endoflife.date')"))  # fmt: skip
        c.execute(
            text(
                "UPDATE platform SET lifecycle_id = (SELECT lifecycle_id FROM lifecycle) WHERE platform_id=:p"
            ),
            {"p": eol},
        )
        for pid, status in ((eol, "affected"), (fine, "fixed")):
            c.execute(
                text("INSERT INTO affected_platform VALUES (:c, :p, :s)"),
                {"c": LOG4J, "p": pid, "s": status},
            )
        for n in range(3):
            c.execute(text("INSERT INTO remediation(cve_id, platform_id, type, kb_number, source_id, source_url, retrieved_at)"
                           " VALUES (:c, :p, 'kb', :k, 'msrc', 'https://x.example.com', '2026-12-12T00:00:00Z')"),
                      {"c": LOG4J, "p": fine, "k": str(n)})  # fmt: skip
    [s] = summaries(client, LOG4J)
    assert (s["kev"], s["kev_date_added"], s["epss"]) == (True, "2021-12-10", 0.975)
    assert s["remediation_count"] == 3 and s["eol"] is True


def test_eol_flag_ignores_platforms_the_cve_does_not_affect(client: TestClient) -> None:
    client.get(f"/cve/{LOG4J}?wait=1")
    store = LifecycleStore(engine_of(client))
    pid = store.ensure_platform("windows", "Windows Server", "2008-sp2")
    with engine_of(client).begin() as c:
        c.execute(text("INSERT INTO lifecycle(product, release, security_end, is_eol, source_url, origin) VALUES"
                       " ('windows-server', '2008-sp2', '2020-01-14', 1, 'https://x.example.com', 'endoflife.date')"))  # fmt: skip
        c.execute(text("UPDATE platform SET lifecycle_id = (SELECT lifecycle_id FROM lifecycle)"))
        c.execute(
            text("INSERT INTO affected_platform VALUES (:c, :p, 'not_affected')"),
            {"c": LOG4J, "p": pid},
        )
    assert summaries(client, LOG4J)[0]["eol"] is False


def test_refresh_due_turns_true_when_the_cached_record_is_stale(
    client: TestClient, up: Upstream
) -> None:
    client.get(f"/cve/{LOG4J}?wait=1")
    with engine_of(client).begin() as c:
        c.execute(text("UPDATE cve_source SET retrieved_at='2020-01-01T00:00:00Z'"))
    client.app.state.lookup._attempts.clear()  # type: ignore[attr-defined]  # noqa: SLF001
    calls = dict(up.calls)
    assert summaries(client, LOG4J)[0]["refresh_due"] is True
    assert dict(up.calls) == calls  # reporting staleness does not refresh anything


# --- validation ----------------------------------------------------------------------------------------
def test_ids_are_normalised_deduplicated_and_ordered(client: TestClient) -> None:
    got = summaries(client, " cve-2024-0002 ,CVE-2024-0001,CVE-2024-0002,, ")
    assert [s["cve_id"] for s in got] == ["CVE-2024-0002", "CVE-2024-0001"]


def test_exactly_fifty_ids_are_accepted_and_fifty_one_are_rejected(client: TestClient) -> None:
    ids = [f"CVE-2024-{n:04d}" for n in range(1000, 1051)]
    assert len(summaries(client, ",".join(ids[:50]))) == 50
    r = client.get("/api/v1/cve/summary", params={"ids": ",".join(ids)})
    assert r.status_code == 400 and r.json()["error"] == "invalid_request"
    assert "at most 50" in r.json()["detail"]
    assert (
        client.get(
            "/api/v1/cve/summary", params={"ids": ",".join(ids[:50]) + ",CVE-2024-0001"}
        ).status_code
        == 400
    )


@pytest.mark.parametrize(
    "ids",
    ["", " , ,", "nope", "CVE-2024-1", "CVE-2024-0001,<script>", "CVE-2024-0001;DROP", "../x"],
)
def test_missing_or_invalid_ids_are_rejected(client: TestClient, ids: str) -> None:
    r = client.get("/api/v1/cve/summary", params={"ids": ids})
    assert r.status_code == 400 and r.json()["error"] == "invalid_request"


def test_summary_is_not_mistaken_for_a_cve_id_and_the_cve_api_still_works(
    client: TestClient,
) -> None:
    assert (
        client.get("/api/v1/cve/summary").status_code == 400
    )  # our validation, not "invalid CVE id"
    assert "'ids'" in client.get("/api/v1/cve/summary").json()["detail"]
    assert client.get(f"/api/v1/cve/{LOG4J}").status_code == 200


# --- pages and JavaScript ----------------------------------------------------------------------------------
def test_watchlist_page_has_no_inline_script_and_keeps_the_csp(client: TestClient) -> None:
    r = client.get("/watchlist")
    assert r.status_code == 200 and "Stored only in this browser" in r.text
    tags = script_tags(r.text)
    assert (
        tags
        and all("src" in t for t in tags)
        and any(t.get("src") == "/static/watchlist.js" for t in tags)
    )
    assert (
        not re.search(r"\son[a-z]+=", r.text) and "javascript:" not in r.text
    )  # no inline handlers
    assert r.headers["content-security-policy"] == SECURITY_HEADERS["Content-Security-Policy"]
    assert "set-cookie" not in r.headers and "0.1" in r.text  # the server-rendered EPSS threshold
    for needle in ("watch-export", "watch-import", "watch-seen-all", "<noscript>"):
        assert needle in r.text
    assert client.post("/watchlist").status_code == 405  # the server accepts no watchlist data


def test_cve_page_has_the_star_and_loads_the_module(client: TestClient) -> None:
    html = client.get(f"/cve/{LOG4J}?wait=1").text
    assert (
        f'id="watch-toggle" type="button" data-cve="{LOG4J}"' in html
        and 'aria-pressed="false"' in html
    )
    assert "hidden" in html.split('id="watch-toggle"')[1].split(">")[0]  # shown by the script only
    assert all("src" in t for t in script_tags(html)) and "/static/watchlist.js" in html
    assert 'role="status"' in html  # announcements for assistive technology


def test_navigation_links_to_the_watchlist(client: TestClient) -> None:
    assert 'href="/watchlist"' in client.get("/").text


@pytest.mark.parametrize("name", ["watchlist.js", "watchlist-core.js"])
def test_javascript_is_served_same_origin_and_avoids_dangerous_apis(
    client: TestClient, name: str
) -> None:
    r = client.get(f"/static/{name}")
    assert r.status_code == 200 and "javascript" in r.headers["content-type"]
    src = r.text
    for banned in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "eval(",
        "new Function",
        "document.write",
        "document.cookie",
        "sessionStorage",
        "XMLHttpRequest",
    ):
        assert banned not in src, banned
    assert not re.search(r"https?://", src)  # no external addresses
    assert "secbrief.watchlist.v2" in (STATIC / "watchlist-core.js").read_text()
    assert "localStorage" in (STATIC / "watchlist.js").read_text()


def test_only_the_documented_keys_are_used_for_storage() -> None:
    js = (STATIC / "watchlist.js").read_text() + (STATIC / "watchlist-core.js").read_text()
    # v2 is the only key written; v1 is read once and removed by the migration, never written.
    assert sorted(set(re.findall(r"""secbrief\.[a-z.0-9]+""", js))) == [
        "secbrief.watchlist.v1",
        "secbrief.watchlist.v2",
    ]
    assert "setItem(KEY" in js and "setItem(LEGACY_KEY" not in js


def test_watchlist_page_has_the_keyword_section_and_search_has_the_watch_button(
    client: TestClient, up: Upstream
) -> None:
    html = client.get("/watchlist").text
    for needle in (
        'id="watch-kw-form"',
        'id="watch-kw-rows"',
        'id="watch-kw-input"',
        'id="watch-kw-index"',  # the building / stale notice (TASK-041)
        "NVD CVE list kept on this site",
    ):
        assert needle in html, needle
    assert "refreshed from NVD" not in html  # nothing is fetched per keyword any more
    page = client.get("/search", params={"q": "meraki"}).text
    assert 'id="watch-keyword"' in page and 'data-keyword="meraki"' in page
    assert "/static/watchlist.js" in page and not re.search(r"<script(?![^>]* src=)", page)
    assert 'id="watch-keyword"' not in client.get("/search", params={"q": "CVE-2021-44228"}).text
    assert 'id="watch-keyword"' not in client.get("/search").text
