import re
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from helpers import LOG4J, Upstream, make_client
from sqlalchemy import text

from secbrief.config import Settings
from secbrief.services.lookup import LookupService
from secbrief.web.security import SECURITY_HEADERS


@pytest.fixture
def up() -> Upstream:
    return Upstream()


@pytest.fixture
def client(tmp_path: Path, up: Upstream) -> Iterator[TestClient]:
    yield from make_client(tmp_path, up)


def test_dashboard_has_header_search_and_no_lookup_form_or_cards(client: TestClient) -> None:
    r = client.get("/")
    assert r.status_code == 200
    assert 'action="/search"' in r.text and 'id="site-q"' in r.text and 'for="site-q"' in r.text
    assert 'action="/lookup"' not in r.text and 'class="cards"' not in r.text
    assert (
        "Vulnerability <span" in r.text
        and 'class="panel c-red"' in r.text
        and 'class="panel c-blue"' in r.text
    )
    for name in SECURITY_HEADERS:
        assert name.lower() in r.headers


def test_a_cached_cve_page_reads_the_record_once(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The page used to read the whole record twice before deciding nothing was due (audit)."""
    assert client.get(f"/cve/{LOG4J}?wait=1").status_code == 200  # fetch and store it all
    calls: list[str] = []
    original = LookupService.view

    def counting(self: LookupService, cve_id: str) -> object:
        calls.append(cve_id)
        return original(self, cve_id)

    monkeypatch.setattr(LookupService, "view", counting)
    assert client.get(f"/cve/{LOG4J}").status_code == 200
    assert calls == [LOG4J]


@pytest.mark.parametrize("raw", ["cve-2021-44228", "  CVE-2021-44228 ", "CVE-2021-44228"])
def test_lookup_redirects_to_canonical_url(client: TestClient, raw: str) -> None:
    r = client.get("/lookup", params={"cve": raw}, follow_redirects=False)
    assert (r.status_code, r.headers["location"]) == (303, "/cve/CVE-2021-44228")


@pytest.mark.parametrize(
    "raw", ["", "CVE-1-1", "CVE-2021-12", "<script>", "../etc/passwd", "CVE-2021-1234;x"]
)
def test_invalid_ids_return_400_with_help(client: TestClient, raw: str, up: Upstream) -> None:
    for r in (client.get("/lookup", params={"cve": raw}), client.get("/cve/" + (raw or "x"))):
        assert r.status_code in (400, 404)  # path-traversal-ish ids may not route at all
        if r.status_code == 400:
            assert "Invalid CVE ID" in r.text or "Invalid parameter" in r.text
    assert not up.calls  # nothing reached upstream


def test_page_renders_canonical_first_then_nvd_loads_progressively(
    client: TestClient, up: Upstream
) -> None:
    r = client.get(f"/cve/{LOG4J}")
    assert r.status_code == 200 and "Apache Log4j2" in r.text
    assert (up.calls["cve.org"], up.calls["nvd"]) == (
        1,
        0,
    )  # NVD is left to the HTMX section request
    assert f'hx-get="/cve/{LOG4J}/section/nvd"' in r.text and 'hx-trigger="load"' in r.text
    assert f'href="/cve/{LOG4J}?wait=1"' in r.text  # works without JavaScript
    assert "The CNA did not publish a CVSS score" in r.text
    assert "CWE-502" in r.text and "https://logging.apache.org/log4j/2.x/security.html" in r.text
    assert "https://www.cve.org/CVERecord?id=CVE-2021-44228" in r.text and "retrieved" in r.text

    part = client.get(f"/cve/{LOG4J}/section/nvd")
    assert part.status_code == 200 and "<html" not in part.text  # a fragment, not a page
    assert "10.0" in part.text and "Critical" in part.text and "CWE-917" in part.text
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" in part.text
    assert (up.calls["cve.org"], up.calls["nvd"]) == (1, 1)

    again = client.get(f"/cve/{LOG4J}")  # now fully cached
    assert "hx-get" not in again.text and "10.0" in again.text
    assert (up.calls["cve.org"], up.calls["nvd"]) == (1, 1)


def test_every_section_states_its_source_and_retrieval_time(client: TestClient) -> None:
    html = client.get(f"/cve/{LOG4J}?wait=1").text
    chunks = html.split("<h2")[1:]
    assert [c.split("<", 2)[0].split(">", 1)[1] for c in chunks] == [
        "Overview", "Severity", "Exploitation", "Affected platforms and remediation",
        "Affected products (from the CNA)", "Weaknesses (CNA)", "References",
    ]  # fmt: skip
    for chunk in chunks:
        assert "Source:" in chunk and ("retrieved" in chunk or "not yet synced" in chunk)
    assert chunks[1].count("Source:") == 2  # CNA score (CVE.org) and the NVD block
    assert chunks[2].count("Source:") == 2  # KEV and EPSS


def test_wait_mode_renders_everything_in_one_response(client: TestClient) -> None:
    r = client.get(f"/cve/{LOG4J.lower()}?wait=1")
    assert r.status_code == 200 and "hx-get" not in r.text
    assert "10.0" in r.text and "Critical" in r.text and "NVD analysis" in r.text


def test_nvd_backlog_message(client: TestClient) -> None:
    r = client.get("/cve/CVE-2026-120011?wait=1")
    assert "4.3" in r.text and "Medium" in r.text and "Score from the CNA (sap)" in r.text
    assert "NVD has not yet published its own score" in r.text


def test_rejected_banner(client: TestClient) -> None:
    r = client.get("/cve/CVE-2016-1000014?wait=1")
    assert "Rejected." in r.text and "DO NOT USE" in r.text


def test_unknown_cve_is_404_page_and_json(client: TestClient, up: Upstream) -> None:
    page = client.get("/cve/CVE-2099-99999")
    assert page.status_code == 404 and "CVE not found in the CVE List" in page.text
    api = client.get("/api/v1/cve/CVE-2099-99999")
    assert api.status_code == 404 and api.json()["error"] == "not_found"
    assert "nvd" not in up.calls


def test_section_for_uncached_cve_never_queries_nvd(client: TestClient, up: Upstream) -> None:
    assert client.get(f"/cve/{LOG4J}/section/nvd").status_code == 404
    assert not up.calls


def test_upstream_down_without_cache_is_503(tmp_path: Path, up: Upstream) -> None:
    up.cve_status = 503
    for c in make_client(tmp_path, up):
        assert c.get(f"/cve/{LOG4J}").status_code == 503
        r = c.get(f"/api/v1/cve/{LOG4J}")
        assert r.status_code == 503 and r.json()["error"] == "upstream_unavailable"


def test_nvd_down_degrades_only_the_nvd_section(tmp_path: Path, up: Upstream) -> None:
    up.nvd_status = 503
    for c in make_client(tmp_path, up):
        r = c.get(f"/cve/{LOG4J}?wait=1")
        assert r.status_code == 200 and "Apache Log4j2" in r.text
        assert "Source unavailable." in r.text and "No NVD score is available" in r.text


def test_stale_and_busy_messages(tmp_path: Path, up: Upstream) -> None:
    for c in make_client(tmp_path, up):
        assert c.get(f"/cve/{LOG4J}?wait=1").status_code == 200
        svc, engine = c.app.state.lookup, c.app.state.engine  # type: ignore[attr-defined]
        with engine.begin() as conn:
            conn.execute(
                text("UPDATE cve_source SET status='error', error='busy' WHERE source_id='nvd'")
            )
        svc._attempts[(LOG4J, "nvd")] = (
            svc._now()
        )  # inside the retry back-off: show state, don't refetch
        part = c.get(f"/cve/{LOG4J}/section/nvd").text
        assert (
            "Source busy: showing cached data from" in part and "10.0" in part
        )  # cached data kept
        with engine.begin() as conn:
            conn.execute(text("UPDATE cve_source SET error='HTTP 503' WHERE source_id='nvd'"))
        part = c.get(f"/cve/{LOG4J}/section/nvd").text
        assert "Source unavailable: showing cached data from" in part
        assert "Some sections show cached data" in c.get(f"/cve/{LOG4J}").text


def test_hostile_vendor_content_is_inert(tmp_path: Path, up: Upstream) -> None:
    for c in make_client(tmp_path, up):
        assert c.get(f"/cve/{LOG4J}?wait=1").status_code == 200
        with c.app.state.engine.begin() as conn:  # type: ignore[attr-defined]
            conn.execute(
                text("UPDATE cve SET description=:d, cna=:n WHERE cve_id=:i"),
                {
                    "d": "<script>alert(1)</script><img src=x onerror=alert(1)>",
                    "n": "<b>x</b>",
                    "i": LOG4J,
                },
            )
            conn.execute(
                text(
                    "INSERT INTO cve_reference(cve_id,url,tags,source) VALUES (:i,'javascript:alert(1)','<i>t</i>','x')"
                ),
                {"i": LOG4J},
            )
        body = c.get(f"/cve/{LOG4J}").text
        assert "<script>alert" not in body and "&lt;script&gt;" in body and "<img src=x" not in body
        assert "&lt;b&gt;x&lt;/b&gt;" in body and "<i>t</i>" not in body
        assert (
            'href="javascript:' not in body and "javascript:alert(1)" in body
        )  # shown as text only


def test_miss_limit_counts_only_upstream_lookups(tmp_path: Path, up: Upstream) -> None:
    for c in make_client(tmp_path, up, lookup_miss_limit_per_min=2):
        assert c.get(f"/cve/{LOG4J}?wait=1").status_code == 200  # miss 1
        for _ in range(5):
            assert c.get(f"/cve/{LOG4J}").status_code == 200  # cached: not counted
        assert c.get("/cve/CVE-2026-120011?wait=1").status_code == 200  # miss 2
        r = c.get("/cve/CVE-2016-1000014")  # miss 3
        assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
        j = c.get("/api/v1/cve/CVE-2016-1000014")
        assert j.status_code == 429 and j.json()["error"] == "rate_limited"


def test_api_shape(client: TestClient) -> None:
    r = client.get(f"/api/v1/cve/{LOG4J.lower()}")
    assert r.status_code == 200
    d = r.json()
    assert (
        d["cve_id"] == LOG4J
        and d["state"] == "published"
        and d["cna"] == "apache"
        and d["stale"] is False
    )
    assert d["published_at"] == "2021-12-10T00:00:00Z" and d["cached_at"].endswith("Z")
    assert [(m["source"], m["base_score"]) for m in d["metrics"]] == [("nvd", 10.0)]
    assert len(d["references"]) == 53 and {w["cwe_id"] for w in d["cwes"]} >= {"CWE-502", "CWE-917"}
    for sid in ("cve.org", "nvd"):
        s = d["source_status"][sid]
        assert (
            s["status"] == "ok"
            and s["source_url"].startswith("https://")
            and s["retrieved_at"].endswith("Z")
        )
    assert client.get("/api/v1/cve/nope").json()["error"] == "invalid_request"


def test_display_timezone_applied(tmp_path: Path, up: Upstream) -> None:
    for c in make_client(tmp_path, up, display_tz="Australia/Brisbane"):
        assert "AEST" in c.get(f"/cve/{LOG4J}").text
    for c in make_client(tmp_path / "u", up):
        assert re.search(r"\bUTC\b", c.get(f"/cve/{LOG4J}").text)


def test_api_key_never_appears_in_responses_or_repr(tmp_path: Path, up: Upstream) -> None:
    s = replace(Settings(data_dir=tmp_path), nvd_api_key="S3CRET-KEY")
    assert "S3CRET-KEY" not in repr(s)
    for c in make_client(tmp_path, up, nvd_api_key="S3CRET-KEY"):
        bodies = [
            c.get(f"/cve/{LOG4J}?wait=1").text,
            c.get(f"/api/v1/cve/{LOG4J}").text,
            c.get("/nope").text,
        ]
        assert not any("S3CRET-KEY" in b for b in bodies)


def test_security_headers_and_no_inline_script_on_cve_page(client: TestClient) -> None:
    r = client.get(f"/cve/{LOG4J}")
    for name, value in SECURITY_HEADERS.items():
        assert r.headers[name] == value
    assert re.search(r"<script(?![^>]*\bsrc=)", r.text) is None
    assert re.search(r"\son[a-z]+\s*=", r.text) is None and "style=" not in r.text


# --- platform filter (TASK-036) ---------------------------------------------------------------------------------------
def _families(html: str) -> list[str]:
    return re.findall(r'class="platform-family">\s*<h3>([^<]+)</h3>', html)


def test_platform_filter_shows_only_the_chosen_families(client: TestClient) -> None:
    every = _families(client.get(f"/cve/{LOG4J}?wait=1").text)
    assert {"Windows", "Debian family", "Red Hat family"} <= set(every)
    assert "SUSE" not in every  # SUSE has no rows: folded into the one-line summary, not a card
    r = client.get(f"/cve/{LOG4J}?wait=1&platform=windows,redhat")
    assert r.status_code == 200
    assert _families(r.text) == ["Red Hat family", "Windows"]  # families with rows come first
    assert "Hidden by your choice" in r.text and "Debian family" in r.text.split("Hidden by")[1]
    assert r.text.count("Show all platforms") == 1 and f'href="/cve/{LOG4J}">Show all' in r.text
    # vendor text follows its family: Microsoft and Red Hat stay, nothing else is added
    assert "Microsoft exploitability assessment" in r.text and "Mitigations (Red Hat)" in r.text


def test_platform_filter_hides_vendor_text_of_hidden_families(client: TestClient) -> None:
    html = client.get(f"/cve/{LOG4J}?wait=1&platform=debian").text
    assert _families(html) == ["Debian family"]
    assert "Microsoft exploitability assessment" not in html and "Mitigations (Red Hat)" not in html


def test_platform_filter_accepts_repeated_parameters_like_a_form_sends(client: TestClient) -> None:
    html = client.get(f"/cve/{LOG4J}?wait=1&platform=debian&platform=alpine").text
    assert _families(html) == ["Debian family", "Alpine Linux"]
    assert 'value="debian" checked' in html and 'value="windows" checked' not in html
    # a family folded into the summary still shows when the URL asks for it by name
    assert "SUSE" in _families(client.get(f"/cve/{LOG4J}?wait=1&platform=suse").text)


def test_without_a_filter_every_family_shows_and_the_form_is_all_checked(
    client: TestClient,
) -> None:
    html = client.get(f"/cve/{LOG4J}?wait=1").text
    assert "Hidden by your choice" not in html and "Show all platforms" not in html
    assert html.count('name="platform" type="checkbox"') >= 4  # families with something to show
    assert 'name="platform" type="checkbox" value="windows" checked' in html


@pytest.mark.parametrize("bad", ["windows,nope", "<script>", "../x", "all", "windows;debian"])
def test_unknown_platform_is_a_400_on_page_and_section(
    client: TestClient, up: Upstream, bad: str
) -> None:
    for path in (f"/cve/{LOG4J}?wait=1", f"/cve/{LOG4J}/section/platforms"):
        r = client.get(path, params={"platform": bad})
        assert r.status_code == 400 and "platform" in r.text and "accepts" in r.text
        assert "<script>" not in r.text


def test_platform_choice_is_kept_by_the_progressive_load_and_the_no_js_link(
    client: TestClient,
) -> None:
    r = client.get(f"/cve/{LOG4J}?platform=windows,redhat")
    assert f'hx-get="/cve/{LOG4J}/section/platforms?platform=windows,redhat"' in r.text
    platforms_box = r.text.split('id="platforms"')[1].split("</section>")[0]
    assert f'href="/cve/{LOG4J}?wait=1&amp;platform=windows,redhat"' in platforms_box
    sec = client.get(f"/cve/{LOG4J}/section/platforms?platform=windows,redhat").text
    assert _families(sec) == ["Red Hat family", "Windows"]  # families with rows come first


def test_filtered_cve_page_is_noindex_only_when_filtered(tmp_path: Path, up: Upstream) -> None:
    for c in make_client(tmp_path, up, public_url="https://sec.example"):
        plain = c.get(f"/cve/{LOG4J}?wait=1").text
        filtered = c.get(f"/cve/{LOG4J}?wait=1&platform=windows").text
        assert 'content="noindex' not in plain
        assert '<meta name="robots" content="noindex,follow">' in filtered


# --- verdict strip, jump list, colour meaning, status (TASK-029) -----------------------------------------------------
STATIC = Path(__file__).resolve().parent.parent / "src/secbrief/web/static"


def test_verdict_strip_summarises_the_cve_from_page_data(client: TestClient) -> None:
    html = client.get(f"/cve/{LOG4J}?wait=1").text
    strip = html.split('<dl class="verdict"')[1].split("</dl>")[0]
    assert "<dt>Severity</dt>" in strip and 'class="sev sev-critical"' in strip and "10.0" in strip
    assert '<abbr title="CISA Known Exploited Vulnerabilities catalogue">KEV</abbr>' in strip
    assert "Exploited in the wild" in strip or "Not listed" in strip or "Not synced yet" in strip
    assert "<dt>Platforms</dt>" in strip and "listed" in strip


def test_verdict_strip_says_not_scored_and_loading_honestly(
    client: TestClient, up: Upstream
) -> None:
    html = client.get(f"/cve/{LOG4J}").text  # progressive: platforms have not loaded yet
    strip = html.split('<dl class="verdict"')[1].split("</dl>")[0]
    assert (
        'href="#platforms-h">See section 4</a>' in strip
    )  # no claim that goes stale after the swap
    assert "Loading below" not in strip


def test_jump_list_targets_exist_and_headings_are_numbered(client: TestClient) -> None:
    html = client.get(f"/cve/{LOG4J}?wait=1").text
    nav = html.split('aria-label="On this page"')[1].split("</nav>")[0]
    targets = re.findall(r'href="#([a-z-]+)"', nav)
    assert targets[:4] == ["overview-h", "scores-h", "exploit-h", "platforms-h"]
    for t in targets:
        assert f'id="{t}"' in html, t
    numbers = re.findall(r'<h2 id="[a-z-]+" data-n="(\d)">', html)
    assert numbers == [str(n) for n in range(1, len(numbers) + 1)]  # 1, 2, 3 ... with no gaps
    assert [re.match(r"\s*(\d)\.", x).group(1) for x in re.findall(r">([^<]*)</a>", nav)] == numbers  # type: ignore[union-attr]


def test_progressive_platforms_placeholder_has_the_heading_the_jump_list_points_at(
    client: TestClient,
) -> None:
    html = client.get(f"/cve/{LOG4J}").text
    assert '<h2 id="platforms-h" data-n="4">' in html and 'data-label="affected platforms"' in html


def test_cve_id_heading_is_plain_and_abbreviations_are_defined(client: TestClient) -> None:
    html = client.get(f"/cve/{LOG4J}?wait=1").text
    assert f"<h1>{LOG4J}</h1>" in html and 'class="accent"' not in html.split("</h1>")[0]
    assert '<abbr title="CVE Numbering Authority">CNA</abbr>' in html
    assert 'title="Exploit Prediction Scoring System' in html


def test_status_line_and_lazy_loading_scripts_are_wired(client: TestClient) -> None:
    html = client.get(f"/cve/{LOG4J}").text
    assert (
        'id="section-status"' in html and 'role="status"' in html and 'aria-live="polite"' in html
    )
    assert '<script src="/static/sections.js" defer></script>' in html
    assert 'data-label="NVD analysis"' in html and 'class="load-msg"' in html
    # the text that the script rewrites on failure is separate from the no-JavaScript fallback link
    assert re.search(
        r'<span class="load-text">Loading NVD data…</span> <a href="/cve/[^"]+\?wait=1', html
    )
    for name in ("sections.js", "regions.js"):
        assert client.get(f"/static/{name}").status_code == 200
    assert '<script src="/static/regions.js" defer></script>' in client.get("/").text


def test_search_has_no_deferred_section_so_it_loads_no_status_script(client: TestClient) -> None:
    html = client.get("/search?q=log4j").text  # the NVD group is rendered in the page (TASK-041)
    assert 'id="section-status"' not in html and "sections.js" not in html


def test_only_the_kev_notice_is_loud_red() -> None:
    css = (STATIC / "app.css").read_text()
    kev = re.search(r"\.notice\.kev \{([^}]*)\}", css).group(1)  # type: ignore[union-attr]
    eol = re.search(r"\.notice\.eol \{([^}]*)\}", css).group(1)  # type: ignore[union-attr]
    assert "var(--red)" in kev and "box-shadow" in kev
    assert "var(--red)" not in eol and "box-shadow" not in eol  # end-of-life is muted
    assert ".notice.kev, .notice.eol" not in css


def test_scripts_for_status_and_regions_set_text_only_and_have_no_handlers_inline() -> None:
    for name in ("sections.js", "regions.js"):
        js = (STATIC / name).read_text()
        assert "innerHTML" not in js and "insertAdjacentHTML" not in js and "eval(" not in js
    assert "htmx:responseError" in (STATIC / "sections.js").read_text()


def test_watchlist_buttons_name_their_row_and_focus_is_kept() -> None:
    js = (STATIC / "watchlist.js").read_text()
    assert 'b.setAttribute("aria-label", `${label} ${what}`)' in js
    assert (
        js.count("refocus(") >= 5
    )  # defined once, used by Mark seen and Remove for CVEs and keywords
    assert 'button("Remove", () => {' in js and "e.cve_id)," in js and "keyword ${k.keyword}" in js


# --- nothing affected: one line, but only when every source answered -----------------------------------------------
NO_PLATFORMS = "CVE-2026-120011"  # the mock upstreams list no platform for it


def _platform_box(html: str) -> str:
    return html.split('<section id="platforms"')[1].split("</section>")[0]


def _mark_mirrors_synced(c: TestClient) -> None:
    engine = c.app.state.engine  # type: ignore[attr-defined]
    with engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE cve_source SET status='ok', error=NULL, retrieved_at=:t "
                "WHERE source_id IN ('debian','alpine','amazon')"
            ),
            {"t": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")},
        )


def test_no_affected_platforms_collapses_to_one_line_when_every_source_answered(
    client: TestClient,
) -> None:
    client.get(f"/cve/{NO_PLATFORMS}?wait=1")
    _mark_mirrors_synced(client)
    box = _platform_box(client.get(f"/cve/{NO_PLATFORMS}?wait=1").text)
    assert "No affected platforms found" in box and "<summary>Sources checked</summary>" in box
    assert "has no entry for this CVE" not in box and "platform-filter" not in box  # no seven cards
    assert box.count("<li>") == 8 and "retrieved" in box  # every source is still listed, with times
    assert 'id="platforms-h" data-n="4"' in box  # the jump list target is kept


def test_no_affected_platforms_keeps_the_detail_when_a_source_has_not_answered(
    client: TestClient,
) -> None:
    box = _platform_box(client.get(f"/cve/{NO_PLATFORMS}?wait=1").text)  # mirrors are not synced
    assert "No affected platforms found" not in box
    assert "not synced yet" in box or "unavailable" in box.lower() or "has no entry" in box


def test_a_cve_with_platforms_is_never_collapsed(client: TestClient) -> None:
    box = _platform_box(client.get(f"/cve/{LOG4J}?wait=1").text)
    assert "No affected platforms found" not in box and "platform-family" in box
