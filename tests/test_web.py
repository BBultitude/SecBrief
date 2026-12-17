import json
import logging
import re
from collections.abc import Iterator
from dataclasses import replace
from ipaddress import ip_network
from pathlib import Path

import pytest
from fastapi import Query, Request
from fastapi.testclient import TestClient

from secbrief.config import Settings
from secbrief.logging_config import JsonFormatter
from secbrief.web.app import create_app
from secbrief.web.clientip import client_ip
from secbrief.web.errors import RateLimited
from secbrief.web.ratelimit import MAX_TRACKED_CLIENTS, RateLimiter, enforce_lookup_miss
from secbrief.web.sanitise import sanitise_html
from secbrief.web.security import SECURITY_HEADERS

HOSTILE = (
    "<script>alert(1)</script><img src=x onerror=alert(1)>"
    '<a href="javascript:alert(1)" onclick="evil()">click</a>'
    '<a href="https://example.com/x" style="x:y">ok</a><ul><li><code>keep</code></li></ul>'
    "<iframe src=//evil></iframe><!-- c -->"
)


def make_client(tmp_path: Path, **kw: object) -> Iterator[TestClient]:
    settings = replace(Settings(data_dir=tmp_path), **kw)  # type: ignore[arg-type]
    app = create_app(settings)

    @app.get("/_hostile")
    def hostile(request: Request) -> object:
        tpl = app.state.templates.env.from_string(
            "<p id=a>{{ t }}</p><div id=b>{{ t|vendor_html }}</div>"
        )
        from fastapi.responses import HTMLResponse

        return HTMLResponse(tpl.render(t=HOSTILE))

    @app.get("/_miss")
    def miss(request: Request) -> dict[str, bool]:
        enforce_lookup_miss(request)
        return {"ok": True}

    @app.get("/api/v1/_boom")
    def boom() -> None:
        raise RuntimeError("secret internal detail /etc/passwd")

    @app.get("/_boom")
    def boom_html() -> None:
        raise RuntimeError("secret internal detail /etc/passwd")

    @app.get("/api/v1/_q")
    def q(n: int = Query()) -> dict[str, int]:
        return {"n": n}

    with TestClient(app, raise_server_exceptions=False, client=("203.0.113.9", 5000)) as c:
        yield c


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    yield from make_client(tmp_path)


# --- headers ----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path", ["/healthz", "/nope", "/api/v1/nope", "/_hostile", "/static/app.css"]
)
def test_all_responses_carry_security_headers(client: TestClient, path: str) -> None:
    r = client.get(path)
    for name, value in SECURITY_HEADERS.items():
        assert r.headers[name] == value
    csp = r.headers["content-security-policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp
    assert csp == (  # the exact string fixed by Design-v3 section 10
        "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; "
        "form-action 'self'"
    )


def test_headers_on_errors_429_and_500(tmp_path: Path) -> None:
    for c in make_client(tmp_path, rate_limit_per_min=1):
        assert c.get("/_boom").status_code in (500, 429)  # first request may consume the budget
        for resp in (c.get("/_boom"), c.get("/healthz")):
            assert resp.headers["content-security-policy"]


def test_no_inline_script_or_external_asset_in_pages(client: TestClient) -> None:
    html = client.get("/nope").text
    assert re.search(r"<script(?![^>]*\bsrc=)", html) is None
    assert re.search(r"\son[a-z]+\s*=", html) is None and "style=" not in html
    refs = re.findall(r'(?:src|href)="([^"]+)"', html)
    assert refs and all(r.startswith(("/", "#")) for r in refs)  # no external asset
    css = client.get("/static/app.css").text
    assert "@import" not in css and "http" not in css
    assert client.get("/static/vendor/htmx.min.js").status_code == 200


# --- sanitisation / escaping --------------------------------------------------------------------
def test_hostile_content_is_inert(client: TestClient) -> None:
    body = client.get("/_hostile").text
    escaped, sanitised = body.split("<div id=b>")
    assert "<script" not in escaped and "&lt;script&gt;" in escaped  # autoescape
    for bad in ("<script", "onerror", "onclick", "javascript:", "<iframe", "style=", "<img"):
        assert bad not in sanitised
    assert 'href="https://example.com/x"' in sanitised and "noopener" in sanitised
    assert "<ul><li><code>keep</code></li></ul>" in sanitised


def test_sanitise_html_handles_empty() -> None:
    assert sanitise_html("") == ""


# --- errors -----------------------------------------------------------------------------------
def test_error_formats(client: TestClient) -> None:
    r = client.get("/api/v1/nope")
    assert (r.status_code, r.json()["error"]) == (404, "not_found")
    r = client.get("/api/v1/_q?n=abc")
    assert r.status_code == 400 and r.json() == {
        "error": "invalid_request",
        "detail": "Invalid parameter: query.n",
    }
    assert "abc" not in r.text  # submitted value is never echoed
    r = client.post("/healthz")
    assert r.status_code == 405 and "allow" in r.headers
    page = client.get("/nope")
    assert page.status_code == 404 and "text/html" in page.headers["content-type"]
    assert "Not found" in page.text


def test_error_pages_say_what_to_do_and_hide_a_bare_framework_detail(client: TestClient) -> None:
    html = client.get("/nope").text  # 404: the framework's own "Not Found" is not shown as text
    assert "Page not found" in html and "Something went wrong" not in html
    assert "<p>Not Found</p>" not in html and "search box at the top of the page" in html
    html = client.get("/search", params={"q": "x" * 201}).text  # 400: names the problem and the fix
    assert "Check what you entered" in html and "at most 200 characters" in html
    assert (
        "Check the address or the text you entered" in html and "Something went wrong" not in html
    )
    html = client.get("/_boom").text  # 500 keeps the plain heading
    assert "Something went wrong" in html


@pytest.mark.parametrize("path", ["/api/v1/_boom", "/_boom"])
def test_stack_traces_never_exposed(client: TestClient, path: str) -> None:
    r = client.get(path)
    assert r.status_code == 500
    assert "Traceback" not in r.text and "secret internal detail" not in r.text
    assert "/etc/passwd" not in r.text


# --- rate limits ------------------------------------------------------------------------------
def test_per_ip_limit_returns_429_with_retry_after(tmp_path: Path) -> None:
    for c in make_client(tmp_path, rate_limit_per_min=3):
        codes = [c.get("/nope").status_code for _ in range(4)]
        assert codes == [404, 404, 404, 429]
        r = c.get("/api/v1/nope")
        assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
        body = r.json()
        assert body["error"] == "rate_limited" and body["retry_after"] == int(
            r.headers["retry-after"]
        )
        html = c.get("/nope")
        assert html.status_code == 429 and "Too many requests" in html.text
        assert c.get("/healthz").status_code == 200  # health checks are exempt
        assert c.get("/static/app.css").status_code == 200  # static assets are exempt


def test_cache_miss_lookup_limit(tmp_path: Path) -> None:
    for c in make_client(tmp_path, lookup_miss_limit_per_min=2):
        assert [c.get("/_miss").status_code for _ in range(3)] == [200, 200, 429]
        r = c.get("/_miss")
        assert int(r.headers["retry-after"]) >= 1
        assert c.get("/healthz").status_code == 200  # other traffic unaffected


def test_limits_are_per_client(tmp_path: Path) -> None:
    for c in make_client(tmp_path, rate_limit_per_min=1):
        assert c.get("/nope").status_code == 404
        assert c.get("/nope").status_code == 429
        assert (
            c.get("/nope", headers={"X-Forwarded-For": "198.51.100.1"}).status_code == 429
        )  # ignored header


def test_limiter_window_and_memory_bound() -> None:
    t = [0.0]
    lim = RateLimiter(1, clock=lambda: t[0])
    assert lim.check("a") is None
    assert lim.check("a") == 60
    t[0] = 60
    assert lim.check("a") is None
    for i in range(MAX_TRACKED_CLIENTS + 50):
        lim.check(f"ip{i}")
    assert len(lim._clients) <= MAX_TRACKED_CLIENTS


def test_raise_rate_limited_type() -> None:
    assert RateLimited(3).retry_after == 3


# --- client IP --------------------------------------------------------------------------------
PROXIES = (ip_network("10.0.0.0/8"), ip_network("2001:db8::/32"))


def s(header: str = "CF-Connecting-IP", proxies: tuple[object, ...] = PROXIES) -> Settings:
    return Settings(client_ip_header=header, trusted_proxies=proxies)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("peer", "headers", "settings", "expected"),
    [
        (
            "203.0.113.9",
            {"CF-Connecting-IP": "1.2.3.4"},
            s(),
            "203.0.113.9",
        ),  # spoof from untrusted
        ("10.1.2.3", {"CF-Connecting-IP": "1.2.3.4"}, s(), "1.2.3.4"),  # trusted proxy
        ("10.1.2.3", {"cf-connecting-ip": "1.2.3.4"}, s(), "1.2.3.4"),  # case-insensitive
        ("10.1.2.3", {}, s(), "10.1.2.3"),  # header missing
        ("10.1.2.3", {"CF-Connecting-IP": "not-an-ip"}, s(), "10.1.2.3"),  # malformed
        ("10.1.2.3", {"CF-Connecting-IP": "1.2.3.4"}, s(header=""), "10.1.2.3"),  # not configured
        ("10.1.2.3", {"CF-Connecting-IP": "1.2.3.4"}, s(proxies=()), "10.1.2.3"),  # no proxies
        (
            "10.1.2.3",
            {"X-Forwarded-For": "9.9.9.9, 1.2.3.4, 10.9.9.9"},
            s("X-Forwarded-For"),
            "1.2.3.4",
        ),
        ("10.1.2.3", {"X-Forwarded-For": "1.2.3.4, junk"}, s("X-Forwarded-For"), "10.1.2.3"),
        ("::ffff:10.1.2.3", {"CF-Connecting-IP": "1.2.3.4"}, s(), "1.2.3.4"),  # v4-mapped peer
        ("2001:db8::1", {"CF-Connecting-IP": "2606:4700::1"}, s(), "2606:4700::1"),
        ("testclient", {"CF-Connecting-IP": "1.2.3.4"}, s(), "testclient"),  # non-IP peer
        (None, {}, s(), "unknown"),
    ],
)
def test_client_ip(
    peer: str | None, headers: dict[str, str], settings: Settings, expected: str
) -> None:
    from starlette.datastructures import Headers

    assert client_ip(peer, Headers(headers), settings) == expected


def test_trusted_proxy_header_drives_rate_limit_identity(tmp_path: Path) -> None:
    for c in make_client(
        tmp_path, rate_limit_per_min=1, client_ip_header="CF-Connecting-IP",
        trusted_proxies=(ip_network("203.0.113.0/24"),),
    ):  # fmt: skip

        def h(ip: str) -> dict[str, str]:
            return {"CF-Connecting-IP": ip}

        assert c.get("/nope", headers=h("1.1.1.1")).status_code == 404
        assert c.get("/nope", headers=h("2.2.2.2")).status_code == 404  # different real client
        assert c.get("/nope", headers=h("1.1.1.1")).status_code == 429


# --- settings ---------------------------------------------------------------------------------
def test_settings_defaults_and_overrides() -> None:
    d = Settings.from_env({})
    assert (d.rate_limit_per_min, d.lookup_miss_limit_per_min, d.log_level) == (60, 10, "INFO")
    assert d.trusted_proxies == () and d.client_ip_header == ""
    e = Settings.from_env({
        "SECBRIEF_RATE_LIMIT_PER_MIN": "5", "SECBRIEF_LOG_LEVEL": "debug",
        "SECBRIEF_TRUSTED_PROXIES": "10.0.0.0/8, 172.18.0.2", "SECBRIEF_DATA_DIR": "/x",
    })  # fmt: skip
    assert e.rate_limit_per_min == 5 and e.log_level == "DEBUG" and len(e.trusted_proxies) == 2


@pytest.mark.parametrize(
    "env",
    [
        {"SECBRIEF_RATE_LIMIT_PER_MIN": "abc"},
        {"SECBRIEF_RATE_LIMIT_PER_MIN": "0"},
        {"SECBRIEF_LOG_LEVEL": "loud"},
        {"SECBRIEF_LOG_LEVEL": "NOTSET"},
        {"SECBRIEF_TRUSTED_PROXIES": "10.0.0.0/8, nope"},
    ],
)
def test_invalid_settings_fail_fast(env: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="SECBRIEF_"):
        Settings.from_env(env)


# --- logging ----------------------------------------------------------------------------------
def test_logs_are_json_and_redact_secrets() -> None:
    fmt = JsonFormatter(secrets=["s3cr3t-KEY", ""])
    try:
        raise ValueError("bad key s3cr3t-KEY")
    except ValueError:
        import sys

        rec = logging.LogRecord(
            "t", logging.ERROR, "f", 1, "calling with %s", ("s3cr3t-KEY",), sys.exc_info()
        )
    rec.ip = "203.0.113.9"
    out = fmt.format(rec)
    data = json.loads(out)
    assert data["level"] == "ERROR" and data["ip"] == "203.0.113.9" and data["ts"].endswith("Z")
    assert "s3cr3t-KEY" not in out and "[redacted]" in data["msg"] and "[redacted]" in data["exc"]
