"""Shared test helpers: a mock CVE.org + NVD serving recorded fixtures, and a controllable clock."""

import asyncio
import gzip
import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import text

FIX = Path(__file__).parent / "fixtures"
LOG4J = "CVE-2021-44228"
# The one fixed "now" for tests that must not depend on the real date (shared `clock` fixture).
FIXED_NOW = datetime(2026, 12, 12, tzinfo=UTC)


class Clock:
    def __init__(self, start: datetime | None = None) -> None:
        self.t = start or datetime.now(UTC)  # real-clock: default start for the legacy callers

    def __call__(self) -> datetime:
        return self.t

    def advance(self, **kw: float) -> None:
        self.t += timedelta(**kw)

    def iso(self) -> str:
        return self.t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Upstream:
    """Mock CVE.org + NVD serving recorded fixtures, with failure switches and call counts."""

    def __init__(self) -> None:
        self.calls: Counter[str] = Counter()
        self.cve_status: int | None = None
        self.nvd_status: int | None = None
        self.epss_status: int | None = None
        self.kev_body: bytes = b"{}"
        self.kev_etag = '"v1"'
        self.kev_status: int | None = None
        self.epss_gz: bytes = b""
        self.eol_status: dict[str, int] = {}  # slug -> forced HTTP status
        self.eol_body: dict[str, bytes] = {}  # slug -> replacement response body
        self.nvd_delay = 0.0
        self.keyword_requests: list[
            dict[str, str]
        ] = []  # query parameters of each NVD keyword call
        self.suse_status: int | None = None
        self.suse_body: dict[str, bytes] = {}  # CVE -> replacement body
        self.photon_status: int | None = None
        self.photon_body: dict[str, bytes] = {}
        self.alpine_files: dict[str, bytes] = {}  # path (e.g. "/v3.20/main.json") -> body
        self.alpine_status: int | None = None
        self.amazon_status: int | None = None
        self.amazon_xml: dict[str, bytes] = {}  # release ("2"/"2023") -> updateinfo xml
        self.amazon_tamper = False  # serve a download that does not match the published checksum
        self.redhat_status: int | None = None
        self.redhat_body: dict[str, bytes] = {}  # CVE -> replacement body
        self.ubuntu_status: int | None = None
        self.ubuntu_body: dict[str, bytes] = {}  # CVE -> replacement body
        self.debian_body: bytes = b"{}"
        self.msrc_status: int | None = None
        self.msrc_body: dict[tuple[str, str], bytes] = {}  # (endpoint, CVE) -> replacement body

    async def __call__(self, req: httpx.Request) -> httpx.Response:
        if req.url.host == "cveawg.mitre.org":
            self.calls["cve.org"] += 1
            if self.cve_status:
                return httpx.Response(self.cve_status)
            cve = req.url.path.rsplit("/", 1)[1]
            p = FIX / f"cve_org/{cve}.json"
            if p.exists():
                return httpx.Response(200, content=p.read_bytes())
            return httpx.Response(
                404, content=(FIX / "cve_org/CVE-2099-99999.404.json").read_bytes()
            )
        if req.url.host == "ftp.suse.com":
            self.calls["suse"] += 1
            if self.suse_status:
                return httpx.Response(self.suse_status)
            cve = req.url.path.rsplit("/", 1)[1].removesuffix(".json").upper()
            if cve in self.suse_body:
                return httpx.Response(200, content=self.suse_body[cve])
            p = FIX / f"suse/{req.url.path.rsplit('/', 1)[1]}"
            return (
                httpx.Response(200, content=p.read_bytes()) if p.exists() else httpx.Response(404)
            )
        if req.url.host == "packages.broadcom.com":
            self.calls["photon"] += 1
            if self.photon_status:
                return httpx.Response(self.photon_status)
            cve = req.url.path.rsplit("/", 1)[1].removesuffix(".json")
            if cve in self.photon_body:
                return httpx.Response(200, content=self.photon_body[cve])
            p = FIX / f"photon/{cve}.json"
            if p.exists():
                return httpx.Response(200, content=p.read_bytes())
            return httpx.Response(404, content=(FIX / "photon/404.json").read_bytes())
        if req.url.host == "secdb.alpinelinux.org":
            self.calls["alpine"] += 1
            if self.alpine_status:
                return httpx.Response(self.alpine_status)
            path = req.url.path
            if path in self.alpine_files:
                return httpx.Response(200, content=self.alpine_files[path])
            if path == "/":
                return httpx.Response(200, content=(FIX / "alpine/index.html").read_bytes())
            p = FIX / f"alpine/{path.strip('/').replace('/', '-')}"
            return (
                httpx.Response(200, content=p.read_bytes()) if p.exists() else httpx.Response(404)
            )
        if req.url.host == "cdn.amazonlinux.com":
            self.calls["amazon"] += 1
            if self.amazon_status:
                return httpx.Response(self.amazon_status)
            al2023 = "/al2023/" in req.url.path
            rel, tag = ("2023", "al2023") if al2023 else ("2", "al2")
            if req.url.path.endswith("mirror.list"):
                return httpx.Response(200, content=(FIX / f"amazon/mirror-{tag}.list").read_bytes())
            xml = self.amazon_xml.get(rel) or (FIX / f"amazon/updateinfo-{tag}.xml").read_bytes()
            gz = gzip.compress(xml)
            if req.url.path.endswith("repomd.xml"):
                repomd = (FIX / f"amazon/repomd-{tag}.xml").read_text()
                real = re.search(
                    r'<data type="updateinfo">\s*<checksum type="sha256">([0-9a-f]+)', repomd
                )
                assert real
                digest = hashlib.sha256(gz).hexdigest()
                return httpx.Response(200, content=repomd.replace(real[1], digest).encode())
            if req.url.path.endswith("updateinfo.xml.gz"):
                return httpx.Response(200, content=gz + (b"x" if self.amazon_tamper else b""))
            return httpx.Response(404)
        if req.url.host == "access.redhat.com":
            self.calls["redhat"] += 1
            if self.redhat_status:
                return httpx.Response(self.redhat_status)
            cve = req.url.path.rsplit("/", 1)[1].removesuffix(".json")
            if cve in self.redhat_body:
                return httpx.Response(200, content=self.redhat_body[cve])
            p = FIX / f"redhat/{cve}.json"
            if p.exists():
                return httpx.Response(200, content=p.read_bytes())
            return httpx.Response(404, content=(FIX / "redhat/CVE-2099-0001.404.json").read_bytes())
        if req.url.host == "ubuntu.com":
            self.calls["ubuntu"] += 1
            if self.ubuntu_status:
                return httpx.Response(self.ubuntu_status)
            cve = req.url.path.rsplit("/", 1)[1].removesuffix(".json")
            if cve in self.ubuntu_body:
                return httpx.Response(200, content=self.ubuntu_body[cve])
            p = FIX / f"ubuntu/{cve}.json"
            if p.exists():
                return httpx.Response(200, content=p.read_bytes())
            return httpx.Response(404, content=(FIX / "ubuntu/CVE-2099-0001.404.json").read_bytes())
        if req.url.host == "security-tracker.debian.org":
            self.calls["debian"] += 1
            return httpx.Response(200, content=self.debian_body)
        if req.url.host == "api.msrc.microsoft.com":
            self.calls["msrc"] += 1
            if self.msrc_status:
                return httpx.Response(self.msrc_status)
            if "/vulnerability/" in req.url.path:
                kind, cve = "vulnerability", req.url.path.rsplit("/", 1)[1]
            else:
                kind, cve = "affectedProduct", req.url.params["$filter"].split("'")[1]
            if (kind, cve) in self.msrc_body:
                return httpx.Response(200, content=self.msrc_body[(kind, cve)])
            p = FIX / f"msrc/{kind}_{cve}.json"
            if p.exists():
                return httpx.Response(200, content=p.read_bytes())
            if kind == "vulnerability":  # MSRC answers 404 for CVEs it has no entry for
                return httpx.Response(404)
            return httpx.Response(
                200, content=(FIX / "msrc/affectedProduct_CVE-2099-0001.json").read_bytes()
            )
        if req.url.host == "endoflife.date":
            slug = req.url.path.rsplit("/", 1)[1]
            self.calls["eol"] += 1
            if slug in self.eol_status:
                return httpx.Response(self.eol_status[slug])
            if slug in self.eol_body:
                return httpx.Response(200, content=self.eol_body[slug])
            p = FIX / f"endoflife/{slug}.json"
            return (
                httpx.Response(200, content=p.read_bytes()) if p.exists() else httpx.Response(404)
            )
        if req.url.host == "www.cisa.gov":
            self.calls["kev"] += 1
            if self.kev_status:
                return httpx.Response(self.kev_status)
            if req.headers.get("if-none-match") == self.kev_etag:
                return httpx.Response(304)
            return httpx.Response(200, content=self.kev_body, headers={"etag": self.kev_etag})
        if req.url.host == "epss.empiricalsecurity.com":
            self.calls["epss-bulk"] += 1
            if req.url.path.endswith(
                "current.csv.gz"
            ):  # the real site redirects (relatively) to a dated file
                return httpx.Response(302, headers={"location": "epss_scores-2026-12-11.csv.gz"})
            return httpx.Response(200, content=self.epss_gz)
        if req.url.host == "api.first.org":
            self.calls["epss"] += 1
            if self.epss_status:
                return httpx.Response(self.epss_status)
            p = FIX / f"epss/{req.url.params['cve']}.json"
            if not p.exists():
                p = FIX / "epss/CVE-2099-99999.json"  # recorded real "no score" response
            return httpx.Response(200, content=p.read_bytes())
        if "keywordSearch" in req.url.params:
            return await self._nvd_keyword(req)
        self.calls["nvd"] += 1
        await asyncio.sleep(self.nvd_delay)
        if self.nvd_status:
            return httpx.Response(self.nvd_status)
        return httpx.Response(
            200, content=(FIX / f"nvd/{req.url.params['cveId']}.json").read_bytes()
        )

    async def _nvd_keyword(self, req: httpx.Request) -> httpx.Response:
        """Recorded real NVD keyword responses: meraki (15 hits), apache (4,674 hits: first page and
        newest page, trimmed), anything else = no matches."""
        self.calls["nvd_keyword"] += 1
        self.keyword_requests.append(dict(req.url.params))
        await asyncio.sleep(self.nvd_delay)
        if self.nvd_status:
            return httpx.Response(self.nvd_status)
        kw = req.url.params["keywordSearch"].lower()
        if kw == "apache":
            name = (
                "keyword_apache_tail"
                if int(req.url.params.get("startIndex", 0))
                else "keyword_apache_first"
            )
        else:
            name = {"meraki": "keyword_meraki"}.get(kw, "keyword_none")
        return httpx.Response(200, content=(FIX / f"nvd/{name}.json").read_bytes())


def seed_debian(engine: Any, path: Path | None = None) -> None:
    """Mirror the recorded Debian excerpt (real tracker data) and mark the sync as done."""
    from secbrief.connectors.debian import mirror_rows
    from secbrief.storage import debian as store_mod
    from secbrief.storage.debian import DEBIAN_JOB, DebianStore

    old, store_mod.MIN_ROWS = store_mod.MIN_ROWS, 1
    try:
        DebianStore(engine).load(lambda: mirror_rows(path or FIX / "debian/sample.json"))
    finally:
        store_mod.MIN_ROWS = old
    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO sync_run(job, started_at, finished_at, status, records_changed) VALUES (:j,:t,:t,'ok',1)"
            ),
            {"j": DEBIAN_JOB, "t": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")},
        )


def kev_entry(cve_id: str, added: str, **kw: str) -> dict[str, Any]:
    return {
        "cveID": cve_id,
        "vendorProject": kw.get("vendor", "Acme"),
        "product": kw.get("product", "Widget"),
        "vulnerabilityName": "Widget flaw",
        "dateAdded": added,
        "shortDescription": "d",
        "requiredAction": kw.get("action", "Apply updates per vendor instructions."),
        "dueDate": kw.get("due", "2030-01-01"),
        "knownRansomwareCampaignUse": kw.get("ransom", "Unknown"),
        "notes": kw.get("notes", "n"),
        "cwes": [],
    }


def kev_json(entries: list[dict[str, Any]], pad_to: int = 120) -> bytes:
    """A KEV catalogue: the given entries plus padding so it passes the minimum-size guard."""
    padding = [
        kev_entry(f"CVE-2010-{i:05d}", "2020-01-01") for i in range(max(0, pad_to - len(entries)))
    ]
    items = [*entries, *padding]
    return json.dumps(
        {"title": "t", "catalogVersion": "x", "count": len(items), "vulnerabilities": items}
    ).encode()


def epss_gz(
    rows: list[tuple[str, float, float]], score_date: str = "2026-12-11", pad_to: int = 1200
) -> bytes:
    """An EPSS bulk file (gzip CSV): the given rows plus low-percentile padding."""
    pad = [(f"CVE-2000-{i:05d}", 0.001, 0.1) for i in range(max(0, pad_to - len(rows)))]
    lines = [f"#model_version:v1,score_date:{score_date}T12:00:20Z", "cve,epss,percentile"]
    lines += [f"{c},{s},{p}" for c, s, p in [*rows, *pad]]
    return gzip.compress(("\n".join(lines) + "\n").encode())


def make_client(tmp_path: Path, up: Upstream, **kw: object) -> Iterator[TestClient]:
    """A TestClient over the real app whose upstreams are served by `up`."""
    from secbrief.config import Settings
    from secbrief.web.app import create_app

    settings = replace(Settings(data_dir=tmp_path), **kw)  # type: ignore[arg-type]
    app = create_app(settings, transport=httpx.MockTransport(up))
    with TestClient(app, raise_server_exceptions=False, client=("203.0.113.9", 5000)) as c:
        yield c


class _ScriptTags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[dict[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script":
            self.tags.append(dict(attrs))


def script_tags(html: str) -> list[dict[str, str | None]]:
    """The attributes of every <script> tag, read with a real HTML parser rather than a regex."""
    parser = _ScriptTags()
    parser.feed(html)
    parser.close()
    return parser.tags
