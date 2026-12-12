"""Shared test helpers: a mock CVE.org + NVD serving recorded fixtures, and a controllable clock."""

import asyncio
import gzip
import json
from collections import Counter
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

FIX = Path(__file__).parent / "fixtures"
LOG4J = "CVE-2021-44228"


class Clock:
    def __init__(self) -> None:
        self.t = datetime.now(UTC)

    def __call__(self) -> datetime:
        return self.t

    def advance(self, **kw: float) -> None:
        self.t += timedelta(**kw)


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
        self.calls["nvd"] += 1
        await asyncio.sleep(self.nvd_delay)
        if self.nvd_status:
            return httpx.Response(self.nvd_status)
        return httpx.Response(
            200, content=(FIX / f"nvd/{req.url.params['cveId']}.json").read_bytes()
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
