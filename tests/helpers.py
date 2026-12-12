"""Shared test helpers: a mock CVE.org + NVD serving recorded fixtures, and a controllable clock."""

import asyncio
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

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
        self.nvd_delay = 0.0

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
        self.calls["nvd"] += 1
        await asyncio.sleep(self.nvd_delay)
        if self.nvd_status:
            return httpx.Response(self.nvd_status)
        return httpx.Response(
            200, content=(FIX / f"nvd/{req.url.params['cveId']}.json").read_bytes()
        )
