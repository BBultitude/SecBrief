"""FIRST EPSS: daily bulk file (streamed to disk) and a per-CVE API fallback."""

import asyncio
import json
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from secbrief.connectors.base import BulkConnector, CveConnector, Record, require_ok
from secbrief.connectors.errors import UpstreamError
from secbrief.cve_id import normalise_cve_id
from secbrief.storage.datasets import Datasets

BULK_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
API_URL = "https://api.first.org/data/v1/epss"
PAGE_URL = "https://www.first.org/epss/"
MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024  # the real file is ~3 MB; refuse anything absurd


@dataclass(frozen=True, kw_only=True)
class EpssScore(Record):
    cve_id: str
    score: float
    percentile: float
    score_date: str  # YYYY-MM-DD


def parse_epss_api(data: dict[str, Any], cve_id: str, retrieved_at: datetime) -> list[EpssScore]:
    """Empty list when FIRST has no score for this CVE yet (not an error)."""
    out = []
    for item in data["data"]:
        if item["cve"] != cve_id:
            continue
        score, pct = float(item["epss"]), float(item["percentile"])
        if not (0 <= score <= 1 and 0 <= pct <= 1):
            raise ValueError("EPSS value out of range")
        out.append(
            EpssScore(
                source_id=EpssConnector.source_id,
                source_url=PAGE_URL,
                retrieved_at=retrieved_at,
                cve_id=cve_id,
                score=score,
                percentile=pct,
                score_date=datetime.fromisoformat(item["date"]).date().isoformat(),
            )
        )
    return out


class EpssConnector(CveConnector):
    """Fallback for CVEs too new to be in the bulk file."""

    source_id = "epss"
    allowed_hosts = frozenset({"api.first.org"})

    def __init__(self, client: Any, datasets: Datasets) -> None:
        super().__init__(client)
        self._datasets = datasets

    @classmethod
    def page_url(cls, cve_id: str) -> str:
        return PAGE_URL

    def satisfied(self, cve_id: str) -> bool:
        return self._datasets.epss_entry(cve_id) is not None  # bulk data already covers it

    async def fetch(self, cve_id: str) -> Sequence[Record]:
        if normalise_cve_id(cve_id) != cve_id:
            raise ValueError("invalid CVE id")
        resp = await self.client.get(API_URL, params={"cve": cve_id})
        require_ok(self.source_id, resp)
        try:
            return parse_epss_api(resp.json(), cve_id, datetime.now(UTC))
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError, ValueError):
            raise UpstreamError(f"{self.source_id}: unexpected response format") from None


class EpssBulkConnector(BulkConnector):
    source_id = "epss-bulk"
    # cyentia.com redirects to the empiricalsecurity.com host; we go there directly.
    allowed_hosts = frozenset({"epss.empiricalsecurity.com", "epss.cyentia.com"})

    def __init__(self, client: Any, datasets: Datasets) -> None:
        super().__init__(client)
        self._datasets = datasets

    async def sync(self) -> int:
        with tempfile.NamedTemporaryFile(prefix="epss-", suffix=".csv.gz") as tmp:
            size = 0
            try:
                async with self.client.stream(BULK_URL) as resp:
                    require_ok(self.source_id, resp)
                    async for chunk in resp.aiter_bytes():
                        size += len(chunk)
                        if size > MAX_DOWNLOAD_BYTES:
                            raise UpstreamError(f"{self.source_id}: download too large")
                        tmp.write(chunk)
            except httpx.HTTPError as exc:
                raise UpstreamError(f"{self.source_id}: {type(exc).__name__}") from None
            tmp.flush()
            try:
                return await asyncio.to_thread(self._datasets.store_epss_file, Path(tmp.name))
            except (ValueError, OSError, EOFError) as exc:  # bad content or corrupt gzip
                raise UpstreamError(f"{self.source_id}: {exc}") from None
