"""NVD API 2.0 CVE list pages for the local mirror (Design-v3 §7.12, N3-01).

One page at a time: the caller writes it and drops it before asking for the next, so no page data
is held across pages. Only search fields are kept (no CPE, configurations or references)."""

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

from secbrief.connectors.base import Connector
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.nvd import API

PAGE_SIZE = 2000  # the API maximum; reduce per P-06 if the Pi peak exceeds 256 MiB
MAX_PAGE_BYTES = 50 * 1024 * 1024
_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
# Primary metrics first (NVD's own analysis), newest CVSS version first within each tier.
_CVSS_KEYS = (
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV2", "2.0"),
)


@dataclass(frozen=True, kw_only=True)
class NvdRecord:
    cve_id: str
    description: str  # first English entry; empty if none
    published_at: str  # UTC, YYYY-MM-DDTHH:MM:SSZ
    last_modified_at: str
    vuln_status: str
    is_rejected: bool
    cvss_version: str | None
    cvss_score: float | None
    cvss_severity: str | None


@dataclass(frozen=True, kw_only=True)
class NvdPage:
    total_results: int
    start_index: int
    records: tuple[NvdRecord, ...]


def _utc(raw: str) -> str:
    # NVD timestamps carry no zone and are UTC.
    return datetime.fromisoformat(raw).replace(tzinfo=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _primary_metric(metrics: dict[str, Any]) -> tuple[str | None, float | None, str | None]:
    for tier in ("Primary", "Secondary"):
        for key, version in _CVSS_KEYS:
            for m in metrics.get(key, []):
                if m.get("type") == tier:
                    data = m["cvssData"]
                    score = data.get("baseScore")
                    severity = data.get("baseSeverity") or m.get("baseSeverity")  # v2: on `m`
                    return version, None if score is None else float(score), severity
    return None, None, None


def _record(cve: dict[str, Any]) -> NvdRecord:
    cve_id = str(cve["id"])
    if not _ID.match(cve_id):
        raise ValueError("malformed CVE id")
    descs = cve.get("descriptions") or []
    en = next((d for d in descs if d.get("lang") == "en"), None)
    status = str(cve["vulnStatus"])
    version, score, severity = _primary_metric(cve.get("metrics") or {})
    return NvdRecord(
        cve_id=cve_id,
        description=str(en["value"]) if en else "",
        published_at=_utc(cve["published"]),
        last_modified_at=_utc(cve["lastModified"]),
        vuln_status=status,
        is_rejected=status == "Rejected",
        cvss_version=version,
        cvss_score=score,
        cvss_severity=severity,
    )


def parse_nvd_page(data: dict[str, Any], requested: int) -> NvdPage:
    """Validate and parse one page. The record count must equal what the page's position implies
    (`min(requested, totalResults - startIndex)`); anything else is refused (UpstreamError)."""
    try:
        total, start = int(data["totalResults"]), int(data["startIndex"])
        records = tuple(_record(item["cve"]) for item in data["vulnerabilities"])
    except (KeyError, TypeError, AttributeError, ValueError):
        raise UpstreamError("nvd_sync: unexpected response format") from None
    expected = max(0, min(requested, total - start))
    if len(records) != expected:
        raise UpstreamError(f"nvd_sync: page held {len(records)} records, expected {expected}")
    return NvdPage(total_results=total, start_index=start, records=records)


class NvdListConnector(Connector):
    source_id = "nvd_sync"
    allowed_hosts = frozenset({"services.nvd.nist.gov"})

    def __init__(self, client: Any, api_key: str = "") -> None:
        super().__init__(client)
        self._api_key = api_key  # header only; never logged or rendered

    async def fetch_page(
        self, start_index: int, window: tuple[str, str] | None = None, per_page: int = PAGE_SIZE
    ) -> NvdPage:
        """One page of the CVE list. `window` is (lastModStartDate, lastModEndDate) as
        `YYYY-MM-DDTHH:MM:SS.000` (UTC), at most 120 days apart; None pages the whole list."""
        params = {"resultsPerPage": str(per_page), "startIndex": str(start_index)}
        if window:
            params["lastModStartDate"], params["lastModEndDate"] = window
        headers = {"apiKey": self._api_key} if self._api_key else None
        status, body = await self.client.get_limited(
            f"{API}?{urlencode(params)}", MAX_PAGE_BYTES, headers=headers
        )
        if status != 200:
            raise UpstreamError(f"{self.source_id}: HTTP {status}")
        try:
            data = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise UpstreamError(f"{self.source_id}: unexpected response format") from None
        return parse_nvd_page(data, per_page)
