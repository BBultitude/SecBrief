"""NVD API 2.0 keyword search (Design-v2 §7.10, FR-15).

NVD matches every word against the CVE description and returns results oldest first (confirmed
live, P-05). The newest CVEs matter most, so when a keyword has more than RESULT_LIMIT results a
second request at `startIndex = total - RESULT_LIMIT` fetches the newest RESULT_LIMIT. Both
requests use the shared NVD client, so the NVD request budget applies to them."""

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

from secbrief.connectors.base import Connector, Record, require_ok
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.nvd import API
from secbrief.cve_id import normalise_cve_id
from secbrief.keyword import normalise_keyword

RESULT_LIMIT = 200
DESCRIPTION_CAP = 1000  # stored characters per hit; the page shows a shorter excerpt
SEARCH_URL = "https://nvd.nist.gov/vuln/search/results"


@dataclass(frozen=True, kw_only=True)
class KeywordHit:
    cve_id: str
    published_at: str  # UTC, YYYY-MM-DDTHH:MM:SSZ
    description: str  # plain text; escaped by the template


@dataclass(frozen=True, kw_only=True)
class KeywordResult(Record):
    keyword: str
    total_results: int
    hits: tuple[KeywordHit, ...]  # newest first


def _published(raw: str) -> str:
    # NVD timestamps carry no zone and are UTC.
    return datetime.fromisoformat(raw).replace(tzinfo=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _description(cve: dict[str, Any]) -> str:
    descs = cve.get("descriptions") or []
    en = next((d for d in descs if d.get("lang") == "en"), descs[0] if descs else {})
    text = re.sub(r"\s+", " ", str(en.get("value", ""))).strip()
    return text[:DESCRIPTION_CAP]


def parse_keyword_page(data: dict[str, Any]) -> tuple[int, list[KeywordHit]]:
    """(totalResults, hits in the page's order). Entries without a valid id or date are skipped."""
    total = int(data["totalResults"])
    hits = []
    for item in data["vulnerabilities"]:
        cve = item["cve"]
        cve_id = normalise_cve_id(str(cve["id"]))
        if cve_id is None:
            continue
        hits.append(
            KeywordHit(
                cve_id=cve_id,
                published_at=_published(cve["published"]),
                description=_description(cve),
            )
        )
    return total, hits


class NvdKeywordConnector(Connector):
    source_id = "nvd_keyword"
    allowed_hosts = frozenset({"services.nvd.nist.gov"})

    @classmethod
    def page_url(cls, keyword: str) -> str:
        """NVD's own search page for the keyword (what the UI links to)."""
        return f"{SEARCH_URL}?{urlencode({'query': keyword, 'search_type': 'all'})}"

    def __init__(self, client: Any, api_key: str = "") -> None:
        super().__init__(client)
        self._api_key = api_key  # header only; never logged or rendered

    async def _page(self, keyword: str, start: int) -> tuple[int, list[KeywordHit]]:
        params = {"keywordSearch": keyword, "resultsPerPage": str(RESULT_LIMIT)}
        if start:
            params["startIndex"] = str(start)
        headers = {"apiKey": self._api_key} if self._api_key else None
        resp = await self.client.get(API, params=params, headers=headers)  # urlencoded by httpx
        require_ok(self.source_id, resp)
        try:
            return parse_keyword_page(resp.json())
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError, ValueError):
            raise UpstreamError(f"{self.source_id}: unexpected response format") from None

    async def fetch(self, keyword: str) -> KeywordResult:
        if normalise_keyword(keyword) != keyword:
            raise ValueError("invalid keyword")
        total, hits = await self._page(keyword, 0)
        if total > RESULT_LIMIT:  # the first page holds the oldest; fetch the newest instead
            total, hits = await self._page(keyword, total - RESULT_LIMIT)
        newest_first = sorted(
            {h.cve_id: h for h in hits}.values(),
            key=lambda h: (h.published_at, h.cve_id),
            reverse=True,
        )
        return KeywordResult(
            source_id=self.source_id,
            source_url=self.page_url(keyword),
            retrieved_at=datetime.now(UTC),
            keyword=keyword,
            total_results=total,
            hits=tuple(newest_first[:RESULT_LIMIT]),
        )
