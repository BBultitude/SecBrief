"""NVD API 2.0 connector: NVD's own CVSS scores (Primary entries) and CWE ids."""

import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from secbrief.connectors.base import CveConnector, Record, require_ok
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.records import Metric, NvdEnrichment
from secbrief.cve_id import normalise_cve_id

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CVSS_KEYS = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"))
_CWE = re.compile(r"^CWE-\d+$")


def parse_nvd(data: dict[str, Any], cve_id: str, retrieved_at: datetime) -> NvdEnrichment:
    vulns = data["vulnerabilities"]
    base: dict[str, Any] = {
        "source_id": NvdConnector.source_id,
        "source_url": NvdConnector.page_url(cve_id),
        "retrieved_at": retrieved_at,
        "cve_id": cve_id,
    }
    if not vulns:
        return NvdEnrichment(**base, found=False, metrics=(), cwes=())
    cve = vulns[0]["cve"]
    # "Primary" entries are NVD's own analysis; "Secondary" are CNA/third-party scores, which we
    # take from CVE.org instead so each score is labelled with its true origin.
    metrics = tuple(
        Metric(
            source="nvd",
            version=version,
            base_score=m["cvssData"].get("baseScore"),
            severity=m["cvssData"].get("baseSeverity"),
            vector=m["cvssData"].get("vectorString"),
        )
        for key, version in _CVSS_KEYS
        for m in cve.get("metrics", {}).get(key, [])
        if m.get("type") == "Primary"
    )
    cwes = tuple(
        dict.fromkeys(
            d["value"]
            for w in cve.get("weaknesses", [])
            for d in w.get("description", [])
            if _CWE.match(str(d.get("value", "")))
        )
    )
    return NvdEnrichment(**base, found=True, metrics=metrics, cwes=cwes)


class NvdConnector(CveConnector):
    source_id = "nvd"

    @classmethod
    def page_url(cls, cve_id: str) -> str:
        return f"https://nvd.nist.gov/vuln/detail/{cve_id}"

    allowed_hosts = frozenset({"services.nvd.nist.gov"})

    def __init__(self, client: Any, api_key: str = "") -> None:
        super().__init__(client)
        self._api_key = api_key  # sent as a header only; never logged or rendered

    async def fetch(self, cve_id: str) -> Sequence[Record]:
        if normalise_cve_id(cve_id) != cve_id:
            raise ValueError("invalid CVE id")
        headers = {"apiKey": self._api_key} if self._api_key else None
        resp = await self.client.get(API, params={"cveId": cve_id}, headers=headers)
        require_ok(self.source_id, resp)
        try:
            return [parse_nvd(resp.json(), cve_id, datetime.now(UTC))]
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError, ValueError):
            raise UpstreamError(f"{self.source_id}: unexpected response format") from None
