"""CISA Known Exploited Vulnerabilities catalogue (bulk, every 6 h)."""

import asyncio
import json
import re
from datetime import date
from typing import Any

from secbrief.connectors.base import BulkConnector, require_ok
from secbrief.connectors.client import UpstreamClient
from secbrief.connectors.errors import UpstreamError
from secbrief.storage.datasets import Datasets

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def parse_kev(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Catalogue JSON -> `kev` table rows. Malformed entries are skipped, not guessed at."""
    rows = []
    for v in data["vulnerabilities"]:
        try:
            cve_id = v["cveID"]
            date.fromisoformat(v["dateAdded"])
        except (KeyError, ValueError, TypeError):
            continue
        if not _CVE.match(str(cve_id)):
            continue
        rows.append(
            {
                "cve_id": cve_id,
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "name": v.get("vulnerabilityName"),
                "date_added": v["dateAdded"],
                "due_date": v.get("dueDate"),
                "known_ransomware_use": v.get("knownRansomwareCampaignUse"),
                "required_action": v.get("requiredAction"),
                "notes": v.get("notes"),
            }
        )
    return rows


class KevConnector(BulkConnector):
    source_id = "kev"
    allowed_hosts = frozenset({"www.cisa.gov"})

    def __init__(self, client: UpstreamClient, datasets: Datasets) -> None:
        super().__init__(client)
        self._datasets = datasets
        self._etag: str | None = None  # in-memory: after a restart the next sync is a full fetch
        self.new_ids: list[str] = []  # CVEs added by the most recent sync

    async def sync(self) -> int:
        self.new_ids = []
        resp = await self.client.get(
            URL, headers={"If-None-Match": self._etag} if self._etag else None
        )
        if resp.status_code == 304:
            return 0
        require_ok(self.source_id, resp)
        try:
            rows = parse_kev(resp.json())
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
            raise UpstreamError(f"{self.source_id}: unexpected response format") from None
        try:
            changed, self.new_ids = await asyncio.to_thread(self._datasets.upsert_kev, rows)
        except ValueError as exc:
            raise UpstreamError(f"{self.source_id}: {exc}") from None
        self._etag = resp.headers.get("etag")
        return changed
