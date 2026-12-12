"""CVE.org CVE Services API connector: canonical record (description, CNA, CNA CVSS, refs)."""

import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from secbrief.connectors.base import CveConnector, Record, require_ok
from secbrief.connectors.errors import CveNotFound, UpstreamError
from secbrief.connectors.records import CanonicalCve, Metric, Reference
from secbrief.cve_id import normalise_cve_id

API = "https://cveawg.mitre.org/api/cve/"
MAX_REFERENCES = 500
_CVSS_KEYS = (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"))
_CWE = re.compile(r"^CWE-\d+$")


def _dt(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        d = datetime.fromisoformat(value)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def parse_cve_org(data: dict[str, Any], cve_id: str, retrieved_at: datetime) -> CanonicalCve:
    """Raises CveNotFound for IDs that are not published or rejected (e.g. RESERVED)."""
    meta = data["cveMetadata"]
    state = {"PUBLISHED": "published", "REJECTED": "rejected"}.get(meta.get("state"))
    if state is None:
        raise CveNotFound(cve_id)
    cna = data.get("containers", {}).get("cna", {})
    if state == "rejected":
        texts = cna.get("rejectedReasons", [])
    else:
        texts = cna.get("descriptions", [])
    english = [t for t in texts if str(t.get("lang", "")).lower().startswith("en")]
    description = (english or texts or [{}])[0].get("value")
    metrics = tuple(
        Metric(
            source="cna",
            version=version,
            base_score=m[key].get("baseScore"),
            severity=m[key].get("baseSeverity"),
            vector=m[key].get("vectorString"),
        )
        for m in cna.get("metrics", [])
        for key, version in _CVSS_KEYS
        if key in m
    )
    refs = tuple(
        Reference(url=r["url"], tags=",".join(r.get("tags", [])) or None)
        for r in cna.get("references", [])[:MAX_REFERENCES]
        if isinstance(r.get("url"), str)
    )
    cwes = tuple(
        dict.fromkeys(
            d["cweId"]
            for pt in cna.get("problemTypes", [])
            for d in pt.get("descriptions", [])
            if _CWE.match(str(d.get("cweId", "")))
        )
    )
    return CanonicalCve(
        source_id=CveOrgConnector.source_id,
        source_url=CveOrgConnector.page_url(cve_id),
        retrieved_at=retrieved_at,
        cve_id=cve_id,
        state=state,
        description=description,
        cna=meta.get("assignerShortName"),
        published_at=_dt(meta.get("datePublished")),
        last_modified_at=_dt(meta.get("dateUpdated")),
        metrics=metrics,
        references=refs,
        cwes=cwes,
    )


class CveOrgConnector(CveConnector):
    source_id = "cve.org"

    @classmethod
    def page_url(cls, cve_id: str) -> str:
        return f"https://www.cve.org/CVERecord?id={cve_id}"

    allowed_hosts = frozenset({"cveawg.mitre.org"})

    async def fetch(self, cve_id: str) -> Sequence[Record]:
        if normalise_cve_id(cve_id) != cve_id:
            raise ValueError("invalid CVE id")  # defence in depth: never build URLs from raw input
        resp = await self.client.get(API + cve_id)
        if resp.status_code == 404:
            raise CveNotFound(cve_id)
        require_ok(self.source_id, resp)
        try:
            return [parse_cve_org(resp.json(), cve_id, datetime.now(UTC))]
        except CveNotFound:
            raise
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError, ValueError):
            raise UpstreamError(f"{self.source_id}: unexpected response format") from None
