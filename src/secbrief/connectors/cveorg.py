"""CVE.org CVE Services API connector: canonical record (description, CNA, CNA CVSS, refs)."""

import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from secbrief.connectors.base import CveConnector, Record, require_ok
from secbrief.connectors.errors import CveNotFound, UpstreamError
from secbrief.connectors.lifecycle import _https_url
from secbrief.connectors.records import CanonicalCve, CnaAffected, Metric, Reference
from secbrief.cve_id import normalise_cve_id

API = "https://cveawg.mitre.org/api/cve/"
MAX_REFERENCES = 500
MAX_AFFECTED_ROWS = 500  # Design-v3 §7.3
MAX_TEXT = 200
_STATUSES = frozenset({"affected", "unaffected", "unknown"})
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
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


def _text(value: Any) -> str | None:
    """Plain text for display: control characters removed, trimmed, at most MAX_TEXT characters."""
    if not isinstance(value, str):
        return None
    return _CONTROL.sub("", value).strip()[:MAX_TEXT] or None


def _status(value: Any) -> str | None:
    return value if value in _STATUSES else None


def parse_affected(cna: dict[str, Any]) -> tuple[tuple[CnaAffected, ...], bool]:
    """The CNA container's `affected[]` as rows, and whether the cap cut the list short.
    Each `versions[]` element is a row; an entry without versions is one row with its default
    status. Only the CNA container is read (never ADP). Malformed parts are skipped."""
    entries = cna.get("affected")
    rows: list[CnaAffected] = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        default = _status(entry.get("defaultStatus"))
        common = {
            "vendor": _text(entry.get("vendor")),
            "product": _text(entry.get("product")),
            "package_name": _text(entry.get("packageName")),
            "collection_url": _https_url(entry.get("collectionURL")),
            "default_status": default,
        }
        versions: list[dict[str, Any]] = [
            v for v in entry.get("versions") or [] if isinstance(v, dict)
        ]
        for v in versions or [{}]:
            if len(rows) == MAX_AFFECTED_ROWS:
                return tuple(rows), True
            rows.append(
                CnaAffected(
                    **common,
                    version=_text(v.get("version")),
                    less_than=_text(v.get("lessThan")),
                    less_than_or_equal=_text(v.get("lessThanOrEqual")),
                    version_type=_text(v.get("versionType")),
                    status=_status(v.get("status")) or "unknown",
                )
            )
    return tuple(rows), False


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
    affected, truncated = parse_affected(cna)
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
        cna_affected=affected,
        cna_affected_truncated=truncated,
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
