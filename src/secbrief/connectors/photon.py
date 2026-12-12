"""Photon OS connector: per-CVE OpenVEX files.

P-01 (recorded 2026-12-12, no key): `GET https://packages.broadcom.com/photon/photon_cve_metadata/
cve/{year}/{CVE}.json` (the old packages.vmware.com host redirects there; 404 when Photon has no
entry). OpenVEX: `statements[]` with `status` (fixed, not_affected, under_investigation,
affected), `status_notes` and `products[]` as rpm purls
(`pkg:rpm/photon/<name>@<version-release>?arch=...&photon=ph5`; not_affected purls carry no
version). Design-v1 §6.4 lists Photon as a daily bulk sync, but the bulk files are 14-41 MB, so
this tiny per-CVE file is used instead (a deviation approved by the user, 2026-12-12).
"""

import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from secbrief.connectors.base import CveConnector, Record
from secbrief.connectors.budget import Budget
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.packages import join_names
from secbrief.connectors.records import Finding, PlatformFindings, Remediation
from secbrief.cve_id import normalise_cve_id

BASE = "https://packages.broadcom.com/photon/photon_cve_metadata/cve/"
MAX_BODY = 2 * 1024 * 1024
MAX_PRODUCTS = 20_000
PRODUCT = "Photon OS"
_PURL = re.compile(
    r"^pkg:rpm/photon/(?P<name>[^@?]+)(?:@(?P<ver>[^?]+))?\?.*\bphoton=ph(?P<rel>\d+)\b"
)
_STATUS = {
    "fixed": "fixed", "affected": "affected",
    "not_affected": "not_affected", "under_investigation": "under_investigation",
}  # fmt: skip


def photon_budget() -> Budget:
    # shortcut: no published rate limit; 30 requests/minute is self-imposed.
    return Budget(30, 60.0)


def _note(value: Any) -> str:
    return " ".join(value.split())[:100] if isinstance(value, str) else ""


def parse_photon(data: dict[str, Any] | None, cve_id: str, retrieved_at: datetime) -> Record:
    """`data` is None when Photon has no file for the CVE."""
    url = PhotonConnector.page_url(cve_id)
    groups: dict[tuple[str, str, str | None, str], set[str]] = {}
    seen = 0
    for st in (data or {}).get("statements", []):
        status = _STATUS.get(st["status"])
        if status is None:
            continue
        note = _note(st.get("status_notes")) if status != "fixed" else ""
        for prod in st["products"]:
            seen += 1
            if seen > MAX_PRODUCTS:
                raise ValueError("too many products")
            m = _PURL.match(prod["@id"])
            if not m:
                continue
            ver = m["ver"] if status == "fixed" else None
            groups.setdefault((f"{m['rel']}.0", status, ver, note), set()).add(m["name"])
    findings: list[Finding] = []
    for (release, status, ver, note), names in sorted(groups.items(), key=lambda kv: str(kv[0])):
        who = join_names(names)
        summary = {
            "fixed": f"fixed in {ver}" if ver else "fixed",
            "affected": "affected",
            "not_affected": "not affected" + (f" ({note})" if note else ""),
            "under_investigation": "under investigation" + (f" ({note})" if note else ""),
        }[status]
        fix = (
            (Remediation(
                kind="package_fix", text=f"Photon OS update ({who})",
                fixed_version=ver or "fixed", url=url,
            ),)
            if status == "fixed"
            else ()
        )  # fmt: skip
        findings.append(
            Finding(
                product=PRODUCT, release=release, status=status,
                vendor_product=f"{who}: {summary}", remediations=fix,
            )
        )  # fmt: skip
    return PlatformFindings(
        source_id=PhotonConnector.source_id,
        source_url=url,
        retrieved_at=retrieved_at,
        cve_id=cve_id,
        family="photon",
        owned_products=frozenset({PRODUCT}),
        found=data is not None,
        findings=tuple(findings),
    )


class PhotonConnector(CveConnector):
    source_id = "photon"
    allowed_hosts = frozenset({"packages.broadcom.com", "packages.vmware.com"})

    @classmethod
    def page_url(cls, cve_id: str) -> str:
        return f"{BASE}{cve_id.split('-')[1]}/{cve_id}.json"

    async def fetch(self, cve_id: str) -> Sequence[Record]:
        if normalise_cve_id(cve_id) != cve_id:
            raise ValueError("invalid CVE id")
        status, body = await self.client.get_limited(self.page_url(cve_id), MAX_BODY)
        if status not in (200, 404):
            raise UpstreamError(f"{self.source_id}: HTTP {status}")
        try:
            data = None if status == 404 else json.loads(body)
            if data is not None and not isinstance(data, dict):
                raise ValueError("unexpected body")
            return [parse_photon(data, cve_id, datetime.now(UTC))]
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError, ValueError):
            raise UpstreamError(f"{self.source_id}: unexpected response format") from None
