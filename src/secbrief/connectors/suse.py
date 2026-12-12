"""SUSE connector: per-CVE CSAF VEX files for SLES and openSUSE Leap.

P-01 (recorded 2026-12-12, no key): `GET https://ftp.suse.com/pub/projects/security/csaf-vex/{year}/
cve-{year}-{n}.json` (lower-case id; 404 when SUSE has no entry). CSAF 2.0 VEX: the vulnerability's
`product_status` lists product ids as `<Product name>:<package>`, under known_affected,
known_not_affected, recommended (a fixed package as name-version-release) and similar. Files run
from tens of KB to over 1 MB, so the body is read with a size cap. Only SLES and openSUSE Leap
products are listed (LTSS as its own row); other SUSE products and variants are ignored.
"""

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from secbrief.connectors.base import CveConnector, Record
from secbrief.connectors.budget import Budget
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.packages import join_names, split_nvr
from secbrief.connectors.records import Finding, PlatformFindings, Remediation
from secbrief.cve_id import normalise_cve_id
from secbrief.services.platforms import LEAP, SLES, suse_platform

BASE = "https://ftp.suse.com/pub/projects/security/csaf-vex/"
PAGE = "https://www.suse.com/security/cve/"
MAX_BODY = 10 * 1024 * 1024
# ftp.suse.com answered in 4-27 s (typically ~8 s) when measured, so the design's 10 s per-source
# timeout would fail most first visits. 14 s keeps the 15 s uncached-lookup deadline (§4.2) intact.
SUSE_TIMEOUT_S = 14.0
MAX_IDS = 20_000
OWNED = frozenset({SLES, LEAP})
_STATUS = {
    "fixed": "fixed", "first_fixed": "fixed", "recommended": "fixed",
    "known_affected": "affected", "first_affected": "affected", "last_affected": "affected",
    "known_not_affected": "not_affected", "under_investigation": "under_investigation",
}  # fmt: skip


def suse_budget() -> Budget:
    # shortcut: SUSE publishes no rate limit; 30 requests/minute is self-imposed.
    return Budget(30, 60.0)


def parse_suse(data: dict[str, Any] | None, cve_id: str, retrieved_at: datetime) -> Record:
    """`data` is None when SUSE has no VEX file for the CVE."""
    url = f"{PAGE}{cve_id}.html"
    groups: dict[tuple[str, str, str, str | None], set[str]] = {}
    seen = 0
    for key, ids in (data["vulnerabilities"][0]["product_status"] if data else {}).items():
        status = _STATUS.get(key)
        if status is None:
            continue
        for pid in ids:
            seen += 1
            if seen > MAX_IDS:
                raise ValueError("too many product ids")
            product, _, pkg = pid.partition(":")
            plat = suse_platform(product)
            if plat is None or not pkg:
                continue
            name, vr = split_nvr(pkg) if status == "fixed" else (pkg, None)
            groups.setdefault((*plat, status, vr), set()).add(name)
    findings: list[Finding] = []
    for (prod, release, status, vr), names in sorted(groups.items(), key=lambda kv: str(kv[0])):
        who = join_names(names)
        summary = {
            "fixed": f"fixed in {vr}" if vr else "fixed",
            "affected": "affected, no fix published",
            "not_affected": "not affected",
            "under_investigation": "under investigation",
        }[status]
        fix = (
            (Remediation(
                kind="package_fix", text=f"SUSE security update ({who})",
                fixed_version=vr or sorted(names)[0], url=url,
            ),)
            if status == "fixed"
            else ()
        )  # fmt: skip
        findings.append(
            Finding(
                product=prod, release=release, status=status,
                vendor_product=f"{who}: {summary}", remediations=fix,
            )
        )  # fmt: skip
    return PlatformFindings(
        source_id=SuseConnector.source_id,
        source_url=url,
        retrieved_at=retrieved_at,
        cve_id=cve_id,
        family="suse",
        owned_products=OWNED,
        found=data is not None,
        findings=tuple(findings),
    )


class SuseConnector(CveConnector):
    source_id = "suse"
    allowed_hosts = frozenset({"ftp.suse.com"})

    @classmethod
    def page_url(cls, cve_id: str) -> str:
        return f"{PAGE}{cve_id}.html"

    async def fetch(self, cve_id: str) -> Sequence[Record]:
        if normalise_cve_id(cve_id) != cve_id:
            raise ValueError("invalid CVE id")
        year = cve_id.split("-")[1]
        status, body = await self.client.get_limited(
            f"{BASE}{year}/{cve_id.lower()}.json", MAX_BODY
        )
        if status != 404 and status != 200:
            raise UpstreamError(f"{self.source_id}: HTTP {status}")
        try:
            data = None if status == 404 else json.loads(body)
            if data is not None and not isinstance(data, dict):
                raise ValueError("unexpected body")
            return [parse_suse(data, cve_id, datetime.now(UTC))]
        except (json.JSONDecodeError, KeyError, IndexError, TypeError, AttributeError, ValueError):
            raise UpstreamError(f"{self.source_id}: unexpected response format") from None
