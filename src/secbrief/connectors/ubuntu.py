"""Ubuntu Security connector: per-release status and fixed versions for one CVE.

P-01 (recorded 2026-12-12, no key): `GET https://ubuntu.com/security/cves/{CVE}.json` returns the
CVE with `packages: [{name, statuses: [{release_codename, status, description, pocket}]}]`;
`description` is the fixed version when status is `released`, otherwise a short note. An unknown
CVE is HTTP 404 `{"message": ...}`. Cold responses are slow and sometimes 504 (seen: 17 s, 42 s,
50 s), so the 10 s per-source timeout will show "Source unavailable" on a first visit; a later
visit succeeds once Ubuntu has cached the answer.
"""

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from secbrief.connectors.base import CveConnector, Record, require_ok
from secbrief.connectors.budget import Budget
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.records import Finding, PlatformFindings, Remediation
from secbrief.cve_id import normalise_cve_id
from secbrief.services.platforms import UBUNTU_RELEASES

API = "https://ubuntu.com/security/cves/"
PAGE = "https://ubuntu.com/security/"
MAX_PACKAGES = 200
MAX_STATUSES = 60
_STATUS = {
    "released": "fixed",
    "not-affected": "not_affected",
    "ignored": "will_not_fix",
    "needs-triage": "under_investigation",
    "needed": "affected",
    "active": "affected",
    "pending": "affected",
    "deferred": "affected",
}


def ubuntu_budget() -> Budget:
    # shortcut: Ubuntu publishes no rate limit; 30 requests/minute is self-imposed, raise it if
    # real traffic shows the upstream tolerates more.
    return Budget(30, 60.0)


def _clip(value: Any, limit: int = 120) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def parse_ubuntu(data: dict[str, Any] | None, cve_id: str, retrieved_at: datetime) -> Record:
    """`data` is None when Ubuntu has no entry for the CVE."""
    url = PAGE + cve_id
    findings: list[Finding] = []
    for pkg in (data or {}).get("packages", [])[:MAX_PACKAGES]:
        name = _clip(pkg["name"], 80)
        for s in pkg["statuses"][:MAX_STATUSES]:
            codename, raw = s["release_codename"], s["status"]
            if codename == "upstream" or raw == "DNE":  # not a release / package absent there
                continue
            status, note = _STATUS.get(raw, "unknown"), _clip(s.get("description"))
            esm = str(s.get("pocket", "")).startswith("esm")
            summary = {
                "fixed": f"fixed in {note}" if note else "fixed",
                "not_affected": f"not affected ({note})" if note else "not affected",
                "will_not_fix": f"will not be fixed ({note})" if note else "will not be fixed",
            }.get(status, raw)
            if esm:
                summary += " (Ubuntu Pro / ESM)"
            fix = (
                (Remediation(
                    kind="package_fix",
                    text=name + (" (Ubuntu Pro / ESM)" if esm else ""),
                    fixed_version=note or None,
                    url=url,
                ),)
                if status == "fixed"
                else ()
            )  # fmt: skip
            findings.append(
                Finding(
                    product="Ubuntu",
                    release=UBUNTU_RELEASES.get(codename, codename),
                    status=status,
                    vendor_product=f"{name}: {summary}",
                    remediations=fix,
                )
            )
    return PlatformFindings(
        source_id=UbuntuConnector.source_id,
        source_url=url,
        retrieved_at=retrieved_at,
        cve_id=cve_id,
        family="debian",
        owned_products=frozenset({"Ubuntu"}),
        found=data is not None,
        findings=tuple(findings),
    )


class UbuntuConnector(CveConnector):
    source_id = "ubuntu"
    allowed_hosts = frozenset({"ubuntu.com"})

    @classmethod
    def page_url(cls, cve_id: str) -> str:
        return PAGE + cve_id

    async def fetch(self, cve_id: str) -> Sequence[Record]:
        if normalise_cve_id(cve_id) != cve_id:
            raise ValueError("invalid CVE id")
        resp = await self.client.get(f"{API}{cve_id}.json", headers={"Accept": "application/json"})
        if resp.status_code != 404:
            require_ok(self.source_id, resp)
        try:
            data = None if resp.status_code == 404 else resp.json()
            return [parse_ubuntu(data, cve_id, datetime.now(UTC))]
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError, ValueError):
            raise UpstreamError(f"{self.source_id}: unexpected response format") from None
