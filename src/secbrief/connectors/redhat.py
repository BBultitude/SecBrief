"""Red Hat Security Data API connector: RHEL per-release status, errata and fixed packages.

P-01 (recorded 2026-12-12, no key): `GET https://access.redhat.com/hydra/rest/securitydata/cve/{CVE}.json`
returns `affected_release[]` (product_name, advisory RHSA/RHBA, package NEVRA, release_date, cpe),
`package_state[]` (product_name, fix_state, package_name), `mitigation` ({value, lang}) and
`statement` (text). Unknown CVE is HTTP 404. Only the base "Red Hat Enterprise Linux N" releases
are listed; layered streams (EUS/AUS/E4S/TUS/SAP) and layered products are not. Rocky, Alma and
Oracle Linux are shown as rebuilds of RHEL N with a link to each distro's own errata; their errata
are not imported and no status is claimed for them.
"""

import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from secbrief.connectors.base import CveConnector, Record, require_ok
from secbrief.connectors.budget import Budget
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.records import Advisory, Finding, PlatformFindings, Remediation
from secbrief.cve_id import normalise_cve_id
from secbrief.services.platforms import REBUILD_ERRATA, REBUILD_RELEASES

API = "https://access.redhat.com/hydra/rest/securitydata/cve/"
PAGE = "https://access.redhat.com/security/cve/"
ERRATA = "https://access.redhat.com/errata/"
MAX_ROWS = 2000
MAX_TEXT = 20_000
RHEL = "Red Hat Enterprise Linux"
OWNED = frozenset({RHEL, *REBUILD_RELEASES})
_BASE = re.compile(r"^Red Hat Enterprise Linux (\d{1,2})$")
_ADVISORY = re.compile(r"^RH[A-Z]{2}-\d{4}:\d{1,6}$")
_STATE = {
    "Not affected": ("not_affected", "not affected"),
    "Affected": ("affected", "affected, no fix yet"),
    "Fix deferred": ("affected", "fix deferred"),
    "Will not fix": ("will_not_fix", "will not be fixed"),
    "Out of support scope": ("will_not_fix", "out of support scope"),
    "New": ("under_investigation", "new, not yet analysed"),
    "Under investigation": ("under_investigation", "under investigation"),
}


def redhat_budget() -> Budget:
    # shortcut: Red Hat publishes no per-client limit for this API; 30 requests/minute is
    # self-imposed, raise it if real traffic shows the upstream tolerates more.
    return Budget(30, 60.0)


def _text(value: Any) -> str | None:
    if isinstance(value, dict):
        value = value.get("value")
    return value.strip()[:MAX_TEXT] or None if isinstance(value, str) else None


def parse_redhat(data: dict[str, Any] | None, cve_id: str, retrieved_at: datetime) -> Record:
    """`data` is None when Red Hat has no entry for the CVE."""
    url = PAGE + cve_id
    base: dict[tuple[str, str], list[Finding]] = {}  # (release, status) -> findings, for rebuilds
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def add(release: str, status: str, label: str, fix: tuple[Remediation, ...] = ()) -> None:
        if (release, label) in seen:  # Red Hat lists each fix once per CPE: keep one
            return
        seen.add((release, label))
        f = Finding(
            product=RHEL, release=release, status=status, vendor_product=label, remediations=fix
        )
        findings.append(f)
        base.setdefault((release, status), []).append(f)

    for st in (data or {}).get("package_state", [])[:MAX_ROWS]:
        m = _BASE.match(st["product_name"])
        if not m:
            continue
        status, summary = _STATE.get(st["fix_state"], ("unknown", st["fix_state"][:40].lower()))
        add(m[1], status, f"{st['package_name'][:80]}: {summary}")
    for ar in (data or {}).get("affected_release", [])[:MAX_ROWS]:
        m = _BASE.match(ar["product_name"])
        if not m or not _ADVISORY.match(ar["advisory"]):
            continue
        pkg, adv = ar["package"][:120], ar["advisory"]
        released = str(ar.get("release_date", ""))[:10]
        fix = Remediation(
            kind="package_fix",
            text=f"{adv}" + (f", released {released}" if released else ""),
            fixed_version=pkg,
            url=ERRATA + adv,
        )
        add(m[1], "fixed", f"{pkg}: fixed by {adv}", (fix,))

    # Rebuilds: one row per distro for each RHEL major that has findings. No status is claimed.
    for distro, majors in REBUILD_RELEASES.items():
        for release in sorted({f.release for f in findings} & majors, key=int):
            red_hat = min(
                (s for (r, s) in base if r == release), key=_RANK.index
            )  # the least reassuring Red Hat status for that release, for context only
            findings.append(
                Finding(
                    product=distro,
                    release=release,
                    status="unknown",
                    vendor_product=(
                        f"rebuild of RHEL {release} (Red Hat status: {red_hat.replace('_', ' ')})"
                    ),
                    remediations=(
                        Remediation(
                            kind="update",
                            text=(
                                f"{distro} {release} is a rebuild of RHEL {release}. It publishes "
                                "its own errata, which can differ from Red Hat's and are not "
                                "imported here."
                            ),
                            fixed_version=None,
                            url=REBUILD_ERRATA[distro],
                        ),
                    ),
                )
            )
    advisories = tuple(
        Advisory(kind=kind, text=text)
        for kind, text in (
            ("mitigation", _text((data or {}).get("mitigation"))),
            ("statement", _text((data or {}).get("statement"))),
        )
        if text
    )
    return PlatformFindings(
        source_id=RedHatConnector.source_id,
        source_url=url,
        retrieved_at=retrieved_at,
        cve_id=cve_id,
        family="redhat",
        owned_products=OWNED,
        found=data is not None,
        findings=tuple(findings),
        advisories=advisories,
    )


_RANK = ["affected", "under_investigation", "will_not_fix", "unknown", "fixed", "not_affected"]


class RedHatConnector(CveConnector):
    source_id = "redhat"
    allowed_hosts = frozenset({"access.redhat.com"})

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
            if data is not None and not isinstance(data, dict):
                raise ValueError("unexpected body")
            return [parse_redhat(data, cve_id, datetime.now(UTC))]
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError, ValueError):
            raise UpstreamError(f"{self.source_id}: unexpected response format") from None
