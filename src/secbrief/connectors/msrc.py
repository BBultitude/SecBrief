"""Microsoft MSRC Security Update Guide connector: Windows products, KBs and vendor advice.

Two per-CVE calls (P-01, recorded 2026-12-12, no key): `vulnerability/{CVE}` (exploitability and the
Mitigation / Workaround / FAQ articles; 404 when MSRC has no entry) and an OData query on
`affectedProduct` (one row per product and architecture, with KB articles; 200 with no rows when
unknown). Vendor text is kept verbatim and sanitised only at render time.
"""

import asyncio
import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from secbrief.connectors.base import CveConnector, Record, require_ok
from secbrief.connectors.budget import Budget
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.records import Advisory, MsrcAdvisory, VendorKb, VendorProduct
from secbrief.cve_id import normalise_cve_id

BASE = "https://api.msrc.microsoft.com/sug/v2.0/en-US/"
MAX_ARTICLES = 50
MAX_TEXT = 20_000  # per article; vendor text is untrusted input
_OS_FAMILIES = frozenset({"Windows", "ESU"})  # other families (Azure, SQL Server...) are not OS
_ARTICLES = {"Mitigation": "mitigation", "Workaround": "workaround", "FAQ": "faq"}
_KB_URL = "https://support.microsoft.com/help/"


def msrc_budget() -> Budget:
    # shortcut: MSRC publishes no rate limit; 60 requests/minute (30 lookups) is self-imposed,
    # raise it if real traffic shows the upstream tolerates more.
    return Budget(60, 60.0)


def _s(value: Any) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _kb(raw: dict[str, Any]) -> VendorKb | None:
    number = _s(raw.get("articleName"))
    if number is None or len(number) > 40:
        return None
    url = _s(raw.get("articleUrl"))
    if url is None or not url.startswith("https://"):  # never render a vendor-supplied scheme
        url = _KB_URL + number
    return VendorKb(
        kb_number=number,
        url=url,
        kind=_s(raw.get("downloadName")),
        fixed_build=_s(raw.get("fixedBuildNumber")),
        reboot_required=_s(raw.get("rebootRequired")),
        supersedes=_s(raw.get("supercedence")),
    )


def _exploitability(vuln: dict[str, Any]) -> str | None:
    parts = [
        f"{label}: {v}"
        for label, key in (
            ("Publicly disclosed", "publiclyDisclosed"),
            ("Exploited", "exploited"),
            ("Exploitability assessment (latest software release)", "latestSoftwareRelease"),
            ("Exploitability assessment (older software releases)", "olderSoftwareRelease"),
        )
        if (v := _s(vuln.get(key)))
    ]
    return ". ".join(parts) + "." if parts else None


def parse_msrc(
    vuln: dict[str, Any] | None, products: dict[str, Any], cve_id: str, retrieved_at: datetime
) -> MsrcAdvisory:
    rows = products["value"]
    if products.get("@odata.count", len(rows)) > len(rows):
        raise UpstreamError("msrc: product list was truncated")  # we do not follow paging
    advisories: list[Advisory] = []
    if vuln is not None:
        if text := _exploitability(vuln):
            advisories.append(Advisory(kind="exploitability", text=text))
        for art in vuln.get("articles", [])[:MAX_ARTICLES]:
            kind, body = _ARTICLES.get(art.get("articleType")), _s(art.get("description"))
            if kind and body:
                advisories.append(Advisory(kind=kind, text=body[:MAX_TEXT]))
    prods = tuple(
        VendorProduct(
            name=name,
            family=r["productFamily"],
            kbs=tuple(kb for raw in r.get("kbArticles") or [] if (kb := _kb(raw))),
        )
        for r in rows
        if r.get("productFamily") in _OS_FAMILIES
        and (name := _s(r.get("product")))
        and name.startswith("Windows")  # drops non-OS items filed under the Windows family
    )
    return MsrcAdvisory(
        source_id=MsrcConnector.source_id,
        source_url=MsrcConnector.page_url(cve_id),
        retrieved_at=retrieved_at,
        cve_id=cve_id,
        found=vuln is not None or bool(rows),
        advisories=tuple(advisories),
        products=prods,
    )


class MsrcConnector(CveConnector):
    source_id = "msrc"
    allowed_hosts = frozenset({"api.msrc.microsoft.com"})

    @classmethod
    def page_url(cls, cve_id: str) -> str:
        return f"https://msrc.microsoft.com/update-guide/vulnerability/{cve_id}"

    async def fetch(self, cve_id: str) -> Sequence[Record]:
        if normalise_cve_id(cve_id) != cve_id:  # also what makes the OData filter below safe
            raise ValueError("invalid CVE id")
        hdr = {"Accept": "application/json"}
        results = await asyncio.gather(
            self.client.get(f"{BASE}vulnerability/{cve_id}", headers=hdr),
            self.client.get(
                f"{BASE}affectedProduct",
                params={"$filter": f"cveNumber eq '{cve_id}'"},
                headers=hdr,
            ),
            return_exceptions=True,
        )
        vuln_resp, prod_resp = results
        if isinstance(vuln_resp, BaseException):
            raise vuln_resp
        if isinstance(prod_resp, BaseException):
            raise prod_resp
        if vuln_resp.status_code != 404:
            require_ok(self.source_id, vuln_resp)
        require_ok(self.source_id, prod_resp)
        try:
            vuln = None if vuln_resp.status_code == 404 else vuln_resp.json()
            return [parse_msrc(vuln, prod_resp.json(), cve_id, datetime.now(UTC))]
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError, ValueError):
            raise UpstreamError(f"{self.source_id}: unexpected response format") from None
