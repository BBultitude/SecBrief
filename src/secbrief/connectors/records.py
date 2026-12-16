"""Normalised CVE records produced by the CVE.org and NVD connectors."""

from dataclasses import dataclass
from datetime import datetime

from secbrief.connectors.base import Record


@dataclass(frozen=True, kw_only=True)
class Metric:
    source: str  # 'cna' or 'nvd'
    version: str  # '3.0', '3.1' or '4.0'
    base_score: float | None
    severity: str | None
    vector: str | None


@dataclass(frozen=True, kw_only=True)
class Reference:
    url: str
    tags: str | None


@dataclass(frozen=True, kw_only=True)
class CnaAffected:
    """One row of the CNA's `affected[]` statement (Design-v3 §7.3): a version element, or an entry
    with no versions carrying only its default status. Strings are already cleaned and capped."""

    vendor: str | None
    product: str | None
    package_name: str | None
    collection_url: str | None  # absolute https URL only
    version: str | None
    less_than: str | None
    less_than_or_equal: str | None
    version_type: str | None
    status: str  # affected | unaffected | unknown
    default_status: str | None


@dataclass(frozen=True, kw_only=True)
class CanonicalCve(Record):
    cve_id: str
    state: str  # 'published' or 'rejected'
    description: str | None
    cna: str | None
    published_at: datetime | None
    last_modified_at: datetime | None
    metrics: tuple[Metric, ...]
    references: tuple[Reference, ...]
    cwes: tuple[str, ...]
    cna_affected: tuple[CnaAffected, ...] = ()
    cna_affected_truncated: bool = False  # the CNA listed more than MAX_AFFECTED_ROWS


@dataclass(frozen=True, kw_only=True)
class NvdEnrichment(Record):
    cve_id: str
    found: bool  # False: NVD has no record yet (not an error)
    metrics: tuple[Metric, ...]
    cwes: tuple[str, ...]


@dataclass(frozen=True, kw_only=True)
class VendorKb:
    kb_number: str
    url: str  # vendor KB page (https only)
    kind: str | None  # e.g. "Monthly Rollup", "Security Only"
    fixed_build: str | None
    reboot_required: str | None
    supersedes: str | None


@dataclass(frozen=True, kw_only=True)
class VendorProduct:
    name: str  # raw vendor product name, shown next to the mapped platform
    family: str  # vendor's own grouping (MSRC: "Windows" or "ESU")
    kbs: tuple[VendorKb, ...]  # empty: the vendor lists the product with no published update


@dataclass(frozen=True, kw_only=True)
class Advisory:
    kind: str  # 'mitigation' | 'workaround' | 'faq' | 'exploitability'
    text: str  # vendor HTML or plain text, untrusted: sanitised at render time


@dataclass(frozen=True, kw_only=True)
class MsrcAdvisory(Record):
    cve_id: str
    found: bool  # False: MSRC has no entry for this CVE (not an error)
    advisories: tuple[Advisory, ...]
    products: tuple[VendorProduct, ...]


@dataclass(frozen=True, kw_only=True)
class Remediation:
    kind: str  # 'package_fix' ...
    text: str | None
    fixed_version: str | None
    url: str  # vendor page for this fix (https)


@dataclass(frozen=True, kw_only=True)
class Finding:
    """One package's status on one release (a platform can have several findings)."""

    product: str  # canonical platform.product, e.g. "Debian"
    release: str  # endoflife.date release name, e.g. "12"
    status: str  # affected|fixed|not_affected|under_investigation|will_not_fix|unknown
    vendor_product: str  # e.g. "openssh: fixed in 1:9.2p1-2+deb12u3"
    remediations: tuple[Remediation, ...]


@dataclass(frozen=True, kw_only=True)
class PlatformFindings(Record):
    cve_id: str
    family: str  # platform.family
    owned_products: frozenset[str]  # platform.product values this source is responsible for
    found: bool  # False: the source has no entry for this CVE (not an error)
    findings: tuple[Finding, ...]
    advisories: tuple["Advisory", ...] = ()  # CVE-level vendor text (mitigation, statement)
