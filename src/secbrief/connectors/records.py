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


@dataclass(frozen=True, kw_only=True)
class NvdEnrichment(Record):
    cve_id: str
    found: bool  # False: NVD has no record yet (not an error)
    metrics: tuple[Metric, ...]
    cwes: tuple[str, ...]
