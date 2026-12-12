"""Connector interface and normalised-record base (Design-v1 §6.4).

Per-CVE sources implement `CveConnector.fetch`; bulk sources implement `BulkConnector.sync`.
Concrete record types subclass `Record`, so every fact carries its provenance.
"""

import asyncio
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, ClassVar

from secbrief.connectors.budget import Budget
from secbrief.connectors.client import UpstreamClient
from secbrief.connectors.errors import SourceBusy, UpstreamError


@dataclass(frozen=True, kw_only=True)
class Record:
    source_id: str
    source_url: str
    retrieved_at: datetime


class Connector(ABC):
    source_id: ClassVar[str]
    allowed_hosts: ClassVar[frozenset[str]]

    def __init__(self, client: UpstreamClient) -> None:
        self.client = client

    @classmethod
    def build_client(cls, budget: Budget | None = None, **kwargs: Any) -> UpstreamClient:
        """HTTP client restricted to this connector's declared hosts, sharing `budget`."""
        return UpstreamClient(cls.source_id, cls.allowed_hosts, budget, **kwargs)


class CveConnector(Connector):
    @abstractmethod
    async def fetch(self, cve_id: str) -> Sequence[Record]: ...


class BulkConnector(Connector):
    @abstractmethod
    async def sync(self) -> int:
        """Download and upsert the dataset; return the number of records changed."""


class SectionStatus(StrEnum):
    OK = "ok"
    BUSY = "busy"  # budget exhausted: caller serves cached data, "Source busy"
    UNAVAILABLE = "unavailable"  # failed: caller serves stale cache or "Source unavailable"


@dataclass(frozen=True)
class SectionResult:
    source_id: str
    status: SectionStatus
    records: Sequence[Record] = field(default_factory=tuple)
    error: str | None = None


async def _one(conn: CveConnector, cve_id: str) -> SectionResult:
    try:
        return SectionResult(conn.source_id, SectionStatus.OK, await conn.fetch(cve_id))
    except SourceBusy as exc:
        return SectionResult(conn.source_id, SectionStatus.BUSY, error=str(exc))
    except UpstreamError as exc:
        return SectionResult(conn.source_id, SectionStatus.UNAVAILABLE, error=str(exc))


async def fetch_sections(
    connectors: Sequence[CveConnector], cve_id: str
) -> dict[str, SectionResult]:
    """Concurrent fan-out. One source failing never fails the others (partial success)."""
    results = await asyncio.gather(*(_one(c, cve_id) for c in connectors))
    return {r.source_id: r for r in results}
