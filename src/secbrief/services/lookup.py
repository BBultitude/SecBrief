"""CVE lookup service (Design-v1 §6.3, §7.1).

CVE.org is queried first: it decides existence (404) and keeps nonexistent IDs from spending the
tiny NVD budget. The other sources are then fetched concurrently under a shared deadline. Each
source records its own status in `cve_source`, so a failure degrades one section to stale or
unavailable while everything else keeps working.
"""

import asyncio
import logging
import time
import weakref
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Engine, delete, insert, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from secbrief.connectors.base import (
    CveConnector,
    Record,
    SectionResult,
    SectionStatus,
    fetch_sections,
)
from secbrief.connectors.epss import EpssScore
from secbrief.connectors.errors import CveNotFound, SourceBusy, UpstreamError
from secbrief.connectors.records import (
    CanonicalCve,
    Finding,
    Metric,
    MsrcAdvisory,
    NvdEnrichment,
    PlatformFindings,
    VendorProduct,
)
from secbrief.services.platforms import windows_platform
from secbrief.storage.datasets import EPSS_JOB, KEV_JOB, Datasets
from secbrief.storage.db import reflect_tables
from secbrief.storage.lifecycle import LifecycleStore
from secbrief.storage.timeutil import to_utc_iso

log = logging.getLogger("secbrief.lookup")

BUSY = "busy"  # stored in cve_source.error when the source's request budget was exhausted
RETRY_AFTER = timedelta(minutes=5)  # back-off before retrying a source that just failed
# Platform status precedence when a release has several packages: worst news first.
_STATUS_ORDER = [
    "affected",
    "under_investigation",
    "will_not_fix",
    "unknown",
    "fixed",
    "not_affected",
]
UNCACHED_DEADLINE_S = 15.0  # Design-v1 §4.2: uncached lookup worst case


class CanonicalUnavailable(Exception):
    """No cached record and CVE.org could not be reached (HTTP 503 upstream_unavailable)."""


@dataclass(frozen=True)
class SourceInfo:
    source_id: str
    source_url: str
    retrieved_at: datetime | None  # last successful retrieval
    status: str  # outcome of the latest attempt: 'ok' | 'error'
    error: str | None

    @property
    def busy(self) -> bool:
        return self.status == "error" and self.error == BUSY

    @property
    def stale(self) -> bool:
        """Latest refresh failed but earlier data is being shown."""
        return self.status == "error" and self.retrieved_at is not None


@dataclass
class CveView:
    cve_id: str
    state: str
    description: str | None
    cna: str | None
    published_at: datetime | None
    last_modified_at: datetime | None
    cached_at: datetime
    metrics: list[dict[str, Any]] = field(default_factory=list)
    references: list[dict[str, Any]] = field(default_factory=list)
    cwes: list[dict[str, Any]] = field(default_factory=list)
    sources: dict[str, SourceInfo] = field(default_factory=dict)
    kev: dict[str, Any] | None = None
    epss: dict[str, Any] | None = None
    synced: dict[str, datetime | None] = field(
        default_factory=dict
    )  # last OK bulk sync per dataset
    platforms: list[dict[str, Any]] = field(default_factory=list)  # affected platforms + lifecycle
    advisories: list[dict[str, Any]] = field(default_factory=list)  # CVE-level vendor text
    cna_affected: list[dict[str, Any]] = field(default_factory=list)  # the CNA's affected[]
    cna_affected_truncated: bool = False  # the CNA listed more than the 500-row cap

    @property
    def stale(self) -> bool:
        return any(s.stale for s in self.sources.values())

    @property
    def cna_products(self) -> int:
        """Distinct products the CNA lists (a product with many version rows counts once)."""
        return len({(a["vendor"], a["product"] or a["package_name"]) for a in self.cna_affected})


def _metric_rows(cve_id: str, metrics: Sequence[Metric]) -> list[dict[str, Any]]:
    return [
        {
            "cve_id": cve_id,
            "source": m.source,
            "version": m.version,
            "base_score": m.base_score,
            "severity": m.severity,
            "vector": m.vector,
        }
        for m in metrics
    ]


CNA_AFFECTED_FIELDS = (
    "vendor", "product", "package_name", "collection_url", "version",
    "less_than", "less_than_or_equal", "version_type", "status", "default_status",
)  # fmt: skip


def _affected_rows(cve_id: str, rec: CanonicalCve) -> list[dict[str, Any]]:
    return [
        {"cve_id": cve_id, "ordinal": i, "source": "cna"}
        | {k: getattr(a, k) for k in CNA_AFFECTED_FIELDS}
        for i, a in enumerate(rec.cna_affected)
    ]


def _cwe_rows(cve_id: str, cwes: Sequence[str], source: str) -> list[dict[str, Any]]:
    return [{"cve_id": cve_id, "cwe_id": w, "source": source} for w in cwes]


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _iso(value: datetime | None) -> str | None:
    return to_utc_iso(value) if value else None


class LookupService:
    def __init__(
        self,
        engine: Engine,
        canonical: CveConnector,
        enrichment: Sequence[CveConnector],
        ttl: timedelta = timedelta(hours=24),
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        deadline_s: float = UNCACHED_DEADLINE_S,
    ) -> None:
        self._engine = engine
        self._canonical = canonical
        self._enrichment = list(enrichment)
        self._ttl = ttl
        self._now = now
        self._deadline_s = deadline_s
        self._t = reflect_tables(engine).tables
        self._datasets = Datasets(engine)
        self._lifecycle = LifecycleStore(engine)
        self._attempts: dict[tuple[str, str], datetime] = {}
        self._locks: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()

    # --- reads ---------------------------------------------------------------------------------
    def view(self, cve_id: str) -> CveView | None:
        t = self._t
        with self._engine.connect() as c:
            row = c.execute(select(t["cve"]).where(t["cve"].c.cve_id == cve_id)).mappings().first()
            if row is None:
                return None
            metrics = (
                c.execute(
                    select(t["cve_metric"])
                    .where(t["cve_metric"].c.cve_id == cve_id)
                    .order_by(t["cve_metric"].c.source, t["cve_metric"].c.version.desc())
                )
                .mappings()
                .all()
            )
            refs = (
                c.execute(
                    select(t["cve_reference"])
                    .where(t["cve_reference"].c.cve_id == cve_id)
                    .order_by(t["cve_reference"].c.reference_id)
                )
                .mappings()
                .all()
            )
            cwes = (
                c.execute(
                    select(t["cve_cwe"])
                    .where(t["cve_cwe"].c.cve_id == cve_id)
                    .order_by(t["cve_cwe"].c.source, t["cve_cwe"].c.cwe_id)
                )
                .mappings()
                .all()
            )
            affected = (
                c.execute(
                    select(t["cve_cna_affected"])
                    .where(t["cve_cna_affected"].c.cve_id == cve_id)
                    .order_by(t["cve_cna_affected"].c.ordinal)
                )
                .mappings()
                .all()
            )
            srcs = (
                c.execute(select(t["cve_source"]).where(t["cve_source"].c.cve_id == cve_id))
                .mappings()
                .all()
            )
        return CveView(
            platforms=self._lifecycle.platforms_for_cve(cve_id),
            advisories=self._lifecycle.advisories_for_cve(cve_id),
            kev=self._datasets.kev_entry(cve_id),
            epss=self._datasets.epss_entry(cve_id),
            synced={
                "kev": self._datasets.last_sync(KEV_JOB),
                "epss": self._datasets.last_sync(EPSS_JOB),
            },
            cve_id=cve_id,
            state=row["state"],
            description=row["description"],
            cna=row["cna"],
            published_at=_dt(row["published_at"]),
            last_modified_at=_dt(row["last_modified_at"]),
            cached_at=datetime.fromisoformat(row["cached_at"]),
            metrics=[
                {k: m[k] for k in ("source", "version", "base_score", "severity", "vector")}
                for m in metrics
            ],
            references=[{"url": r["url"], "tags": r["tags"]} for r in refs],
            cwes=[{"cwe_id": w["cwe_id"], "source": w["source"]} for w in cwes],
            cna_affected=[{k: a[k] for k in CNA_AFFECTED_FIELDS} for a in affected],
            cna_affected_truncated=bool(row["cna_affected_truncated"]),
            sources={
                s["source_id"]: SourceInfo(
                    s["source_id"], s["source_url"], _dt(s["retrieved_at"]), s["status"], s["error"]
                )
                for s in srcs
            },
        )

    def summary(self, cve_id: str) -> dict[str, Any]:
        """The small, read-only snapshot the watchlist compares (never calls an upstream source).
        `refresh_due` tells the client that the cached record is stale and would be refreshed by
        opening the CVE; `kev` is None until the KEV catalogue has been synced."""
        v = self.view(cve_id)
        if v is None:
            return {"cve_id": cve_id, "cached": False}
        return {
            "cve_id": cve_id,
            "cached": True,
            "state": v.state,
            "kev": None if v.kev is None and v.synced.get("kev") is None else v.kev is not None,
            "kev_date_added": v.kev["date_added"] if v.kev else None,
            "kev_due_date": v.kev["due_date"] if v.kev else None,
            "epss": v.epss["score"] if v.epss else None,
            "remediation_count": sum(len(p["remediations"]) for p in v.platforms),
            "eol": any(p["is_eol"] and p["status"] != "not_affected" for p in v.platforms),
            "last_modified_at": _iso(v.last_modified_at),
            "refresh_due": bool(self.due(cve_id, v)),
        }

    def _is_due(self, cve_id: str, source_id: str, info: SourceInfo | None) -> bool:
        if info and info.status == "ok" and info.retrieved_at:
            if self._now() - info.retrieved_at < self._ttl:
                return False
        last = self._attempts.get((cve_id, source_id))
        return not (last and self._now() - last < RETRY_AFTER)

    def due(self, cve_id: str, view: CveView | None = None) -> list[str]:
        """Source ids that need a refresh now (CVE.org first)."""
        view = view or self.view(cve_id)
        if view is None:
            return [self._canonical.source_id]
        ids = [self._canonical.source_id] + [
            c.source_id for c in self._enrichment if not c.satisfied(cve_id)
        ]
        return [s for s in ids if self._is_due(cve_id, s, view.sources.get(s))]

    # --- writes (sync; called through asyncio.to_thread) --------------------------------------
    def _upsert_source(
        self,
        conn: Any,
        cve_id: str,
        source_id: str,
        url: str,
        retrieved_at: datetime | None,
        error: str | None,
    ) -> None:
        tbl = self._t["cve_source"]
        values: dict[str, Any] = {
            "cve_id": cve_id,
            "source_id": source_id,
            "source_url": url,
            "status": "ok" if error is None else "error",
            "error": error,
            "attempted_at": to_utc_iso(self._now()),
        }
        update: dict[str, Any] = {
            k: values[k] for k in ("source_url", "status", "error", "attempted_at")
        }
        if retrieved_at is not None:  # failures keep the previous successful retrieval time
            values["retrieved_at"] = update["retrieved_at"] = to_utc_iso(retrieved_at)
        conn.execute(
            sqlite_insert(tbl)
            .values(**values)
            .on_conflict_do_update(index_elements=["cve_id", "source_id"], set_=update)
        )

    def _replace(
        self, conn: Any, name: str, cve_id: str, rows: list[dict[str, Any]], **where: Any
    ) -> None:
        tbl = self._t[name]
        cond = [tbl.c.cve_id == cve_id, *(tbl.c[k] == v for k, v in where.items())]
        conn.execute(delete(tbl).where(*cond))
        if rows:
            conn.execute(insert(tbl), rows)

    def _store_canonical(self, rec: CanonicalCve) -> None:
        cve = self._t["cve"]
        values = {
            "description": rec.description,
            "cna": rec.cna,
            "published_at": _iso(rec.published_at),
            "last_modified_at": _iso(rec.last_modified_at),
            "state": rec.state,
            "cached_at": to_utc_iso(rec.retrieved_at),
            "cna_affected_truncated": int(rec.cna_affected_truncated),
        }
        with self._engine.begin() as conn:
            conn.execute(
                sqlite_insert(cve)
                .values(cve_id=rec.cve_id, **values)
                .on_conflict_do_update(index_elements=["cve_id"], set_=values)
            )
            cid = rec.cve_id
            self._replace(conn, "cve_metric", cid, _metric_rows(cid, rec.metrics), source="cna")
            refs = [
                {"cve_id": cid, "url": r.url, "tags": r.tags, "source": rec.source_id}
                for r in rec.references
            ]
            self._replace(conn, "cve_reference", cid, refs)
            self._replace(conn, "cve_cna_affected", cid, _affected_rows(cid, rec))
            self._replace(conn, "cve_cwe", cid, _cwe_rows(cid, rec.cwes, "cna"), source="cna")
            self._upsert_source(conn, cid, rec.source_id, rec.source_url, rec.retrieved_at, None)

    def _store_nvd(self, rec: NvdEnrichment) -> None:
        cid = rec.cve_id
        with self._engine.begin() as conn:
            self._replace(conn, "cve_metric", cid, _metric_rows(cid, rec.metrics), source="nvd")
            self._replace(conn, "cve_cwe", cid, _cwe_rows(cid, rec.cwes, "nvd"), source="nvd")
            self._upsert_source(conn, cid, rec.source_id, rec.source_url, rec.retrieved_at, None)

    def _store_msrc(self, rec: MsrcAdvisory) -> None:
        cid, sid = rec.cve_id, rec.source_id
        by_platform: dict[int, list[VendorProduct]] = {}
        for p in rec.products:  # platform rows are created first: ensure_platform has its own txn
            pid = self._lifecycle.ensure_platform("windows", *windows_platform(p.name))
            by_platform.setdefault(pid, []).append(p)
        stamp = to_utc_iso(rec.retrieved_at)
        remediations, vendor_names = [], []
        for pid, prods in by_platform.items():
            seen: set[tuple[str, str | None]] = set()
            for p in prods:
                vendor_names.append(
                    {"cve_id": cid, "platform_id": pid, "source_id": sid, "vendor_product": p.name}
                )
                for kb in p.kbs:
                    if (kb.kb_number, kb.fixed_build) in seen:  # same KB for each architecture
                        continue
                    seen.add((kb.kb_number, kb.fixed_build))
                    notes = [
                        kb.kind,
                        "Extended Security Updates (ESU)" if p.family == "ESU" else None,
                        f"Reboot required: {kb.reboot_required}" if kb.reboot_required else None,
                        f"Supersedes: {kb.supersedes}" if kb.supersedes else None,
                    ]
                    remediations.append(
                        {
                            "cve_id": cid, "platform_id": pid, "type": "kb",
                            "kb_number": kb.kb_number, "fixed_version": kb.fixed_build,
                            "text": "; ".join(n for n in notes if n) or None,
                            "source_id": sid, "source_url": kb.url, "retrieved_at": stamp,
                        }
                    )  # fmt: skip
        adv_rows = [
            {"cve_id": cid, "source_id": sid, "kind": a.kind, "ordinal": i, "text": a.text}
            for i, a in enumerate(rec.advisories)
        ]
        self._write_platform_data(
            rec, "windows", None, dict.fromkeys(by_platform, "affected"),
            remediations, vendor_names, adv_rows,
        )  # fmt: skip

    def _write_platform_data(
        self,
        rec: Record,
        family: str,
        owned: frozenset[str] | None,
        statuses: dict[int, str],
        remediations: list[dict[str, Any]],
        vendor_names: list[dict[str, Any]],
        adv_rows: list[dict[str, Any]],
    ) -> None:
        """Replace this source's platform findings for the CVE in one transaction. `owned` limits
        which platform.product rows of the family this source may delete (None: the whole family),
        so two sources sharing a family (Debian and Ubuntu) never clobber each other."""
        cid, sid = rec.cve_id, rec.source_id  # type: ignore[attr-defined]
        plat, ap = self._t["platform"], self._t["affected_platform"]
        with self._engine.begin() as conn:
            mine = select(plat.c.platform_id).where(plat.c.family == family)
            if owned is not None:
                mine = mine.where(plat.c.product.in_(owned))
            conn.execute(delete(ap).where(ap.c.cve_id == cid, ap.c.platform_id.in_(mine)))
            for name in ("remediation", "affected_vendor_product", "cve_advisory"):
                self._replace(conn, name, cid, [], source_id=sid)  # clear this source's rows
            for name, rows in (
                ("remediation", remediations),
                ("affected_vendor_product", vendor_names),
                ("cve_advisory", adv_rows),
                ("affected_platform", [
                    {"cve_id": cid, "platform_id": pid, "status": st}
                    for pid, st in statuses.items()
                ]),
            ):  # fmt: skip
                if rows:
                    conn.execute(insert(self._t[name]), rows)
            self._upsert_source(conn, cid, sid, rec.source_url, rec.retrieved_at, None)

    def _store_findings(self, rec: PlatformFindings) -> None:
        cid, sid = rec.cve_id, rec.source_id
        by_platform: dict[int, list[Finding]] = {}
        for f in rec.findings:  # platform rows first: ensure_platform has its own transaction
            pid = self._lifecycle.ensure_platform(rec.family, f.product, f.release)
            by_platform.setdefault(pid, []).append(f)
        stamp = to_utc_iso(rec.retrieved_at)
        statuses: dict[int, str] = {}
        remediations: list[dict[str, Any]] = []
        vendor_names = []
        for pid, fs in by_platform.items():
            # One status per platform: the least reassuring finding among its packages wins.
            statuses[pid] = min((f.status for f in fs), key=_STATUS_ORDER.index)
            seen: set[tuple[str | None, str | None, str]] = set()
            for f in fs:
                vendor_names.append(
                    {
                        "cve_id": cid, "platform_id": pid, "source_id": sid,
                        "vendor_product": f.vendor_product,
                    }
                )  # fmt: skip
                for r in f.remediations:
                    if (r.fixed_version, r.text, r.url) in seen:
                        continue
                    seen.add((r.fixed_version, r.text, r.url))
                    remediations.append(
                        {
                            "cve_id": cid, "platform_id": pid, "type": r.kind,
                            "kb_number": None, "fixed_version": r.fixed_version, "text": r.text,
                            "source_id": sid, "source_url": r.url, "retrieved_at": stamp,
                        }
                    )  # fmt: skip
        adv_rows = [
            {"cve_id": cid, "source_id": sid, "kind": a.kind, "ordinal": i, "text": a.text}
            for i, a in enumerate(rec.advisories)
        ]
        self._write_platform_data(
            rec, rec.family, rec.owned_products, statuses, remediations, vendor_names, adv_rows
        )

    def _record_failure(self, cve_id: str, source_id: str, url: str, error: str) -> None:
        with self._engine.begin() as conn:
            exists = conn.execute(
                select(self._t["cve"].c.cve_id).where(self._t["cve"].c.cve_id == cve_id)
            ).first()
            if exists:  # cve_source rows need a parent cve row
                self._upsert_source(conn, cve_id, source_id, url, None, error[:200])

    # --- refresh (async) ----------------------------------------------------------------------
    def _note_attempt(self, cve_id: str, source_id: str) -> None:
        """Remember an attempt for the back-off. An attempt older than `RETRY_AFTER` already counts
        as absent in `_is_due`, so it is dropped here and the map cannot grow for ever."""
        now = self._now()
        # shortcut: scans every entry per insert; only the last five minutes are kept, so it stays
        # small. Upgrade only if the lookup-miss limit is raised a great deal.
        for key in [k for k, t in self._attempts.items() if now - t >= RETRY_AFTER]:
            del self._attempts[key]
        self._attempts[(cve_id, source_id)] = now

    def _lock(self, cve_id: str) -> asyncio.Lock:
        lock = self._locks.get(cve_id)
        if lock is None:
            lock = self._locks[cve_id] = asyncio.Lock()
        return lock

    async def refresh_canonical(self, cve_id: str) -> None:
        """Raises CveNotFound, or CanonicalUnavailable when there is nothing cached to show."""
        async with self._lock(cve_id):  # concurrent visitors share one upstream call
            view = await asyncio.to_thread(self.view, cve_id)
            if self._canonical.source_id not in await asyncio.to_thread(self.due, cve_id, view):
                return
            self._note_attempt(cve_id, self._canonical.source_id)
            try:
                [rec] = await self._canonical.fetch(cve_id)
            except CveNotFound:
                raise
            except UpstreamError as exc:
                error = BUSY if isinstance(exc, SourceBusy) else str(exc)
                await asyncio.to_thread(
                    self._record_failure, cve_id, self._canonical.source_id,
                    self._canonical.page_url(cve_id), error,
                )  # fmt: skip
                if view is None:
                    raise CanonicalUnavailable(error) from exc
                return
            if not isinstance(rec, CanonicalCve):
                raise TypeError(f"{self._canonical.source_id} returned {type(rec).__name__}")
            await asyncio.to_thread(self._store_canonical, rec)

    async def refresh_enrichment(self, cve_id: str, timeout: float | None = None) -> None:
        """Refresh due non-canonical sources. The CVE must already be cached."""
        async with self._lock(cve_id):
            view = await asyncio.to_thread(self.view, cve_id)
            if view is None:
                return
            due = set(await asyncio.to_thread(self.due, cve_id, view))
            conns = [c for c in self._enrichment if c.source_id in due]
            for c in conns:
                self._note_attempt(cve_id, c.source_id)
            results = await fetch_sections(conns, cve_id, timeout or self._deadline_s)
            for c in conns:
                await asyncio.to_thread(self._apply, c, results[c.source_id], cve_id)

    def _apply(self, conn: CveConnector, res: SectionResult, cve_id: str) -> None:
        if res.status is SectionStatus.OK:
            for rec in res.records:
                if isinstance(rec, NvdEnrichment):
                    self._store_nvd(rec)
                elif isinstance(rec, MsrcAdvisory):
                    self._store_msrc(rec)
                elif isinstance(rec, PlatformFindings):
                    self._store_findings(rec)
                elif isinstance(rec, EpssScore):
                    self._datasets.upsert_epss_latest(
                        rec.cve_id, rec.score, rec.percentile, rec.score_date
                    )
            return
        error = BUSY if res.status is SectionStatus.BUSY else (res.error or "unavailable")
        self._record_failure(cve_id, conn.source_id, conn.page_url(cve_id), error)

    async def refresh(self, cve_id: str, *, enrichment: bool = True) -> None:
        """Canonical first, then (optionally) the rest within the remaining 15 s deadline."""
        started = time.monotonic()
        await self.refresh_canonical(cve_id)
        if enrichment:
            await self.refresh_enrichment(
                cve_id, max(1.0, self._deadline_s - (time.monotonic() - started))
            )
