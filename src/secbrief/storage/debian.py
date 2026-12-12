"""Local mirror of the Debian Security Tracker (`debian_tracker`)."""

import re
import time
from collections.abc import Iterator
from datetime import datetime
from itertools import groupby
from typing import Any

from sqlalchemy import Engine, delete, or_, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from secbrief.storage.datasets import COMMIT_PAUSE_S, COMMIT_ROWS, Datasets, _chunks
from secbrief.storage.db import reflect_tables

DEBIAN_JOB = "debian_sync"
MIN_ROWS = 50_000  # the real mirror has ~230k; a file this small is a fault, never mirror it
MAX_BAD_FRACTION = 0.01
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_STATUSES = {"resolved", "open", "undetermined"}
_COLS = ("status", "fixed_version", "urgency", "note")


def cve_rows(package: str, cve_id: str, info: Any) -> Iterator[dict[str, Any]]:
    """Mirror rows for one CVE entry of a source package. `sid` (unstable) is excluded: it has no
    lifecycle and would only add noise. Non-CVE ids (TEMP-...) are skipped. KeyError/TypeError on
    an unexpected shape (callers turn that into ValueError)."""
    if not _CVE.match(cve_id):
        return
    for release, ri in info["releases"].items():
        if release == "sid":
            continue
        yield {
            "cve_id": cve_id,
            "package": package,
            "release": release,
            "status": ri["status"],
            "fixed_version": ri.get("fixed_version"),
            "urgency": ri.get("urgency"),
            "note": ri.get("nodsa_reason"),
        }


def tracker_rows(package: str, cves: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Mirror rows for a whole source package (`{cve_id: entry}`)."""
    if not isinstance(cves, dict):
        raise ValueError("unexpected tracker structure")
    for cve_id, info in cves.items():
        yield from cve_rows(package, cve_id, info)


class DebianStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._t = reflect_tables(engine).tables
        self._datasets = Datasets(engine)

    def load(self, rows: Any) -> int:
        """Mirror `rows` (a zero-argument callable returning a fresh iterator of row dicts).

        Pass 1 validates and writes nothing (ValueError if the data looks wrong). Pass 2 upserts in
        chunked commits so the SQLite write lock is released regularly (same approved deviation
        from Design-v1 §7.2 as EPSS); only rows that actually differ are written. Pruning runs per
        package, so memory stays bounded by the largest package, and a final pass removes packages
        that disappeared. Re-running is idempotent. Returns rows changed.
        """
        seen = bad = 0
        for row in rows():
            if row["status"] in _STATUSES:
                seen += 1
            else:
                bad += 1
        if seen < MIN_ROWS or bad > seen * MAX_BAD_FRACTION:
            raise ValueError(f"Debian tracker rejected: {seen} valid rows, {bad} invalid")
        tbl = self._t["debian_tracker"]
        up = sqlite_insert(tbl)
        up = up.on_conflict_do_update(
            index_elements=["cve_id", "package", "release"],
            set_={k: getattr(up.excluded, k) for k in _COLS},
            where=or_(*(tbl.c[k].is_distinct_from(getattr(up.excluded, k)) for k in _COLS)),
        )
        changed, packages = 0, set[str]()
        pending: list[dict[str, Any]] = []
        first = True

        def flush() -> None:
            nonlocal changed, pending, first
            if pending:
                if not first:
                    time.sleep(COMMIT_PAUSE_S)  # let waiting writers (visitor lookups) in
                first = False
                with self._engine.begin() as c:
                    changed += max(c.execute(up, pending).rowcount, 0)
                pending = []

        good = (r for r in rows() if r["status"] in _STATUSES)
        for package, group in groupby(good, key=lambda r: r["package"]):
            batch = list(group)  # rows arrive grouped by package; one package fits in memory
            packages.add(package)
            pending += batch
            if len(pending) >= COMMIT_ROWS:
                flush()
            changed += self._prune_package(package, {(r["cve_id"], r["release"]) for r in batch})
        flush()
        with self._engine.begin() as c:  # packages the tracker no longer lists at all
            gone = [p for (p,) in c.execute(select(tbl.c.package).distinct()) if p not in packages]
            for chunk in _chunks(iter([{"p": p} for p in gone]), 500):
                res = c.execute(delete(tbl).where(tbl.c.package.in_([x["p"] for x in chunk])))
                changed += max(res.rowcount, 0)
        return changed

    def _prune_package(self, package: str, keep: set[tuple[str, str]]) -> int:
        """Delete this package's rows that are no longer in the tracker."""
        tbl = self._t["debian_tracker"]
        with self._engine.begin() as c:
            stale = [
                (r.cve_id, r.release)
                for r in c.execute(
                    select(tbl.c.cve_id, tbl.c.release).where(tbl.c.package == package)
                )
                if (r.cve_id, r.release) not in keep
            ]
            for cve_id, release in stale:
                c.execute(
                    delete(tbl).where(
                        tbl.c.package == package, tbl.c.cve_id == cve_id, tbl.c.release == release
                    )
                )
        return len(stale)

    def rows_for_cve(self, cve_id: str) -> list[dict[str, Any]]:
        tbl = self._t["debian_tracker"]
        with self._engine.connect() as c:
            q = select(tbl).where(tbl.c.cve_id == cve_id).order_by(tbl.c.package, tbl.c.release)
            return [dict(r) for r in c.execute(q).mappings()]

    def last_sync(self) -> datetime | None:
        return self._datasets.last_sync(DEBIAN_JOB)
