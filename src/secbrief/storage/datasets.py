"""KEV and EPSS bulk datasets (Design-v1 §7.2, §7.3): single-transaction loads, bounded snapshot
retention, and the queries behind the Exploited / Now Critical view."""

import csv
import gzip
import re
import time
from collections.abc import Iterator, Sequence
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, and_, delete, func, insert, or_, select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from secbrief.news.store import MAX_CVES_FOR_GROUPING
from secbrief.storage.db import reflect_tables
from secbrief.storage.timeutil import to_utc_iso

KEV_JOB = "kev_sync"
EPSS_JOB = "epss_sync"
SNAPSHOT_PERCENTILE = 0.90
SNAPSHOT_DAYS = 30
MOVER_DAYS = 7
SOON_DAYS = 7  # a KEV due date this close counts as "soon" (filter and chip agree)
OLDER_THAN_DAYS = 365
TRENDING_DAYS = 7
TRENDING_MIN_SOURCES = 2
TRENDING_LIMIT = 10
PER_CVE_FEED_CATEGORY = "Vendor"  # lists every fix (MSRC), so it says nothing about attention
KEV_SEARCH_LIMIT = 25  # rows the search page's KEV group holds (Design-v3 FR-06)
MIN_KEV_ROWS = 100  # a feed this small is a fault, not a catalogue: never mirror it
MIN_EPSS_ROWS = 1000
MAX_BAD_EPSS_FRACTION = 0.01
BATCH = 5000
COMMIT_ROWS = 25_000  # rows per EPSS commit: bounds how long the write lock is held
COMMIT_PAUSE_S = 0.1
KEV_COLUMNS = (
    "vendor",
    "product",
    "name",
    "date_added",
    "due_date",
    "known_ransomware_use",
    "required_action",
    "notes",
)
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_SCORE_DATE = re.compile(r"score_date:(\d{4}-\d{2}-\d{2})")


def _chunks(it: Iterator[dict[str, Any]], size: int) -> Iterator[list[dict[str, Any]]]:
    batch: list[dict[str, Any]] = []
    for item in it:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


class _EpssFile:
    """Streaming reader/validator for the EPSS gzip CSV (the file is never held in memory)."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self.score_date = ""
        self.seen = 0
        self.bad = 0

    def rows(self) -> Iterator[dict[str, Any]]:
        self.seen = self.bad = 0
        with gzip.open(self._path, "rt", encoding="utf-8", newline="") as f:
            m = _SCORE_DATE.search(f.readline())
            if not m:
                raise ValueError("EPSS file: missing score_date comment")
            self.score_date = m.group(1)
            if f.readline().strip() != "cve,epss,percentile":
                raise ValueError("EPSS file: unexpected header")
            for row in csv.reader(f):
                try:
                    cve, score, pct = row[0], float(row[1]), float(row[2])
                    if not (_CVE.match(cve) and 0 <= score <= 1 and 0 <= pct <= 1):
                        raise ValueError
                except (ValueError, IndexError):
                    self.bad += 1
                    continue
                self.seen += 1
                yield {
                    "cve_id": cve,
                    "score": score,
                    "percentile": pct,
                    "score_date": self.score_date,
                }

    def check(self) -> None:
        for _ in self.rows():
            pass
        if self.seen < MIN_EPSS_ROWS or self.bad > self.seen * MAX_BAD_EPSS_FRACTION:
            raise ValueError(f"EPSS file rejected: {self.seen} valid rows, {self.bad} invalid")


class Datasets:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._t = reflect_tables(engine).tables

    # --- KEV -------------------------------------------------------------------------------------
    def upsert_kev(
        self, rows: list[dict[str, Any]], min_rows: int = MIN_KEV_ROWS
    ) -> tuple[int, list[str]]:
        """Mirror the catalogue in one transaction. Returns (rows changed, newly added CVE ids)."""
        if len(rows) < min_rows:
            raise ValueError(f"KEV feed has only {len(rows)} entries; refusing to mirror it")
        kev = self._t["kev"]
        with self._engine.begin() as c:
            existing = {r["cve_id"]: r for r in c.execute(select(kev)).mappings()}
            new = [r for r in rows if r["cve_id"] not in existing]
            changed = [
                r
                for r in rows
                if r["cve_id"] in existing
                and any(existing[r["cve_id"]][k] != r[k] for k in KEV_COLUMNS)
            ]
            gone = existing.keys() - {r["cve_id"] for r in rows}
            for i in range(0, len(new), BATCH):
                c.execute(insert(kev), new[i : i + BATCH])
            for r in changed:
                c.execute(update(kev).where(kev.c.cve_id == r["cve_id"]).values(**r))
            if gone:
                c.execute(delete(kev).where(kev.c.cve_id.in_(gone)))
        return len(new) + len(changed) + len(gone), [r["cve_id"] for r in new]

    # --- EPSS ------------------------------------------------------------------------------------
    def store_epss_file(self, path: Path) -> int:
        """Load a gzip EPSS CSV into `epss_latest` and bounded daily snapshots.

        Pass 1 validates the whole file and writes nothing (ValueError if it looks wrong). Pass 2
        commits in chunks so SQLite's single write lock is released regularly and visitor lookups
        are never starved (approved deviation from Design-v1 §7.2's single transaction). A failure
        mid-load leaves a partial but valid update; re-running is idempotent. Returns rows changed.
        """
        scan = _EpssFile(path)
        scan.check()
        latest, snap = self._t["epss_latest"], self._t["epss_snapshot"]
        with self._engine.connect() as c:
            keep = {r[0] for r in c.execute(select(self._t["kev"].c.cve_id))}
            keep |= {r[0] for r in c.execute(select(self._t["cve"].c.cve_id))}
        changed = 0
        for n, chunk in enumerate(_chunks(scan.rows(), COMMIT_ROWS)):
            if n:
                time.sleep(COMMIT_PAUSE_S)  # let waiting writers (visitor lookups) take the lock
            with self._engine.begin() as c:
                for batch in _chunks(iter(chunk), BATCH):
                    up = sqlite_insert(latest)
                    up = up.on_conflict_do_update(
                        index_elements=["cve_id"],
                        set_={
                            k: getattr(up.excluded, k)
                            for k in ("score", "percentile", "score_date")
                        },
                        where=or_(
                            latest.c.score != up.excluded.score,
                            latest.c.percentile != up.excluded.percentile,
                            latest.c.score_date != up.excluded.score_date,
                        ),
                    )
                    changed += max(c.execute(up, batch).rowcount, 0)
                    snaps = [
                        b
                        for b in batch
                        if b["percentile"] >= SNAPSHOT_PERCENTILE or b["cve_id"] in keep
                    ]
                    if snaps:
                        sp = sqlite_insert(snap)
                        sp = sp.on_conflict_do_update(
                            index_elements=["cve_id", "score_date"],
                            set_={"score": sp.excluded.score, "percentile": sp.excluded.percentile},
                        )
                        c.execute(sp, snaps)
        return changed

    def prune_epss_snapshots(self, today: date | None = None) -> int:
        cutoff = ((today or datetime.now(UTC).date()) - timedelta(days=SNAPSHOT_DAYS)).isoformat()
        snap = self._t["epss_snapshot"]
        with self._engine.begin() as c:
            return c.execute(delete(snap).where(snap.c.score_date < cutoff)).rowcount

    def upsert_epss_latest(
        self, cve_id: str, score: float, percentile: float, score_date: str
    ) -> None:
        latest = self._t["epss_latest"]
        up = sqlite_insert(latest).values(
            cve_id=cve_id, score=score, percentile=percentile, score_date=score_date
        )
        with self._engine.begin() as c:
            c.execute(
                up.on_conflict_do_update(
                    index_elements=["cve_id"],
                    set_={
                        k: getattr(up.excluded, k) for k in ("score", "percentile", "score_date")
                    },
                    where=latest.c.score_date
                    <= up.excluded.score_date,  # never overwrite newer data
                )
            )

    # --- reads -----------------------------------------------------------------------------------
    def kev_entry(self, cve_id: str) -> dict[str, Any] | None:
        kev = self._t["kev"]
        with self._engine.connect() as c:
            row = c.execute(select(kev).where(kev.c.cve_id == cve_id)).mappings().first()
        return dict(row) if row else None

    def epss_entry(self, cve_id: str) -> dict[str, Any] | None:
        latest = self._t["epss_latest"]
        with self._engine.connect() as c:
            row = c.execute(select(latest).where(latest.c.cve_id == cve_id)).mappings().first()
        return dict(row) if row else None

    def last_sync(self, job: str) -> datetime | None:
        runs = self._t["sync_run"]
        with self._engine.connect() as c:
            val = c.execute(
                select(func.max(runs.c.finished_at)).where(runs.c.job == job, runs.c.status == "ok")
            ).scalar()
        return datetime.fromisoformat(val) if val else None

    def kev_since(
        self,
        since: date,
        limit: int = 500,
        *,
        vendors: Sequence[str] = (),
        ransomware: bool = False,
        due: str | None = None,
        today: date | None = None,
    ) -> list[dict[str, Any]]:
        """KEV additions on/after `since`, newest first, with the CVE's published date if cached,
        its EPSS score, and its CVSS base score: the highest cached one (CNA or NVD), else the NVD
        copy's score, else None."""
        kev, cve, epss, metric, nvd = (
            self._t[n] for n in ("kev", "cve", "epss_latest", "cve_metric", "nvd_cve")
        )
        cvss = func.coalesce(
            select(func.max(metric.c.base_score))
            .where(metric.c.cve_id == kev.c.cve_id)
            .scalar_subquery(),
            nvd.c.cvss_score,
        )
        q = (
            select(
                kev,
                cve.c.published_at,
                cve.c.description,
                epss.c.score.label("epss_score"),
                cvss.label("cvss_score"),
            )
            .select_from(
                kev.outerjoin(cve, cve.c.cve_id == kev.c.cve_id)
                .outerjoin(epss, epss.c.cve_id == kev.c.cve_id)
                .outerjoin(nvd, nvd.c.cve_id == kev.c.cve_id)
            )
            .where(
                kev.c.date_added >= since.isoformat(),
                *self._kev_filters(vendors, ransomware, due, today),
            )
            .order_by(kev.c.date_added.desc(), kev.c.cve_id)
            .limit(limit)
        )
        with self._engine.connect() as c:
            return [dict(r) for r in c.execute(q).mappings()]

    def search_kev(
        self, alternatives: Sequence[Sequence[str]], limit: int = KEV_SEARCH_LIMIT
    ) -> tuple[int, list[dict[str, Any]]]:
        """(total, newest `limit` matches) for the search page's KEV group (Design-v3 §7.10).

        Case-insensitive "contains" over vendor, product, name and notes joined: every word of an
        alternative must appear somewhere in the row, alternatives are ORed, and `%` and `_` in a
        word are literal (autoescape)."""
        kev = self._t["kev"]
        hay = func.lower(
            func.coalesce(kev.c.vendor, "")
            + " "
            + func.coalesce(kev.c.product, "")
            + " "
            + func.coalesce(kev.c.name, "")
            + " "
            + func.coalesce(kev.c.notes, "")
        )
        terms = [
            and_(*[hay.contains(w.lower(), autoescape=True) for w in alt])
            for alt in alternatives
            if alt
        ]
        if not terms:
            return 0, []
        match = or_(*terms)
        with self._engine.connect() as c:
            total = c.execute(select(func.count()).select_from(kev).where(match)).scalar() or 0
            rows = c.execute(
                select(kev)
                .where(match)
                .order_by(kev.c.date_added.desc(), kev.c.cve_id)
                .limit(limit)
            ).mappings()
            return int(total), [dict(r) for r in rows]

    def _kev_filters(
        self, vendors: Sequence[str], ransomware: bool, due: str | None, today: date | None
    ) -> list[Any]:
        """WHERE terms for the optional KEV filters: vendor text (any of, case-insensitive),
        known ransomware use, and a due date that is overdue or within SOON_DAYS of `today`."""
        kev = self._t["kev"]
        terms: list[Any] = []
        if vendors:
            terms.append(
                or_(
                    *[
                        func.lower(kev.c.vendor).contains(v.lower(), autoescape=True)
                        for v in vendors
                    ]
                )
            )
        if ransomware:
            terms.append(kev.c.known_ransomware_use == "Known")
        if due:
            if today is None:
                raise ValueError("the due filter needs today's date")
            terms += [kev.c.due_date.is_not(None), kev.c.due_date != ""]
            if due == "overdue":
                terms.append(kev.c.due_date < today.isoformat())
            else:  # "soon"
                last = (today + timedelta(days=SOON_DAYS)).isoformat()
                terms.append(kev.c.due_date.between(today.isoformat(), last))
        return terms

    def _kev_only(
        self, vendors: Sequence[str], ransomware: bool, due: str | None, today: date | None
    ) -> list[Any]:
        """The KEV filters as terms for a query that outer-joins `kev`: with any filter on, a row
        must be in the catalogue and match (only KEV entries have a vendor, ransomware flag or due
        date). No filter: no terms."""
        terms = self._kev_filters(vendors, ransomware, due, today)
        return [self._t["kev"].c.cve_id.is_not(None), *terms] if terms else []

    def kev_older_newly_exploited(
        self,
        since: date,
        limit: int = 500,
        **filters: Any,
    ) -> list[dict[str, Any]]:
        """KEV additions in the window whose CVE was published > 365 days before it was added."""
        out = []
        for r in self.kev_since(since, limit, **filters):
            if not r["published_at"]:
                continue  # CVE record not cached, so its age is unknown
            published = datetime.fromisoformat(r["published_at"]).date()
            age = (date.fromisoformat(r["date_added"]) - published).days
            if age > OLDER_THAN_DAYS:
                out.append({**r, "age_days": age})
        return out

    def trending_cves(
        self,
        now: datetime | None = None,
        limit: int = TRENDING_LIMIT,
        *,
        vendors: Sequence[str] = (),
        ransomware: bool = False,
        due: str | None = None,
        today: date | None = None,
    ) -> list[dict[str, Any]]:
        """CVEs cited by at least TRENDING_MIN_SOURCES distinct news sources in the last
        TRENDING_DAYS, with KEV flag and EPSS. Items citing more than MAX_CVES_FOR_GROUPING CVEs are
        roundups and ignored (D-09); the Vendor category is not counted (see PER_CVE_FEED_CATEGORY).
        Starts from recent items and joins on the (item_id, cve_id) key, so no extra index.
        The KEV filters (vendor, ransomware, due) keep only CVEs in the KEV catalogue that match."""
        item, src, link, kev, epss = (
            self._t[n] for n in ("news_item", "news_source", "news_item_cve", "kev", "epss_latest")
        )
        cutoff = to_utc_iso((now or datetime.now(UTC)) - timedelta(days=TRENDING_DAYS))
        recent = select(item.c.item_id).where(item.c.published_at >= cutoff)
        cited = (
            select(link.c.item_id, func.count().label("n"))
            .where(link.c.item_id.in_(recent))
            .group_by(link.c.item_id)
            .subquery()
        )
        sources = func.count(func.distinct(item.c.source_id))
        q = (
            select(
                link.c.cve_id,
                sources.label("sources"),
                func.max(item.c.published_at).label("latest"),
                kev.c.cve_id.is_not(None).label("in_kev"),
                epss.c.score.label("epss_score"),
            )
            .select_from(
                link.join(item, item.c.item_id == link.c.item_id)
                .join(src, src.c.source_id == item.c.source_id)
                .join(cited, cited.c.item_id == link.c.item_id)
                .outerjoin(kev, kev.c.cve_id == link.c.cve_id)
                .outerjoin(epss, epss.c.cve_id == link.c.cve_id)
            )
            .where(
                item.c.published_at >= cutoff,
                cited.c.n <= MAX_CVES_FOR_GROUPING,
                src.c.category != PER_CVE_FEED_CATEGORY,
                *self._kev_only(vendors, ransomware, due, today),
            )
            .group_by(link.c.cve_id)
            .having(sources >= TRENDING_MIN_SOURCES)
            .order_by(
                sources.desc(), kev.c.cve_id.is_not(None).desc(), epss.c.score.desc(), link.c.cve_id
            )
            .limit(limit)
        )
        with self._engine.connect() as c:
            rows = [dict(r) for r in c.execute(q).mappings()]
            names: dict[str, set[str]] = {}
            if rows:
                for cve_id, name in c.execute(
                    select(link.c.cve_id, src.c.name)
                    .select_from(
                        link.join(item, item.c.item_id == link.c.item_id)
                        .join(src, src.c.source_id == item.c.source_id)
                        .join(cited, cited.c.item_id == link.c.item_id)
                    )
                    .where(
                        link.c.cve_id.in_([r["cve_id"] for r in rows]),
                        item.c.published_at >= cutoff,
                        cited.c.n <= MAX_CVES_FOR_GROUPING,
                        src.c.category != PER_CVE_FEED_CATEGORY,
                    )
                ):
                    names.setdefault(cve_id, set()).add(name)
        for r in rows:
            r["source_names"] = sorted(names.get(r["cve_id"], ()))
            r["in_kev"] = bool(r["in_kev"])
        return rows

    def epss_movers(
        self,
        threshold: float,
        limit: int = 100,
        *,
        vendors: Sequence[str] = (),
        ransomware: bool = False,
        due: str | None = None,
        today: date | None = None,
    ) -> dict[str, Any]:
        """CVEs whose EPSS score rose by >= threshold versus a snapshot >= 7 days older. The KEV
        filters keep only CVEs in the KEV catalogue that match."""
        latest, snap = self._t["epss_latest"], self._t["epss_snapshot"]
        with self._engine.connect() as c:
            latest_date = c.execute(select(func.max(latest.c.score_date))).scalar()
            if not latest_date:
                return {"rows": [], "latest_date": None, "baseline_date": None}
            cutoff = (date.fromisoformat(latest_date) - timedelta(days=MOVER_DAYS)).isoformat()
            baseline = c.execute(
                select(func.max(snap.c.score_date)).where(snap.c.score_date <= cutoff)
            ).scalar()
            if not baseline:
                return {"rows": [], "latest_date": latest_date, "baseline_date": None}
            delta = (latest.c.score - snap.c.score).label("delta")
            q = (
                select(
                    latest.c.cve_id,
                    latest.c.score,
                    latest.c.percentile,
                    snap.c.score.label("old"),
                    delta,
                )
                .select_from(
                    latest.join(snap, snap.c.cve_id == latest.c.cve_id).outerjoin(
                        self._t["kev"], self._t["kev"].c.cve_id == latest.c.cve_id
                    )
                )
                .where(
                    snap.c.score_date == baseline,
                    latest.c.score_date == latest_date,
                    delta >= threshold,
                    *self._kev_only(vendors, ransomware, due, today),
                )
                .order_by(delta.desc(), latest.c.cve_id)
                .limit(limit)
            )
            rows = [dict(r) for r in c.execute(q).mappings()]
        return {"rows": rows, "latest_date": latest_date, "baseline_date": baseline}
