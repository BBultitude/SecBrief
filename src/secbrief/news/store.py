"""News persistence: sources, items (identity, updates), grouping, retention and feed health."""

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from math import ceil
from typing import Any

from sqlalchemy import Engine, Integer, delete, func, insert, select, text, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError

from secbrief.aliases import Aliases, expand_query
from secbrief.news.feeds import Feed
from secbrief.news.text import fts_match, jaccard, title_tokens
from secbrief.storage.db import reflect_tables
from secbrief.storage.timeutil import to_utc_iso

NEWS_POLL_JOB = "news_poll"
NEWS_PURGE_JOB = "news_purge"
GROUP_WINDOW = timedelta(hours=72)
# Items citing more CVEs than this are roundups ("CISA adds six known exploited vulnerabilities");
# letting them group by CVE would chain unrelated stories into one huge group (seen in live data).
MAX_CVES_FOR_GROUPING = 3
UNHEALTHY_AFTER = timedelta(hours=24)


@dataclass(frozen=True)
class ParsedItem:
    guid: str | None
    url: str  # canonical
    title: str
    description: str
    published: datetime
    updated: datetime | None
    cves: tuple[str, ...]

    @property
    def content_hash(self) -> str:
        return hashlib.sha256(f"{self.title}\n{self.description}".encode()).hexdigest()


PER_PAGE = 20


@dataclass(frozen=True)
class NewsPage:
    items: list[dict[str, Any]]
    total: int  # one per story: a cross-source group counts once
    page: int
    per_page: int

    @property
    def pages(self) -> int:
        return max(1, ceil(self.total / self.per_page))


def _new_id(result: Any) -> int:
    pk = result.inserted_primary_key
    if pk is None:
        raise RuntimeError("insert returned no key")
    return int(pk[0])


class NewsStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._t = reflect_tables(engine).tables

    # --- sources ---------------------------------------------------------------------------
    def sync_sources(self, feeds: Sequence[Feed]) -> None:
        """Make news_source match the feed list. A feed that is no longer listed is disabled, not
        deleted, so editing feeds.yaml can never delete stored articles (retention removes them)."""
        tbl = self._t["news_source"]
        with self._engine.begin() as c:
            for f in feeds:
                values = {"name": f.name, "feed_url": f.url, "region": f.region,
                          "category": f.category, "enabled": int(f.enabled)}  # fmt: skip
                old = c.execute(select(tbl.c.feed_url).where(tbl.c.source_id == f.id)).scalar()
                if old is not None and old != f.url:  # a new URL invalidates the validators
                    values |= {"etag": None, "last_modified": None}
                up = sqlite_insert(tbl).values(source_id=f.id, **values)
                c.execute(up.on_conflict_do_update(index_elements=["source_id"], set_=values))
            listed = [f.id for f in feeds]
            c.execute(update(tbl).where(tbl.c.source_id.not_in(listed)).values(enabled=0))

    def enabled_sources(self) -> list[dict[str, Any]]:
        tbl = self._t["news_source"]
        with self._engine.connect() as c:
            q = select(tbl).where(tbl.c.enabled == 1).order_by(tbl.c.source_id)
            return [dict(r) for r in c.execute(q).mappings()]

    def record_success(
        self, source_id: str, etag: str | None, last_modified: str | None, now: datetime
    ) -> None:
        values: dict[str, Any] = {
            "last_success_at": to_utc_iso(now), "consecutive_failures": 0, "last_error": None,
        }  # fmt: skip
        if etag is not None or last_modified is not None:  # a 304 keeps the validators we have
            values |= {"etag": etag, "last_modified": last_modified}
        with self._engine.begin() as c:
            tbl = self._t["news_source"]
            c.execute(update(tbl).where(tbl.c.source_id == source_id).values(**values))

    def record_failure(self, source_id: str, error: str) -> None:
        tbl = self._t["news_source"]
        with self._engine.begin() as c:
            c.execute(
                update(tbl)
                .where(tbl.c.source_id == source_id)
                .values(consecutive_failures=tbl.c.consecutive_failures + 1, last_error=error[:200])
            )

    def unhealthy(self, now: datetime) -> list[dict[str, Any]]:
        """Enabled feeds that are failing and have not succeeded for 24 hours (or ever)."""
        cutoff = to_utc_iso(now - UNHEALTHY_AFTER)
        tbl = self._t["news_source"]
        with self._engine.connect() as c:
            q = select(tbl).where(
                tbl.c.enabled == 1,
                tbl.c.consecutive_failures > 0,
                (tbl.c.last_success_at.is_(None)) | (tbl.c.last_success_at <= cutoff),
            )
            return [dict(r) for r in c.execute(q.order_by(tbl.c.source_id)).mappings()]

    # --- items -----------------------------------------------------------------------------
    def store_items(
        self, source_id: str, items: Sequence[ParsedItem], now: datetime, similarity: float
    ) -> int:
        """Insert new items, update changed ones in place, then group. Returns rows changed."""
        changed = 0
        with self._engine.begin() as c:
            for it in items:
                try:
                    with c.begin_nested():
                        changed += self._store_one(c, source_id, it, now, similarity)
                except IntegrityError:  # e.g. a different guid already owns this URL: skip it
                    continue
        return changed

    def _store_one(self, c: Any, source_id: str, it: ParsedItem, now: datetime, sim: float) -> int:
        t = self._t["news_item"]
        match = (t.c.guid == it.guid) if it.guid else (t.c.canonical_url == it.url)
        row = c.execute(select(t).where(t.c.source_id == source_id, match)).mappings().first()
        upd = to_utc_iso(it.updated) if it.updated else None
        if row is None:
            res = c.execute(
                insert(t).values(
                    source_id=source_id, guid=it.guid, canonical_url=it.url, title=it.title,
                    description=it.description, published_at=to_utc_iso(it.published),
                    first_seen_at=to_utc_iso(now), updated_at=upd, is_updated=0,
                    content_hash=it.content_hash,
                )
            )  # fmt: skip
            new_id = _new_id(res)
            self._set_cves(c, new_id, it.cves)
            self._group(c, new_id, source_id, it, sim)
            return 1
        text_changed = row["content_hash"] != it.content_hash
        newer = bool(upd and row["updated_at"] and upd > row["updated_at"])
        if not (text_changed or newer):
            return 0
        c.execute(
            update(t).where(t.c.item_id == row["item_id"]).values(
                title=it.title, description=it.description, content_hash=it.content_hash,
                updated_at=upd or to_utc_iso(now), is_updated=1,  # published_at is kept
            )
        )  # fmt: skip
        if text_changed:
            self._set_cves(c, row["item_id"], it.cves)
            self._group(c, row["item_id"], source_id, it, sim)
        return 1

    def _set_cves(self, c: Any, item_id: int, cves: Sequence[str]) -> None:
        tbl = self._t["news_item_cve"]
        c.execute(delete(tbl).where(tbl.c.item_id == item_id))
        if cves:
            c.execute(insert(tbl), [{"item_id": item_id, "cve_id": v} for v in cves])

    # --- cross-source grouping --------------------------------------------------------------
    def _group(self, c: Any, item_id: int, source_id: str, it: ParsedItem, sim: float) -> None:
        """Group with items from *other* sources that share a CVE id or have a similar title
        (Jaccard >= sim) within 72 hours. The earliest member is the primary."""
        t, cv = self._t["news_item"], self._t["news_item_cve"]
        lo, hi = to_utc_iso(it.published - GROUP_WINDOW), to_utc_iso(it.published + GROUP_WINDOW)
        near = c.execute(
            select(t.c.item_id, t.c.title, t.c.group_id).where(
                t.c.source_id != source_id, t.c.published_at.between(lo, hi)
            )
        ).all()
        if not near:
            return
        mine = frozenset(it.cves) if len(it.cves) <= MAX_CVES_FOR_GROUPING else frozenset()
        sharing: set[int] = set()
        if mine:
            cited: dict[int, set[str]] = {}
            for iid, cve in c.execute(
                select(cv.c.item_id, cv.c.cve_id).where(cv.c.item_id.in_([n.item_id for n in near]))
            ):
                cited.setdefault(iid, set()).add(cve)
            sharing = {i for i, s in cited.items() if len(s) <= MAX_CVES_FOR_GROUPING and s & mine}
        tokens = title_tokens(it.title)
        matches = [
            n for n in near
            if n.item_id in sharing or jaccard(tokens, title_tokens(n.title)) >= sim
        ]  # fmt: skip
        if not matches:
            return
        groups = {m.group_id for m in matches if m.group_id is not None}
        members = {item_id, *(m.item_id for m in matches)}
        if groups:
            members |= {
                r[0] for r in c.execute(select(t.c.item_id).where(t.c.group_id.in_(groups)))
            }
        primary = c.execute(
            select(t.c.item_id).where(t.c.item_id.in_(members))
            .order_by(t.c.published_at, t.c.item_id).limit(1)
        ).scalar()  # fmt: skip
        g = self._t["news_group"]
        if groups:
            gid = min(groups)
            c.execute(update(g).where(g.c.group_id == gid).values(primary_item_id=primary))
            if len(groups) > 1:
                c.execute(delete(g).where(g.c.group_id.in_(groups - {gid})))
        else:
            res = c.execute(
                insert(g).values(primary_item_id=primary, created_at=to_utc_iso(datetime.now(UTC)))
            )
            gid = _new_id(res)
        c.execute(update(t).where(t.c.item_id.in_(members)).values(group_id=gid))

    # --- retention -------------------------------------------------------------------------
    def purge(self, retention_days: int, now: datetime) -> int:
        """Delete items older than the retention period, then tidy groups left with < 2 members."""
        t, g = self._t["news_item"], self._t["news_group"]
        cutoff = to_utc_iso(now - timedelta(days=retention_days))
        with self._engine.begin() as c:
            removed = c.execute(delete(t).where(t.c.published_at < cutoff)).rowcount
            sizes: dict[int, int] = dict(c.execute(select(t.c.group_id, func.count()).where(
                t.c.group_id.is_not(None)).group_by(t.c.group_id)).all())  # fmt: skip
            for (gid,) in c.execute(select(g.c.group_id)).all():
                if sizes.get(gid, 0) < 2:
                    c.execute(update(t).where(t.c.group_id == gid).values(group_id=None))
                    c.execute(delete(g).where(g.c.group_id == gid))
                else:  # the primary may have been purged: recompute it
                    first = c.execute(
                        select(t.c.item_id).where(t.c.group_id == gid)
                        .order_by(t.c.published_at, t.c.item_id).limit(1)
                    ).scalar()  # fmt: skip
                    c.execute(update(g).where(g.c.group_id == gid).values(primary_item_id=first))
        return max(removed, 0)

    # --- reads for the pages and the API ----------------------------------------------------
    def filter_options(self) -> dict[str, Any]:
        """The values the filters accept: categories and sources that actually have articles."""
        s, i = self._t["news_source"], self._t["news_item"]
        with self._engine.connect() as c:
            has = select(i.c.source_id).distinct().subquery()
            rows = c.execute(
                select(s.c.source_id, s.c.name, s.c.category, s.c.region)
                .where(s.c.source_id.in_(select(has.c.source_id)))
                .order_by(s.c.name)
            ).all()
        return {
            "sources": [(r.source_id, r.name) for r in rows],
            "categories": sorted({r.category for r in rows}),
        }

    def list_items(
        self,
        *,
        region: str | None = None,
        category: str | None = None,
        source: str | None = None,
        q: str | None = None,
        page: int = 1,
        per_page: int = PER_PAGE,
        aliases: Aliases | None = None,
    ) -> NewsPage:
        """Newest first (published date, then id: a stable order), one row per story.

        Filters apply to every article; a cross-source group is then shown once, as its earliest
        matching member (the primary when it matches), with the rest as "also covered by"."""
        i, s = self._t["news_item"], self._t["news_source"]
        conds: list[Any] = []
        if region:
            conds.append(s.c.region == region)
        if category:
            conds.append(s.c.category == category)
        if source:
            conds.append(i.c.source_id == source)
        if q and q.strip():
            match = fts_match(expand_query(q, aliases).alternatives)
            if match is None:  # text with no searchable word matches nothing
                return NewsPage([], 0, page, per_page)
            conds.append(
                i.c.item_id.in_(
                    text("SELECT rowid FROM news_fts WHERE news_fts MATCH :m")
                    .bindparams(m=match)
                    .columns(rowid=Integer)
                )
            )
        rn = func.row_number().over(
            partition_by=func.coalesce(i.c.group_id, -i.c.item_id),
            order_by=(i.c.published_at, i.c.item_id),
        )
        m = (
            select(i.c.item_id, i.c.published_at, rn.label("rn"))
            .select_from(i.join(s, s.c.source_id == i.c.source_id))
            .where(*conds)
            .subquery("m")
        )
        with self._engine.connect() as c:
            total = c.execute(select(func.count()).select_from(m).where(m.c.rn == 1)).scalar() or 0
            ids = [
                r[0]
                for r in c.execute(
                    select(m.c.item_id)
                    .where(m.c.rn == 1)
                    .order_by(m.c.published_at.desc(), m.c.item_id.desc())
                    .limit(per_page)
                    .offset((page - 1) * per_page)
                )
            ]
            return NewsPage(self._hydrate(c, ids), int(total), page, per_page)

    def _hydrate(self, c: Any, ids: list[int]) -> list[dict[str, Any]]:
        if not ids:
            return []
        i, s, cv = self._t["news_item"], self._t["news_source"], self._t["news_item_cve"]
        rows = {
            r["item_id"]: dict(r)
            for r in c.execute(
                select(
                    i.c.item_id, i.c.group_id, i.c.canonical_url, i.c.title, i.c.description,
                    i.c.published_at, i.c.is_updated, i.c.updated_at, i.c.source_id,
                    s.c.name.label("source_name"), s.c.region, s.c.category,
                )
                .select_from(i.join(s, s.c.source_id == i.c.source_id))
                .where(i.c.item_id.in_(ids))
            ).mappings()
        }  # fmt: skip
        cves: dict[int, list[str]] = {}
        for iid, cve in c.execute(
            select(cv.c.item_id, cv.c.cve_id).where(cv.c.item_id.in_(ids)).order_by(cv.c.cve_id)
        ):
            cves.setdefault(iid, []).append(cve)
        gids = {r["group_id"] for r in rows.values() if r["group_id"] is not None}
        others: dict[int, list[dict[str, Any]]] = {}
        if gids:
            for r in c.execute(
                select(
                    i.c.group_id,
                    i.c.item_id,
                    i.c.title,
                    i.c.canonical_url,
                    i.c.published_at,
                    s.c.name.label("source_name"),
                )
                .select_from(i.join(s, s.c.source_id == i.c.source_id))
                .where(i.c.group_id.in_(gids))
                .order_by(i.c.published_at, i.c.item_id)
            ).mappings():
                others.setdefault(r["group_id"], []).append(dict(r))
        out = []
        for iid in ids:
            row = rows[iid]
            row["cves"] = cves.get(iid, [])
            row["also_covered_by"] = [
                o for o in others.get(row["group_id"], []) if o["item_id"] != iid
            ]
            row["published_at"] = datetime.fromisoformat(row["published_at"])
            row["updated_at"] = (
                datetime.fromisoformat(row["updated_at"]) if row["updated_at"] else None
            )
            for o in row["also_covered_by"]:
                o["published_at"] = datetime.fromisoformat(o["published_at"])
            out.append(row)
        return out
