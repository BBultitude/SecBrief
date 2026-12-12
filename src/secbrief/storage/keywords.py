"""Cache of NVD keyword searches (`keyword_query`, `keyword_hit`; Design-v2 §9)."""

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Engine, delete, func, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from secbrief.connectors.nvd_keyword import KeywordResult
from secbrief.storage.db import reflect_tables
from secbrief.storage.timeutil import to_utc_iso

KEYWORD_PRUNE_JOB = "keyword_prune"
MAX_KEYWORDS = 5_000  # stored keywords (Design-v2 §7.10)
UNUSED_DAYS = 30


class KeywordStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._t = reflect_tables(engine).tables

    def get(self, keyword: str) -> dict[str, Any] | None:
        """The stored query row plus `hits` (newest first), or None if never searched."""
        q, h = self._t["keyword_query"], self._t["keyword_hit"]
        with self._engine.connect() as c:
            row = c.execute(select(q).where(q.c.keyword == keyword)).mappings().first()
            if row is None:
                return None
            hits = c.execute(
                select(h.c.cve_id, h.c.published_at, h.c.description)
                .where(h.c.keyword == keyword)
                .order_by(h.c.published_at.desc(), h.c.cve_id.desc())
            ).mappings()
            return {**row, "hits": [dict(x) for x in hits]}

    def cve_ids(self, keywords: list[str]) -> dict[str, dict[str, Any]]:
        """keyword -> {row fields, cve_ids} for the watchlist summary; stored data only."""
        q, h = self._t["keyword_query"], self._t["keyword_hit"]
        with self._engine.connect() as c:
            rows = c.execute(select(q).where(q.c.keyword.in_(keywords))).mappings().all()
            ids = c.execute(
                select(h.c.keyword, h.c.cve_id)
                .where(h.c.keyword.in_(keywords))
                .order_by(h.c.published_at.desc(), h.c.cve_id.desc())
            ).all()
        out = {r["keyword"]: {**r, "cve_ids": []} for r in rows}
        for kw, cve_id in ids:
            out[kw]["cve_ids"].append(cve_id)
        return out

    def touch(self, keyword: str, now: datetime) -> None:
        """Record that a keyword was requested (only matters for pruning)."""
        q = self._t["keyword_query"]
        with self._engine.begin() as c:
            c.execute(
                q.update().where(q.c.keyword == keyword).values(last_requested_at=to_utc_iso(now))
            )

    def store(self, result: KeywordResult, now: datetime) -> None:
        """Replace a keyword's hits with a fresh result in one transaction."""
        q, h = self._t["keyword_query"], self._t["keyword_hit"]
        ts = to_utc_iso(now)
        row = {
            "keyword": result.keyword,
            "total_results": result.total_results,
            "retrieved_at": to_utc_iso(result.retrieved_at),
            "attempted_at": ts,
            "status": "ok",
            "error": None,
            "last_requested_at": ts,
        }
        with self._engine.begin() as c:
            c.execute(
                sqlite_insert(q).on_conflict_do_update(
                    index_elements=["keyword"],
                    set_={k: v for k, v in row.items() if k != "keyword"},
                ),
                row,
            )
            c.execute(delete(h).where(h.c.keyword == result.keyword))
            if result.hits:
                c.execute(
                    h.insert(),
                    [
                        {
                            "keyword": result.keyword,
                            "cve_id": x.cve_id,
                            "published_at": x.published_at,
                            "description": x.description,
                        }
                        for x in result.hits
                    ],
                )

    def record_failure(self, keyword: str, error: str, now: datetime) -> None:
        """Note a failed attempt. Hits and `retrieved_at` of an earlier success stay, so stale
        results can still be shown."""
        q = self._t["keyword_query"]
        ts = to_utc_iso(now)
        with self._engine.begin() as c:
            c.execute(
                sqlite_insert(q)
                .values(
                    keyword=keyword, attempted_at=ts, status="error", error=error[:200],
                    last_requested_at=ts,
                )
                .on_conflict_do_update(
                    index_elements=["keyword"],
                    set_={"attempted_at": ts, "status": "error", "error": error[:200],
                          "last_requested_at": ts},
                )
            )  # fmt: skip

    def prune(self, now: datetime, unused_days: int = UNUSED_DAYS, cap: int = MAX_KEYWORDS) -> int:
        """Drop keywords not requested for `unused_days`, then the least recently requested beyond
        `cap`. Hits go with them (cascade)."""
        q = self._t["keyword_query"]
        cutoff = to_utc_iso(now - timedelta(days=unused_days))
        with self._engine.begin() as c:
            removed = c.execute(delete(q).where(q.c.last_requested_at < cutoff)).rowcount
            excess = (c.execute(select(func.count()).select_from(q)).scalar() or 0) - cap
            if excess > 0:
                oldest = (
                    select(q.c.keyword).order_by(q.c.last_requested_at, q.c.keyword).limit(excess)
                )
                removed += c.execute(delete(q).where(q.c.keyword.in_(oldest))).rowcount
        return int(removed)
