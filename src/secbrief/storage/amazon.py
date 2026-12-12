"""Local mirror of Amazon Linux's updateinfo (`amazon_alas`): fixed packages per CVE."""

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from sqlalchemy import Engine, delete, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from secbrief.storage.datasets import COMMIT_ROWS, Datasets, _chunks
from secbrief.storage.db import reflect_tables

AMAZON_JOB = "amazon_sync"
MIN_ROWS = 500  # each real release has far more; fewer is a fault, never mirror it


class AmazonStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._t = reflect_tables(engine).tables
        self._datasets = Datasets(engine)

    def replace_release(self, release: str, rows: Iterable[dict[str, Any]]) -> int:
        """Replace every row of one release. Loaded in chunked commits; the old rows go in the
        first one, so a failure mid-load leaves a partial but valid set (re-run to complete)."""
        tbl = self._t["amazon_alas"]
        total = 0
        for n, chunk in enumerate(_chunks(iter(rows), COMMIT_ROWS)):
            with self._engine.begin() as c:
                if n == 0:
                    c.execute(delete(tbl).where(tbl.c.release == release))
                c.execute(sqlite_insert(tbl).on_conflict_do_nothing(), chunk)
            total += len(chunk)
        return total

    def rows_for_cve(self, cve_id: str) -> list[dict[str, Any]]:
        tbl = self._t["amazon_alas"]
        with self._engine.connect() as c:
            q = select(tbl).where(tbl.c.cve_id == cve_id).order_by(tbl.c.release, tbl.c.advisory)
            return [dict(r) for r in c.execute(q).mappings()]

    def last_sync(self) -> datetime | None:
        return self._datasets.last_sync(AMAZON_JOB)
