"""Local mirror of Alpine's secdb (`alpine_secfixes`): fixed versions per CVE, branch, package."""

import re
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from sqlalchemy import Engine, delete, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from secbrief.storage.datasets import Datasets
from secbrief.storage.db import reflect_tables

ALPINE_JOB = "alpine_sync"
MIN_ROWS = 1000  # the real mirror has tens of thousands; far fewer is a fault, never mirror it
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")


def secdb_rows(doc: dict[str, Any], branch: str, repo: str) -> list[dict[str, str]]:
    """Mirror rows of one secdb file. Entries that are not CVE ids (e.g. XSA-...) are skipped and
    the "0" version (the CVE never affected the package) is kept. KeyError/TypeError if the shape
    is wrong."""
    rows: dict[tuple[str, str, str], dict[str, str]] = {}
    for item in doc["packages"]:
        pkg = item["pkg"]
        for version, cves in pkg["secfixes"].items():
            for text in cves:
                m = _CVE.search(text)
                if m:
                    key = (m[0], pkg["name"], str(version))
                    rows[key] = {
                        "cve_id": m[0], "branch": branch, "repo": repo,
                        "package": pkg["name"], "fixed_version": str(version),
                    }  # fmt: skip
    return list(rows.values())


class AlpineStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._t = reflect_tables(engine).tables
        self._datasets = Datasets(engine)

    def replace(self, files: Iterable[tuple[str, str, list[dict[str, str]]]]) -> int:
        """Replace the rows of every (branch, repo) given with the fresh ones, one small
        transaction per file; branches not listed are left alone. Returns rows written."""
        tbl = self._t["alpine_secfixes"]
        total = 0
        for branch, repo, rows in files:
            with self._engine.begin() as c:
                c.execute(delete(tbl).where(tbl.c.branch == branch, tbl.c.repo == repo))
                if rows:
                    c.execute(sqlite_insert(tbl).on_conflict_do_nothing(), rows)
            total += len(rows)
        return total

    def row_count(self) -> int:
        with self._engine.connect() as c:
            return len(c.execute(select(self._t["alpine_secfixes"].c.cve_id)).all())

    def rows_for_cve(self, cve_id: str) -> list[dict[str, Any]]:
        tbl = self._t["alpine_secfixes"]
        with self._engine.connect() as c:
            q = select(tbl).where(tbl.c.cve_id == cve_id).order_by(tbl.c.branch, tbl.c.package)
            return [dict(r) for r in c.execute(q).mappings()]

    def last_sync(self) -> datetime | None:
        return self._datasets.last_sync(ALPINE_JOB)
