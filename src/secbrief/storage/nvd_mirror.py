"""Local mirror of the NVD CVE list (`nvd_cve`, `nvd_fts`, `nvd_sync_state`), Design-v3 §7.12.

`nvd_fts` is an external-content FTS5 table, so it is kept in step by hand: before a row is
replaced its old values are removed with FTS5's 'delete' command, and the new values are inserted
unless the record is rejected (rejected records are stored but never searchable). The 'delete'
command is only valid for a row that is in the index, so it is skipped for a row that was rejected.
Each page is one transaction, which also advances the saved position."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Connection, Engine, text

from secbrief.connectors.nvd_list import NvdRecord

NVD_SYNC_JOB = "nvd_sync"
STATE_COLUMNS = frozenset(
    {
        "mode", "backfill_started_at", "next_start_index", "total_results", "records_held",
        "last_window_end", "last_success_at", "last_attempt_at", "last_error",
    }
)  # fmt: skip


@dataclass(frozen=True)
class NvdState:
    mode: str  # 'backfill' | 'incremental'
    backfill_started_at: str | None
    next_start_index: int
    total_results: int | None
    records_held: int
    last_window_end: str | None
    last_success_at: str | None
    last_attempt_at: str | None
    last_error: str | None


class NvdMirrorStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def state(self) -> NvdState:
        with self._engine.connect() as c:
            row = c.execute(text("SELECT * FROM nvd_sync_state WHERE id = 1")).one()
        return NvdState(**{k: row._mapping[k] for k in STATE_COLUMNS})

    def update_state(self, **fields: Any) -> None:
        with self._engine.begin() as c:
            _update_state(c, fields)

    def write_page(self, records: Iterable[NvdRecord], synced_at: str, **state: Any) -> int:
        """Upsert one page and update the saved state in the same transaction. Returns the number
        of records written."""
        written = new = 0
        with self._engine.begin() as c:
            for r in records:
                old = c.execute(
                    text("SELECT rowid, description, is_rejected FROM nvd_cve WHERE cve_id = :i"),
                    {"i": r.cve_id},
                ).one_or_none()
                if old is None:
                    new += 1
                elif not old.is_rejected:
                    c.execute(
                        text(
                            "INSERT INTO nvd_fts(nvd_fts, rowid, cve_id, description) "
                            "VALUES ('delete', :rid, :i, :d)"
                        ),
                        {"rid": old.rowid, "i": r.cve_id, "d": old.description},
                    )
                c.execute(
                    text(
                        "INSERT INTO nvd_cve(cve_id, description, published_at, last_modified_at, "
                        "vuln_status, is_rejected, cvss_version, cvss_score, cvss_severity, "
                        "synced_at) VALUES (:cve_id, :description, :published_at, "
                        ":last_modified_at, :vuln_status, :is_rejected, :cvss_version, "
                        ":cvss_score, :cvss_severity, :synced_at) "
                        "ON CONFLICT(cve_id) DO UPDATE SET description = excluded.description, "
                        "published_at = excluded.published_at, "
                        "last_modified_at = excluded.last_modified_at, "
                        "vuln_status = excluded.vuln_status, is_rejected = excluded.is_rejected, "
                        "cvss_version = excluded.cvss_version, cvss_score = excluded.cvss_score, "
                        "cvss_severity = excluded.cvss_severity, synced_at = excluded.synced_at"
                    ),
                    {**r.__dict__, "is_rejected": int(r.is_rejected), "synced_at": synced_at},
                )
                if not r.is_rejected:
                    c.execute(
                        text(
                            "INSERT INTO nvd_fts(rowid, cve_id, description) "
                            "SELECT rowid, cve_id, description FROM nvd_cve WHERE cve_id = :i"
                        ),
                        {"i": r.cve_id},
                    )
                written += 1
            if new:
                c.execute(
                    text("UPDATE nvd_sync_state SET records_held = records_held + :n WHERE id = 1"),
                    {"n": new},
                )
            _update_state(c, state)
        return written

    def count(self) -> int:
        with self._engine.connect() as c:
            return int(c.execute(text("SELECT count(*) FROM nvd_cve")).scalar_one())


def _update_state(c: Connection, fields: dict[str, Any]) -> None:
    if not fields:
        return
    if not set(fields) <= STATE_COLUMNS:
        raise ValueError("unknown nvd_sync_state column")
    sets = ", ".join(f"{k} = :{k}" for k in fields)  # column names checked against STATE_COLUMNS
    c.execute(text(f"UPDATE nvd_sync_state SET {sets} WHERE id = 1"), fields)  # noqa: S608  # nosec B608
