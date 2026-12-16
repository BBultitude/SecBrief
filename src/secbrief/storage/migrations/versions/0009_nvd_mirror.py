"""Local NVD CVE list mirror (Design-v3 §9, N3-01): `nvd_cve`, `nvd_fts`, `nvd_sync_state`.

Additive: no existing table is touched. `nvd_cve` has no foreign key (it mirrors a bulk list and
holds CVEs that may never be looked up) and is never added to `cve_fts`. `nvd_fts` is an
external-content FTS5 table over `nvd_cve`; the sync keeps it in step, one page per transaction.
Downgrade drops these three tables only (Design-v3 §16.5).

Revision ID: 0009
"""

from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

_TS = "GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'"


def upgrade() -> None:
    op.execute(f"""CREATE TABLE nvd_cve (
        cve_id TEXT PRIMARY KEY CHECK (cve_id GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*'),
        description TEXT NOT NULL,
        published_at TEXT NOT NULL CHECK (published_at {_TS}),
        last_modified_at TEXT NOT NULL CHECK (last_modified_at {_TS}),
        vuln_status TEXT NOT NULL,
        is_rejected INTEGER NOT NULL CHECK (is_rejected IN (0, 1)),
        cvss_version TEXT,
        cvss_score REAL,
        cvss_severity TEXT,
        synced_at TEXT NOT NULL CHECK (synced_at {_TS})
    )""")
    op.execute("CREATE INDEX ix_nvd_cve_published ON nvd_cve(published_at)")
    op.execute("CREATE INDEX ix_nvd_cve_last_modified ON nvd_cve(last_modified_at)")
    op.execute(
        "CREATE VIRTUAL TABLE nvd_fts USING fts5("
        "cve_id, description, content='nvd_cve', content_rowid='rowid')"
    )
    op.execute(f"""CREATE TABLE nvd_sync_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        mode TEXT NOT NULL CHECK (mode IN ('backfill', 'incremental')),
        backfill_started_at TEXT CHECK (backfill_started_at IS NULL OR backfill_started_at {_TS}),
        next_start_index INTEGER NOT NULL CHECK (next_start_index >= 0),
        total_results INTEGER CHECK (total_results IS NULL OR total_results >= 0),
        records_held INTEGER NOT NULL CHECK (records_held >= 0),
        last_window_end TEXT CHECK (last_window_end IS NULL OR last_window_end {_TS}),
        last_success_at TEXT CHECK (last_success_at IS NULL OR last_success_at {_TS}),
        last_attempt_at TEXT CHECK (last_attempt_at IS NULL OR last_attempt_at {_TS}),
        last_error TEXT
    )""")
    op.execute(
        "INSERT INTO nvd_sync_state(id, mode, next_start_index, records_held) "
        "VALUES (1, 'backfill', 0, 0)"
    )


def downgrade() -> None:
    op.execute("DROP TABLE nvd_sync_state")
    op.execute("DROP TABLE nvd_fts")
    op.execute("DROP TABLE nvd_cve")
