"""Retire the live NVD keyword cache (Design-v3 §9, §16.5, N3-02): drops `keyword_hit` and
`keyword_query`.

Search now reads the local NVD copy (migration 0009), so the cache of live keyword searches has
no reader or writer. The data is a cache and can always be re-fetched, so nothing is lost.
Downgrade recreates both tables empty with the same definition as 0008.

Revision ID: 0010
"""

from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None

_TS = "GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'"


def upgrade() -> None:
    op.execute("DROP TABLE keyword_hit")
    op.execute("DROP TABLE keyword_query")


def downgrade() -> None:
    op.execute(f"""CREATE TABLE keyword_query (
        keyword TEXT PRIMARY KEY,
        total_results INTEGER CHECK (total_results IS NULL OR total_results >= 0),
        retrieved_at TEXT CHECK (retrieved_at IS NULL OR retrieved_at {_TS}),
        attempted_at TEXT NOT NULL CHECK (attempted_at {_TS}),
        status TEXT NOT NULL CHECK (status IN ('ok', 'error')),
        error TEXT,
        last_requested_at TEXT NOT NULL CHECK (last_requested_at {_TS})
    )""")
    op.execute("CREATE INDEX ix_keyword_query_last_requested ON keyword_query(last_requested_at)")
    op.execute(f"""CREATE TABLE keyword_hit (
        keyword TEXT NOT NULL REFERENCES keyword_query(keyword) ON DELETE CASCADE,
        cve_id TEXT NOT NULL CHECK (cve_id GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*'),
        published_at TEXT NOT NULL CHECK (published_at {_TS}),
        description TEXT NOT NULL,
        PRIMARY KEY (keyword, cve_id)
    )""")
