"""NVD keyword search cache (Design-v2 §9, FR-15): `keyword_query` and `keyword_hit`.

Additive: no existing table is touched. `keyword_hit` deliberately has no foreign key to `cve`
(hits list CVEs that may never be looked up) and is not added to `cve_fts`, so stored search is
unchanged. Unlike earlier migrations this one supports downgrade (Design-v2 §16.5): it drops these
two tables only.

Revision ID: 0008
"""

from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

_TS = "GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'"


def upgrade() -> None:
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
    )""")  # the primary key's leading column also serves lookups by keyword


def downgrade() -> None:
    op.execute("DROP TABLE keyword_hit")
    op.execute("DROP TABLE keyword_query")
