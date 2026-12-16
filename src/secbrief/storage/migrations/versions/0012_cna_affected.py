"""CNA affected products and extended-support dates (Design-v3 §9.4 item 2, N3-04, N3-15).

Creates `cve_cna_affected` (replaced per CVE on each CVE.org fetch), adds `lifecycle.extended_end`
(endoflife.date `eoesFrom`) and `cve.cna_affected_truncated` (DC4-07: the 500-row cap needs
somewhere to record that the CNA listed more). All additive; downgrade drops them again.

Revision ID: 0012
"""

from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""CREATE TABLE cve_cna_affected (
        id INTEGER PRIMARY KEY,
        cve_id TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
        ordinal INTEGER NOT NULL,
        vendor TEXT,
        product TEXT,
        package_name TEXT,
        collection_url TEXT,
        version TEXT,
        less_than TEXT,
        less_than_or_equal TEXT,
        version_type TEXT,
        status TEXT NOT NULL CHECK (status IN ('affected', 'unaffected', 'unknown')),
        default_status TEXT,
        source TEXT NOT NULL DEFAULT 'cna'
    )""")
    op.execute("CREATE INDEX ix_cna_affected_cve ON cve_cna_affected(cve_id)")
    op.execute(
        "CREATE INDEX ix_cna_affected_product ON cve_cna_affected(lower(vendor), lower(product))"
    )
    op.execute("ALTER TABLE cve ADD COLUMN cna_affected_truncated INTEGER")
    op.execute("ALTER TABLE lifecycle ADD COLUMN extended_end TEXT")


def downgrade() -> None:
    op.execute("ALTER TABLE lifecycle DROP COLUMN extended_end")
    op.execute("ALTER TABLE cve DROP COLUMN cna_affected_truncated")
    op.execute("DROP INDEX ix_cna_affected_product")
    op.execute("DROP INDEX ix_cna_affected_cve")
    op.execute("DROP TABLE cve_cna_affected")
