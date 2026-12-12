"""Allow a 'statement' kind in cve_advisory (vendor statements, e.g. Red Hat's).

Extends the additive table from migration 0003 (see Docs/Pending-Design-Changes.md). SQLite cannot
alter a CHECK constraint, so the table is rebuilt and its rows copied.

Revision ID: 0005
"""

from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""CREATE TABLE cve_advisory_new (
        cve_id TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
        source_id TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN
            ('mitigation', 'workaround', 'faq', 'exploitability', 'statement')),
        ordinal INTEGER NOT NULL,
        text TEXT NOT NULL,
        PRIMARY KEY (cve_id, source_id, kind, ordinal)
    )""")
    op.execute(
        "INSERT INTO cve_advisory_new "
        "SELECT cve_id, source_id, kind, ordinal, text FROM cve_advisory"
    )
    op.execute("DROP TABLE cve_advisory")
    op.execute("ALTER TABLE cve_advisory_new RENAME TO cve_advisory")


def downgrade() -> None:
    raise NotImplementedError("downgrades are not supported")
