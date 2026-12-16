"""Store CISA's vulnerability name on `kev` (Design-v3 FR-06, §7.10; DC4-05 in the v4 file).

The KEV search group matches the name ("Apache Log4j2 Remote Code Execution Vulnerability") and the
JSON search result carries it. Additive and nullable: rows fill in at the next KEV sync that
downloads the catalogue. Downgrade drops the column.

Revision ID: 0011
"""

from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE kev ADD COLUMN name TEXT")


def downgrade() -> None:
    op.execute("ALTER TABLE kev DROP COLUMN name")
