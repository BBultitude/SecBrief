"""When each per-CVE source was last *tried* (cve_source only held the last success).

Additive to the table from migration 0002 (to be ratified in Design-v2). The sources status page
(FR-13) needs the latest attempt to tell a failing source from an idle one. Rows written before this
migration have NULL and fall back to `retrieved_at`.

Revision ID: 0007
"""

from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

_TS = "GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'"


def upgrade() -> None:
    op.execute(
        "ALTER TABLE cve_source ADD COLUMN attempted_at TEXT "
        f"CHECK (attempted_at IS NULL OR attempted_at {_TS})"
    )


def downgrade() -> None:
    raise NotImplementedError("downgrades are not supported")
