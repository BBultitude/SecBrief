"""Local mirrors of Alpine's secdb and Amazon Linux's updateinfo (fixed versions per CVE).

Additive to Design-v1 §8 (approved by the user as a gap resolution on 2026-12-12, same model as the
Debian mirror in migration 0004: no foreign key to `cve`; a lookup copies a CVE's rows into the
normal platform tables). To be ratified in Design-v2.

Revision ID: 0006
"""

from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""CREATE TABLE alpine_secfixes (
        cve_id TEXT NOT NULL,
        branch TEXT NOT NULL,
        repo TEXT NOT NULL,
        package TEXT NOT NULL,
        fixed_version TEXT NOT NULL,
        PRIMARY KEY (cve_id, branch, repo, package, fixed_version)
    )""")
    op.execute("""CREATE TABLE amazon_alas (
        cve_id TEXT NOT NULL,
        release TEXT NOT NULL,
        advisory TEXT NOT NULL,
        severity TEXT,
        issued TEXT,
        package TEXT NOT NULL,
        fixed_version TEXT NOT NULL,
        PRIMARY KEY (cve_id, release, advisory, package, fixed_version)
    )""")


def downgrade() -> None:
    raise NotImplementedError("downgrades are not supported")
