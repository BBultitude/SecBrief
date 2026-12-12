"""Local mirror of the Debian Security Tracker (bookworm and later; sid excluded).

Additive to Design-v1 §8 (approved by the user as a gap resolution on 2026-12-12; to be ratified in
Design-v2). Design-v1 §7.1 reads bulk-sourced data "from storage", but `remediation` and
`affected_platform` need a cached `cve` row, and the tracker covers ~88k CVEs we have not cached.
Like `kev` and `epss_latest` this mirror has no foreign key; a lookup copies a CVE's rows into the
normal platform tables.

Revision ID: 0004
"""

from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""CREATE TABLE debian_tracker (
        cve_id TEXT NOT NULL,
        package TEXT NOT NULL,
        release TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('resolved', 'open', 'undetermined')),
        fixed_version TEXT,
        urgency TEXT,
        note TEXT,
        PRIMARY KEY (cve_id, package, release)
    )""")


def downgrade() -> None:
    raise NotImplementedError("downgrades are not supported")
