"""Per-source provenance/status for CVE data, and CWE ids.

Additive to Design-v1 §8 (approved by the user as a gap resolution; to be ratified in Design-v2).

Revision ID: 0002
"""

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

_TS = "GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'"


def upgrade() -> None:
    # retrieved_at = last *successful* retrieval (NULL if the source never succeeded for this CVE);
    # status/error describe the most recent attempt, so a failed refresh leaves the data "stale".
    op.execute(f"""CREATE TABLE cve_source (
        cve_id TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
        source_id TEXT NOT NULL,
        source_url TEXT NOT NULL,
        retrieved_at TEXT CHECK (retrieved_at IS NULL OR retrieved_at {_TS}),
        status TEXT NOT NULL CHECK (status IN ('ok', 'error')),
        error TEXT,
        PRIMARY KEY (cve_id, source_id)
    )""")
    op.execute("""CREATE TABLE cve_cwe (
        cve_id TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
        cwe_id TEXT NOT NULL,
        source TEXT NOT NULL CHECK (source IN ('cna', 'nvd')),
        PRIMARY KEY (cve_id, cwe_id, source)
    )""")


def downgrade() -> None:
    raise NotImplementedError("downgrades are not supported")
