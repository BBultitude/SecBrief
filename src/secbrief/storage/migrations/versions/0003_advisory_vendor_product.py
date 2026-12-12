"""CVE-level vendor advisory text, and the raw vendor product names behind each platform.

Additive to Design-v1 §8 (approved by the user as a gap resolution on 2026-12-12; to be ratified in
Design-v2). Design-v1 has nowhere to keep (1) mitigation/workaround/FAQ/exploitability text that a
vendor publishes per CVE rather than per platform, or (2) the raw vendor product name (e.g.
"Windows 11 Version 24H2 for x64-based Systems") that maps onto a canonical platform.

Revision ID: 0003
"""

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""CREATE TABLE cve_advisory (
        cve_id TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
        source_id TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('mitigation', 'workaround', 'faq', 'exploitability')),
        ordinal INTEGER NOT NULL,
        text TEXT NOT NULL,
        PRIMARY KEY (cve_id, source_id, kind, ordinal)
    )""")
    op.execute("""CREATE TABLE affected_vendor_product (
        cve_id TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
        platform_id INTEGER NOT NULL REFERENCES platform(platform_id) ON DELETE CASCADE,
        source_id TEXT NOT NULL,
        vendor_product TEXT NOT NULL,
        PRIMARY KEY (cve_id, platform_id, source_id, vendor_product)
    )""")


def downgrade() -> None:
    raise NotImplementedError("downgrades are not supported")
