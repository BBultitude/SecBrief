"""Live contract test (weekly CI job): the Red Hat Security Data API shape our parser relies on."""

import pytest

from secbrief.connectors.redhat import RedHatConnector

pytestmark = pytest.mark.contract


async def test_redhat_live_contract() -> None:
    async with RedHatConnector.build_client() as client:
        conn = RedHatConnector(client)
        [rec] = await conn.fetch("CVE-2024-6387")
        [unknown] = await conn.fetch("CVE-2099-0001")
    assert rec.found and not unknown.found  # type: ignore[attr-defined]
    fixed = [f for f in rec.findings if f.status == "fixed"]  # type: ignore[attr-defined]
    assert any(f.release == "9" and f.remediations[0].fixed_version for f in fixed)
    assert all(
        f.remediations[0].url.startswith("https://access.redhat.com/errata/RHSA-")
        for f in fixed
        if f.product == "Red Hat Enterprise Linux"
    )
    assert {f.product for f in rec.findings} >= {"Red Hat Enterprise Linux", "Rocky Linux"}  # type: ignore[attr-defined]
    assert {a.kind for a in rec.advisories} <= {"mitigation", "statement"}  # type: ignore[attr-defined]
