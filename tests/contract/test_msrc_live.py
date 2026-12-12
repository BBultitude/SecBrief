"""Live contract tests (weekly CI job): fail if the MSRC Security Update Guide API drifts from what
our parser relies on."""

import pytest

from secbrief.connectors.msrc import MsrcConnector
from secbrief.services.platforms import windows_platform

pytestmark = pytest.mark.contract


async def test_msrc_live_contract_for_a_known_windows_cve() -> None:
    async with MsrcConnector.build_client() as client:
        [rec] = await MsrcConnector(client).fetch("CVE-2024-38063")
    assert rec.found and len(rec.products) > 10  # type: ignore[attr-defined]
    kinds = {a.kind for a in rec.advisories}  # type: ignore[attr-defined]
    assert "exploitability" in kinds and {"mitigation", "faq"} & kinds
    p = next(p for p in rec.products if p.name == "Windows Server 2022")  # type: ignore[attr-defined]
    assert p.kbs and p.kbs[0].kb_number.isdigit() and p.kbs[0].url.startswith("https://")
    assert windows_platform(p.name) == ("Windows Server", "2022")


async def test_msrc_live_contract_for_unknown_cve() -> None:
    async with MsrcConnector.build_client() as client:
        [rec] = await MsrcConnector(client).fetch("CVE-2099-0001")
    assert not rec.found  # type: ignore[attr-defined]
