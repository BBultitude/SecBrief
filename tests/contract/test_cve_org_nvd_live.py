"""Live contract tests (weekly CI job): fail if CVE.org / NVD response formats drift from the
shapes our parsers rely on. CVE-2021-44228 (Log4Shell) is a stable, heavily analysed record."""

import pytest

from secbrief.connectors.cveorg import CveOrgConnector
from secbrief.connectors.errors import CveNotFound
from secbrief.connectors.nvd import NvdConnector
from secbrief.connectors.records import CanonicalCve, NvdEnrichment

pytestmark = pytest.mark.contract


async def test_cve_org_live_contract() -> None:
    async with CveOrgConnector.build_client() as c:
        [rec] = await CveOrgConnector(c).fetch("CVE-2021-44228")
        assert isinstance(rec, CanonicalCve)
        assert rec.state == "published" and rec.cna == "apache"
        assert rec.description and "Log4j" in rec.description
        assert rec.published_at is not None and "CWE-502" in rec.cwes and rec.references
        with pytest.raises(CveNotFound):
            await CveOrgConnector(c).fetch("CVE-2099-99999")


async def test_nvd_live_contract() -> None:
    async with NvdConnector.build_client() as c:
        [rec] = await NvdConnector(c).fetch("CVE-2021-44228")
        assert isinstance(rec, NvdEnrichment) and rec.found
        assert any(m.version == "3.1" and m.base_score == 10.0 for m in rec.metrics)
        assert "CWE-502" in rec.cwes
