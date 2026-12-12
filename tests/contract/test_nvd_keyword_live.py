"""Live contract test (weekly CI job): NVD keyword search must still return what the connector
relies on, including oldest-first ordering (P-05) that makes the "newest page" request work."""

import pytest

from secbrief.connectors.nvd import NvdConnector
from secbrief.connectors.nvd_keyword import RESULT_LIMIT, NvdKeywordConnector

pytestmark = pytest.mark.contract


async def test_nvd_keyword_live_contract() -> None:
    async with NvdConnector.build_client() as client:
        res = await NvdKeywordConnector(client).fetch("apache")  # thousands of matches
    assert res.total_results > RESULT_LIMIT
    assert 0 < len(res.hits) <= RESULT_LIMIT
    dates = [h.published_at for h in res.hits]
    assert dates == sorted(dates, reverse=True)
    # Oldest-first ordering upstream: the newest page holds recent CVEs, not 1990s ones.
    assert res.hits[0].published_at >= "2025"
    assert all(h.cve_id.startswith("CVE-") and h.description for h in res.hits)
