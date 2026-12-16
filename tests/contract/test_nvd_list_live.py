"""Live contract tests (weekly CI job): the NVD CVE list pages the mirror depends on (TASK-040).

Small pages only: one `startIndex` page and one `lastMod` window, so the weekly run stays far inside
NVD's 5-requests-per-30-seconds allowance."""

from datetime import UTC, datetime, timedelta

import pytest

from secbrief.connectors.nvd_list import NvdListConnector

pytestmark = pytest.mark.contract


async def test_nvd_list_page_live_contract() -> None:
    async with NvdListConnector.build_client() as client:
        page = await NvdListConnector(client).fetch_page(0, per_page=5)
    assert page.total_results > 100_000 and page.start_index == 0
    assert len(page.records) == 5
    assert all(r.cve_id.startswith("CVE-") and r.published_at.endswith("Z") for r in page.records)


async def test_nvd_last_modified_window_live_contract() -> None:
    end = datetime.now(UTC).replace(microsecond=0)
    window = tuple(
        (end - d).strftime("%Y-%m-%dT%H:%M:%S.000") for d in (timedelta(days=2), timedelta(0))
    )
    async with NvdListConnector.build_client() as client:
        page = await NvdListConnector(client).fetch_page(0, window, per_page=5)  # type: ignore[arg-type]
    assert page.total_results > 0 and len(page.records) == min(5, page.total_results)
    assert all(r.last_modified_at >= window[0][:19] + "Z" for r in page.records)
