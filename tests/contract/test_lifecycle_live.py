"""Live contract test (weekly CI job): endoflife.date v1 must keep the shape our parser needs, and
every platform mapping we rely on must still resolve to a real release."""

import pytest

from secbrief.connectors.lifecycle import BASE, LifecycleConnector, parse_product
from secbrief.services.platforms import SLUGS

pytestmark = pytest.mark.contract


async def test_endoflife_live_contract() -> None:
    async with LifecycleConnector.build_client() as c:
        for slug in ("photon", "debian", "windows-server"):
            resp = await c.get(BASE + slug)
            assert resp.status_code == 200
            rows = parse_product(resp.json())
            assert rows and all(r["source_url"].startswith("https://") for r in rows)
            assert {r["release"] for r in rows} >= {
                "4.0" if slug == "photon" else "12" if slug == "debian" else "2022"
            }
        missing = await c.get(BASE + "no-such-product-xyz")
        assert missing.status_code == 404


async def test_every_mapped_slug_still_exists_upstream() -> None:
    async with LifecycleConnector.build_client() as c:
        for slug in sorted(SLUGS):
            resp = await c.get(BASE + slug)
            assert resp.status_code == 200, slug
            assert resp.json()["result"]["name"] == slug
