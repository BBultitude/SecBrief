"""Live contract tests (weekly CI job): Debian Security Tracker and Ubuntu Security formats."""

from datetime import UTC, datetime
from itertools import islice

import httpx
import pytest

from secbrief.connectors.debian import URL as DEBIAN_URL
from secbrief.connectors.debian import iter_packages
from secbrief.connectors.ubuntu import API as UBUNTU_API
from secbrief.connectors.ubuntu import parse_ubuntu
from secbrief.storage.debian import tracker_rows

pytestmark = pytest.mark.contract


async def test_debian_tracker_live_contract() -> None:
    """Parse the head of the real file (first complete packages) with the production parser."""
    async with (
        httpx.AsyncClient(timeout=60) as client,
        client.stream("GET", DEBIAN_URL) as resp,
    ):
        assert resp.status_code == 200
        head = b""
        async for chunk in resp.aiter_bytes():
            head += chunk
            if len(head) > 2_000_000:
                break
    packages = list(islice(iter_packages([head]), 20))
    assert len(packages) == 20
    rows = [r for pkg, cves in packages for r in tracker_rows(pkg, cves)]
    assert rows and {r["status"] for r in rows} <= {"resolved", "open", "undetermined"}
    assert {"bookworm", "trixie"} <= {r["release"] for r in rows}


GATEWAY_ERRORS = (502, 503, 504)  # the host timed out: not a change to the contract, so skip


async def test_ubuntu_live_contract() -> None:
    # Cold Ubuntu responses take 40+ s (see the connector docstring), so no production timeout here.
    async with httpx.AsyncClient(timeout=120) as client:
        resp = await client.get(f"{UBUNTU_API}CVE-2021-44228.json")
        if resp.status_code in GATEWAY_ERRORS:
            pytest.skip(f"Ubuntu answered {resp.status_code}")
        assert resp.status_code == 200
        rec = parse_ubuntu(resp.json(), "CVE-2021-44228", datetime.now(UTC))
        assert rec.found and {f.release for f in rec.findings} >= {"20.04", "22.04"}  # type: ignore[attr-defined]
        missing = await client.get(f"{UBUNTU_API}CVE-2099-0001.json")
    if missing.status_code in GATEWAY_ERRORS:
        pytest.skip(f"Ubuntu answered {missing.status_code} to the missing-CVE probe")
    assert missing.status_code == 404
