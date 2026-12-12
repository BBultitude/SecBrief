"""Live contract tests (weekly CI job): SUSE, Photon OS, Alpine and Amazon Linux formats."""

import gzip
import io
from itertools import islice
from typing import Any

import httpx
import pytest

from secbrief.connectors.alpine import INDEX, REPOS
from secbrief.connectors.amazon import MIRRORS, alas_rows
from secbrief.connectors.photon import PhotonConnector
from secbrief.connectors.suse import SuseConnector
from secbrief.storage.alpine import secdb_rows

pytestmark = pytest.mark.contract


async def test_suse_live_contract() -> None:
    async with SuseConnector.build_client(timeout_s=60) as client:
        conn = SuseConnector(client)
        [rec] = await conn.fetch("CVE-2024-6387")
        [none] = await conn.fetch("CVE-2099-0001")
    assert rec.found and not none.found  # type: ignore[attr-defined]
    fixed = [f for f in rec.findings if f.status == "fixed"]  # type: ignore[attr-defined]
    assert any(
        f.product == "SUSE Linux Enterprise Server" and f.remediations[0].fixed_version
        for f in fixed
    )
    assert {f.product for f in rec.findings} == {"SUSE Linux Enterprise Server", "openSUSE Leap"}  # type: ignore[attr-defined]


async def test_photon_live_contract() -> None:
    async with PhotonConnector.build_client(timeout_s=60) as client:
        conn = PhotonConnector(client)
        rec: Any = (await conn.fetch("CVE-2024-6387"))[0]
        none: Any = (await conn.fetch("CVE-2099-0001"))[0]
    assert rec.found and not none.found
    assert {f.status for f in rec.findings} <= {
        "fixed",
        "not_affected",
        "under_investigation",
        "affected",
    }
    assert any(f.release == "5.0" and f.status == "fixed" for f in rec.findings)


async def test_alpine_live_contract() -> None:
    async with httpx.AsyncClient(
        timeout=60, headers={"Accept": "text/html,application/json"}
    ) as client:
        index = (await client.get(INDEX)).text
        assert 'href="edge/"' in index and 'href="v3.20/"' in index
        doc = (await client.get(f"{INDEX}v3.20/{REPOS[0]}.json")).json()
    rows = secdb_rows(doc, "v3.20", "main")
    assert len(rows) > 1000 and all(r["cve_id"].startswith("CVE-") for r in rows)
    assert any(r["cve_id"] == "CVE-2024-6387" and r["package"] == "openssh" for r in rows)


async def test_amazon_live_contract() -> None:
    """Resolve each release's updateinfo through the mirror list and parse its first advisories."""
    async with httpx.AsyncClient(timeout=120) as client:
        for release, mirror in MIRRORS.items():
            base = (await client.get(mirror)).text.strip().splitlines()[0]
            assert base.startswith("https://cdn.amazonlinux.com/")
            repomd = (await client.get(f"{base.rstrip('/')}/repodata/repomd.xml")).text
            assert 'data type="updateinfo"' in repomd and "repodata/updateinfo.xml.gz" in repomd
            async with client.stream(
                "GET", f"{base.rstrip('/')}/repodata/updateinfo.xml.gz"
            ) as resp:
                head = b""
                async for chunk in resp.aiter_bytes():
                    head += chunk
                    if len(head) > 300_000:
                        break
            raw = gzip.GzipFile(fileobj=io.BytesIO(head)).read(2_000_000)
            xml = raw[: raw.rindex(b"</update>") + len(b"</update>")] + b"</updates>"
            rows = list(islice(alas_rows(io.BytesIO(xml), release), 50))
            assert rows and all(r["cve_id"] and r["package"] and r["fixed_version"] for r in rows)
