"""Amazon Linux: daily mirror of the ALAS updateinfo feeds and the per-CVE view built on it.

P-01 (recorded 2026-12-12, no key): the core repository of each release publishes yum metadata.
`https://cdn.amazonlinux.com/2/core/latest/x86_64/mirror.list` (AL2) and
`.../al2023/core/mirrors/latest/x86_64/mirror.list` (AL2023) hold the repository base URL;
`<base>repodata/repomd.xml` names `repodata/updateinfo.xml.gz` and its sha256 (about 2-3 MB gzipped,
18-23 MB of XML, thousands of advisories). Each `<update>` has an id (ALAS2-..., ALAS2023-...),
severity, issued date, CVE `<reference>`s and `<package>`s. The ALAS web pages are HTML only. The
download is verified against the published checksum, size-capped, and parsed as a stream with the
standard library parser (the data comes from AWS's CDN over https, checksum-verified).
"""

import asyncio
import gzip
import hashlib
import io
import re
import tempfile
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import ParseError, iterparse  # noqa: S405  # nosec B405 - verified data

from secbrief.connectors.base import BulkConnector, CveConnector, Record
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.packages import join_names
from secbrief.connectors.records import Finding, PlatformFindings, Remediation
from secbrief.cve_id import normalise_cve_id
from secbrief.storage.amazon import MIN_ROWS, AmazonStore

CDN = "https://cdn.amazonlinux.com/"
MIRRORS = {
    "2": f"{CDN}2/core/latest/x86_64/mirror.list",
    "2023": f"{CDN}al2023/core/mirrors/latest/x86_64/mirror.list",
}
MAX_DOWNLOAD = 100 * 1024 * 1024
MAX_XML = 400 * 1024 * 1024  # decompressed; the real files are 18-23 MB
PRODUCT = "Amazon Linux"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_DEBUG = re.compile(r"-debug(info|source)$")  # 28% of rows, useless to a visitor
_UPDATEINFO = re.compile(r'<data type="updateinfo">(.*?)</data>', re.S)
_CHECKSUM = re.compile(r'<checksum type="sha256">([0-9a-f]{64})</checksum>')
_LOCATION = re.compile(r'<location href="(repodata/[A-Za-z0-9._-]+\.xml\.gz)"')


def advisory_url(release: str, advisory: str) -> str:
    return f"https://alas.aws.amazon.com/{'AL2023' if release == '2023' else 'AL2'}/{advisory}.html"


class _Capped(io.RawIOBase):
    """Read-through wrapper refusing to produce more than `limit` bytes (decompression bombs)."""

    def __init__(self, raw: Any, limit: int) -> None:
        self._raw, self._left = raw, limit

    def readable(self) -> bool:
        return True

    def readinto(self, buf: Any) -> int:
        data = self._raw.read(len(buf))
        self._left -= len(data)
        if self._left < 0:
            raise ValueError("decompressed data too large")
        buf[: len(data)] = data
        return len(data)


def alas_rows(stream: Any, release: str) -> Iterator[dict[str, str | None]]:
    """One row per (CVE, advisory, package, version) of an updateinfo document. Architectures and
    duplicate package entries collapse; advisories without a CVE reference are skipped."""
    for _, el in iterparse(stream, events=("end",)):  # noqa: S314  # nosec B314 - see module doc
        if el.tag != "update":
            continue
        cves = [
            r.get("id")
            for r in el.iterfind("./references/reference")
            if r.get("type") == "cve" and _CVE.match(r.get("id") or "")
        ]
        advisory = (el.findtext("id") or "").strip()
        if cves and advisory:
            issued_el = el.find("issued")
            issued = (issued_el.get("date") or "")[:10] if issued_el is not None else ""
            pkgs = {
                (
                    p.get("name"),
                    (f"{p.get('epoch')}:" if p.get("epoch") not in (None, "0") else "")
                    + f"{p.get('version')}-{p.get('release')}",
                )
                for p in el.iterfind("./pkglist/collection/package")
                if not _DEBUG.search(p.get("name") or "")
            }
            for cve in dict.fromkeys(cves):
                for name, evr in sorted(pkgs, key=str):
                    yield {
                        "cve_id": cve, "release": release, "advisory": advisory,
                        "severity": el.findtext("severity"), "issued": issued or None,
                        "package": name, "fixed_version": evr,
                    }  # fmt: skip
        el.clear()


class AmazonAlasConnector(BulkConnector):
    source_id = "amazon-alas"
    allowed_hosts = frozenset({"cdn.amazonlinux.com"})

    def __init__(self, client: Any, store: AmazonStore) -> None:
        super().__init__(client)
        self._store = store

    async def _sync_release(self, release: str, mirror_url: str) -> int:
        status, body = await self.client.get_limited(mirror_url, 4096)
        base = body.decode("utf-8", "replace").strip().splitlines()[0].strip() if body else ""
        if status != 200 or not base.startswith(CDN) or ".." in base:
            raise UpstreamError(f"{self.source_id}: unexpected mirror list for AL{release}")
        base = base if base.endswith("/") else base + "/"
        status, body = await self.client.get_limited(f"{base}repodata/repomd.xml", 1024 * 1024)
        block = _UPDATEINFO.search(body.decode("utf-8", "replace")) if status == 200 else None
        checksum, location = (
            (_CHECKSUM.search(block[1]), _LOCATION.search(block[1])) if block else (None, None)
        )
        if not (checksum and location):
            raise UpstreamError(f"{self.source_id}: no updateinfo in repomd for AL{release}")
        digest = hashlib.sha256()
        with tempfile.NamedTemporaryFile(prefix="alas-", suffix=".xml.gz") as tmp:
            size = 0
            async with self.client.stream(base + location[1]) as resp:
                if resp.status_code != 200:
                    raise UpstreamError(f"{self.source_id}: HTTP {resp.status_code}")
                async for chunk in resp.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_DOWNLOAD:
                        raise UpstreamError(f"{self.source_id}: download too large")
                    digest.update(chunk)
                    tmp.write(chunk)
            if digest.hexdigest() != checksum[1]:
                raise UpstreamError(f"{self.source_id}: AL{release} checksum mismatch")
            tmp.flush()
            return await asyncio.to_thread(self._load, release, Path(tmp.name))

    def _load(self, release: str, path: Path) -> int:
        def rows() -> Iterator[dict[str, str | None]]:
            with gzip.open(path, "rb") as gz:
                yield from alas_rows(io.BufferedReader(_Capped(gz, MAX_XML)), release)

        count = sum(1 for _ in rows())  # pass 1 validates; nothing is written if it looks wrong
        if count < MIN_ROWS:
            raise UpstreamError(f"{self.source_id}: AL{release} has only {count} rows")
        return self._store.replace_release(release, rows())

    async def sync(self) -> int:
        total, failures = 0, []
        for release, url in MIRRORS.items():
            try:
                total += await self._sync_release(release, url)
            except UpstreamError as exc:
                failures.append(str(exc))
            except (ValueError, OSError, EOFError, ParseError) as exc:  # corrupt gzip/XML, oversize
                failures.append(f"{self.source_id}: AL{release}: {type(exc).__name__}")
        if failures:  # a release that worked is stored; the other keeps its previous rows
            raise UpstreamError("; ".join(failures))
        return total


def amazon_findings(rows: list[dict[str, Any]], cve_id: str, retrieved_at: datetime) -> Record:
    groups: dict[tuple[str, str, str, str | None, str | None], set[str]] = {}
    for r in rows:
        key = (r["release"], r["advisory"], r["fixed_version"], r["severity"], r["issued"])
        groups.setdefault(key, set()).add(r["package"])
    findings: list[Finding] = []
    for (release, adv, evr, severity, issued), names in sorted(groups.items(), key=str):
        who = join_names(names)
        when = f", issued {issued}" if issued else ""
        findings.append(
            Finding(
                product=PRODUCT,
                release=release,
                status="fixed",
                vendor_product=f"{who}: fixed by {adv}",
                remediations=(
                    Remediation(
                        kind="package_fix",
                        text=f"{adv} ({(severity or 'unrated').lower()}{when}): {who}",
                        fixed_version=evr,
                        url=advisory_url(release, adv),
                    ),
                ),
            )  # fmt: skip
        )
    return PlatformFindings(
        source_id=AmazonCveConnector.source_id,
        source_url=AmazonCveConnector.page_url(cve_id),
        retrieved_at=retrieved_at,
        cve_id=cve_id,
        family="amazon",
        owned_products=frozenset({PRODUCT}),
        found=bool(rows),
        findings=tuple(findings),
    )


class AmazonCveConnector(CveConnector):
    """Per-CVE view of the local mirror: no network, so it never spends an upstream budget."""

    source_id = "amazon"
    allowed_hosts = frozenset({"cdn.amazonlinux.com"})

    def __init__(self, store: AmazonStore) -> None:  # no HTTP client: reads local storage only
        self._store = store

    @classmethod
    def page_url(cls, cve_id: str) -> str:
        return f"https://explore.alas.aws.amazon.com/{cve_id}.html"

    async def fetch(self, cve_id: str) -> Sequence[Record]:
        if normalise_cve_id(cve_id) != cve_id:
            raise ValueError("invalid CVE id")
        synced = await asyncio.to_thread(self._store.last_sync)
        if synced is None:
            raise UpstreamError("amazon: advisories not synced yet")
        rows = await asyncio.to_thread(self._store.rows_for_cve, cve_id)
        return [amazon_findings(rows, cve_id, synced or datetime.now(UTC))]
