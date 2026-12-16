"""Debian Security Tracker: daily bulk mirror (streamed) and the per-CVE view built from it.

P-01 (recorded 2026-12-12, no key): `GET https://security-tracker.debian.org/tracker/data/json` is
one ~99 MB JSON object (~16.7 MB gzipped): `{source_package: {CVE-id: {description, scope,
releases: {codename: {status, fixed_version, urgency, repositories, nodsa_reason}}}}}`. status is
resolved / open / undetermined; resolved with fixed_version "0" means never affected. A plain
`json.load` peaks near 400 MB, so the file is spooled to disk and decoded one package at a time.
"""

import asyncio
import codecs
import json
import tempfile
from collections.abc import Iterable, Iterator, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from secbrief.connectors.base import BulkConnector, CveConnector, Record, require_ok
from secbrief.connectors.client import SCHEDULED_TIMEOUT_S
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.records import Finding, PlatformFindings, Remediation
from secbrief.cve_id import normalise_cve_id
from secbrief.services.platforms import DEBIAN_RELEASES
from secbrief.storage.debian import DebianStore, cve_rows

URL = "https://security-tracker.debian.org/tracker/data/json"
TRACKER_PAGE = "https://security-tracker.debian.org/tracker/"
# The tracker builds this file on request and can take well over the default 10 s to start
# answering (seen in production, 2026-12-16); applies to the response wait and each read.
DEBIAN_TIMEOUT_S = SCHEDULED_TIMEOUT_S
MAX_DOWNLOAD_BYTES = 300 * 1024 * 1024  # the real file is ~99 MB decoded
READ_BYTES = 1 << 16
OWNED = frozenset({"Debian", "Raspberry Pi OS"})


class _Reader:
    """Incremental JSON reader over byte chunks. The buffer doubles when a value straddles it, so
    cost stays linear. Raises ValueError (incl. JSONDecodeError) on malformed or truncated input."""

    def __init__(self, chunks: Iterable[bytes]) -> None:
        self._dec = json.JSONDecoder()
        self._utf8 = codecs.getincrementaldecoder("utf-8")()
        self._src = iter(chunks)
        self._buf, self._pos, self._eof = "", 0, False

    def _fill(self) -> None:
        self._buf, self._pos, got = self._buf[self._pos :], 0, 0
        target = max(READ_BYTES, len(self._buf))
        while got < target and not self._eof:
            chunk = next(self._src, None)
            if chunk is None:
                self._buf += self._utf8.decode(b"", final=True)
                self._eof = True
            else:
                text = self._utf8.decode(chunk)
                self._buf, got = self._buf + text, got + len(text)

    def _skip(self) -> None:
        while True:
            while self._pos < len(self._buf) and self._buf[self._pos] in " \t\r\n,":
                self._pos += 1
            if self._pos < len(self._buf):
                return
            if self._eof:
                raise ValueError("truncated JSON")
            self._fill()

    def value(self) -> Any:
        self._skip()
        while True:
            try:
                val, self._pos = self._dec.raw_decode(self._buf, self._pos)
                return val
            except json.JSONDecodeError:
                if self._eof:
                    raise
                self._fill()

    def keys(self) -> Iterator[str]:
        """Enter a JSON object and yield each key; the caller must consume that key's value
        (via `value()` or by iterating a nested `keys()`) before asking for the next key."""
        self._skip()
        if self._buf[self._pos] != "{":
            raise ValueError("expected a JSON object")
        self._pos += 1
        while True:
            self._skip()
            if self._buf[self._pos] == "}":
                self._pos += 1
                return
            key = self.value()
            self._skip()
            if not isinstance(key, str) or self._buf[self._pos] != ":":
                raise ValueError("malformed JSON object")
            self._pos += 1
            yield key


def iter_packages(chunks: Iterable[bytes]) -> Iterator[tuple[str, Any]]:
    """(key, value) members of a top-level JSON object, one decoded member at a time."""
    r = _Reader(chunks)
    for key in r.keys():
        yield key, r.value()


def iter_cves(chunks: Iterable[bytes]) -> Iterator[tuple[str, str, Any]]:
    """(package, cve_id, entry) triples of the tracker file. Only one CVE entry is ever decoded at
    a time, which keeps the huge `linux` package (23k CVEs) off the memory budget."""
    r = _Reader(chunks)
    for package in r.keys():
        for cve_id in r.keys():
            yield package, cve_id, r.value()


def read_chunks(path: Path) -> Iterator[bytes]:
    with path.open("rb") as f:
        while chunk := f.read(READ_BYTES):
            yield chunk


def mirror_rows(path: Path) -> Iterator[dict[str, Any]]:
    """Every mirror row in a downloaded tracker file (ValueError if the shape is unexpected)."""
    try:
        for package, cve_id, info in iter_cves(read_chunks(path)):
            yield from cve_rows(package, cve_id, info)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"unexpected tracker structure ({type(exc).__name__})") from None


class DebianTrackerConnector(BulkConnector):
    source_id = "debian-tracker"
    allowed_hosts = frozenset({"security-tracker.debian.org"})

    def __init__(self, client: Any, store: DebianStore) -> None:
        super().__init__(client)
        self._store = store

    async def sync(self) -> int:
        with tempfile.NamedTemporaryFile(prefix="debian-", suffix=".json") as tmp:
            size = 0
            try:
                async with self.client.stream(URL) as resp:
                    require_ok(self.source_id, resp)
                    async for chunk in resp.aiter_bytes():  # httpx un-gzips as it streams
                        size += len(chunk)
                        if size > MAX_DOWNLOAD_BYTES:
                            raise UpstreamError(f"{self.source_id}: download too large")
                        tmp.write(chunk)
            except httpx.HTTPError as exc:
                raise UpstreamError(f"{self.source_id}: {type(exc).__name__}") from None
            tmp.flush()
            try:
                return await asyncio.to_thread(
                    self._store.load, lambda: mirror_rows(Path(tmp.name))
                )
            except (ValueError, OSError) as exc:
                raise UpstreamError(f"{self.source_id}: {exc}") from None


def _describe(row: dict[str, Any]) -> tuple[str, str]:
    """(finding status, human summary) for one mirror row."""
    fixed, urgency = row["fixed_version"], row["urgency"]
    if row["status"] == "resolved":
        if fixed in (None, "0"):  # "0": the package was never affected
            return "not_affected", "not affected"
        return "fixed", f"fixed in {fixed}"
    if row["status"] == "undetermined":
        return "under_investigation", "under investigation"
    note = f"; {row['note']}" if row["note"] else ""
    if urgency == "end-of-life":
        return "will_not_fix", f"will not be fixed (end of life){note}"
    return "affected", f"open (urgency: {urgency or 'unknown'}){note}"


def debian_findings(rows: list[dict[str, Any]], cve_id: str, retrieved_at: datetime) -> Record:
    url = TRACKER_PAGE + cve_id
    findings: list[Finding] = []
    for r in rows:
        status, summary = _describe(r)
        release = DEBIAN_RELEASES.get(r["release"], r["release"])
        fix = (
            (
                Remediation(
                    kind="package_fix", text=r["package"], fixed_version=r["fixed_version"], url=url
                ),
            )
            if status == "fixed"
            else ()
        )
        # Raspberry Pi OS follows its Debian base release (Design-v1 §6.4 mapping rule).
        for product in ("Debian", "Raspberry Pi OS"):
            findings.append(
                Finding(
                    product=product, release=release, status=status,
                    vendor_product=f"{r['package']}: {summary}", remediations=fix,
                )
            )  # fmt: skip
    return PlatformFindings(
        source_id=DebianCveConnector.source_id,
        source_url=url,
        retrieved_at=retrieved_at,
        cve_id=cve_id,
        family="debian",
        owned_products=OWNED,
        found=bool(rows),
        findings=tuple(findings),
    )


class DebianCveConnector(CveConnector):
    """Per-CVE view of the local mirror: no network, so it never spends an upstream budget."""

    source_id = "debian"
    allowed_hosts = frozenset({"security-tracker.debian.org"})

    def __init__(self, store: DebianStore) -> None:  # no HTTP client: reads local storage only
        self._store = store

    @classmethod
    def page_url(cls, cve_id: str) -> str:
        return TRACKER_PAGE + cve_id

    async def fetch(self, cve_id: str) -> Sequence[Record]:
        if normalise_cve_id(cve_id) != cve_id:
            raise ValueError("invalid CVE id")
        synced = await asyncio.to_thread(self._store.last_sync)
        if synced is None:
            raise UpstreamError("debian: tracker not synced yet")
        rows = await asyncio.to_thread(self._store.rows_for_cve, cve_id)
        return [debian_findings(rows, cve_id, synced)]
