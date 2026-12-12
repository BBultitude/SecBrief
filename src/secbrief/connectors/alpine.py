"""Alpine secdb: daily mirror of the per-branch security databases and the per-CVE view built on it.

P-01 (recorded 2026-12-12, no key): `https://secdb.alpinelinux.org/` lists branch directories
(`v3.20/`, ..., `edge/`); each has `main.json` and `community.json` (about 0.1 MB each):
`{distroversion, reponame, packages: [{pkg: {name, secfixes: {"<fixed version>": ["CVE-..."]}}}]}`.
A version of "0" means the CVE never affected that package. Only fixes are listed, so a CVE with no
row is not confirmed unaffected. `edge` (rolling, no lifecycle) is not mirrored.
"""

import asyncio
import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from secbrief.connectors.base import BulkConnector, CveConnector, Record
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.packages import join_names
from secbrief.connectors.records import Finding, PlatformFindings, Remediation
from secbrief.cve_id import normalise_cve_id
from secbrief.storage.alpine import MIN_ROWS, AlpineStore, secdb_rows

INDEX = "https://secdb.alpinelinux.org/"
TRACKER = "https://security.alpinelinux.org/vuln/"
MAX_FILE = 10 * 1024 * 1024
PRODUCT = "Alpine Linux"
REPOS = ("main", "community")
_BRANCH = re.compile(r'href="(v\d+\.\d+)/"')


class AlpineSecdbConnector(BulkConnector):
    source_id = "alpine-secdb"
    allowed_hosts = frozenset({"secdb.alpinelinux.org"})

    def __init__(self, client: Any, store: AlpineStore) -> None:
        super().__init__(client)
        self._store = store

    async def sync(self) -> int:
        status, body = await self.client.get_limited(INDEX, 1024 * 1024)
        if status != 200:
            raise UpstreamError(f"{self.source_id}: HTTP {status}")
        branches = sorted(set(_BRANCH.findall(body.decode("utf-8", "replace"))))
        if not branches:
            raise UpstreamError(f"{self.source_id}: no branches found in the index")
        files: list[tuple[str, str, list[dict[str, str]]]] = []
        failures: list[str] = []
        for branch in branches:
            for repo in REPOS:
                try:
                    status, raw = await self.client.get_limited(
                        f"{INDEX}{branch}/{repo}.json", MAX_FILE
                    )
                    if status == 404:  # not every branch has every repository
                        continue
                    if status != 200:
                        raise UpstreamError(f"HTTP {status}")
                    rows = secdb_rows(json.loads(raw), branch, repo)
                    files.append((branch, repo, rows))
                except UpstreamError as exc:
                    failures.append(f"{branch}/{repo}: {exc}")
                except (ValueError, KeyError, TypeError, AttributeError):
                    failures.append(f"{branch}/{repo}: unexpected format")
        if sum(len(r) for _, _, r in files) < MIN_ROWS:
            raise UpstreamError(f"{self.source_id}: too few rows; nothing was written")
        written = await asyncio.to_thread(self._store.replace, files)
        if failures:  # files that worked are stored; the rest keep their previous rows
            raise UpstreamError(f"{len(failures)} files failed: " + "; ".join(failures[:5]))
        return written


def alpine_findings(rows: list[dict[str, Any]], cve_id: str, retrieved_at: datetime) -> Record:
    url = TRACKER + cve_id
    groups: dict[tuple[str, str], set[str]] = {}
    for r in rows:
        groups.setdefault((r["branch"].lstrip("v"), r["fixed_version"]), set()).add(r["package"])
    findings: list[Finding] = []
    for (release, version), names in sorted(groups.items()):
        who = join_names(names)
        if version == "0":
            findings.append(
                Finding(
                    product=PRODUCT,
                    release=release,
                    status="not_affected",
                    vendor_product=f"{who}: not affected",
                    remediations=(),
                )  # fmt: skip
            )
        else:
            findings.append(
                Finding(
                    product=PRODUCT,
                    release=release,
                    status="fixed",
                    vendor_product=f"{who}: fixed in {version}",
                    remediations=(
                        Remediation(
                            kind="package_fix",
                            text=f"Alpine security fix ({who})",
                            fixed_version=version,
                            url=url,
                        ),
                    ),
                )  # fmt: skip
            )
    return PlatformFindings(
        source_id=AlpineCveConnector.source_id,
        source_url=url,
        retrieved_at=retrieved_at,
        cve_id=cve_id,
        family="alpine",
        owned_products=frozenset({PRODUCT}),
        found=bool(rows),
        findings=tuple(findings),
    )


class AlpineCveConnector(CveConnector):
    """Per-CVE view of the local mirror: no network, so it never spends an upstream budget."""

    source_id = "alpine"
    allowed_hosts = frozenset({"secdb.alpinelinux.org"})

    def __init__(self, store: AlpineStore) -> None:  # no HTTP client: reads local storage only
        self._store = store

    @classmethod
    def page_url(cls, cve_id: str) -> str:
        return TRACKER + cve_id

    async def fetch(self, cve_id: str) -> Sequence[Record]:
        if normalise_cve_id(cve_id) != cve_id:
            raise ValueError("invalid CVE id")
        synced = await asyncio.to_thread(self._store.last_sync)
        if synced is None:
            raise UpstreamError("alpine: security database not synced yet")
        rows = await asyncio.to_thread(self._store.rows_for_cve, cve_id)
        return [alpine_findings(rows, cve_id, synced or datetime.now(UTC))]
