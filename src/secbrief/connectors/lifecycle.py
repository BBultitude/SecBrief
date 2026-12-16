"""OS lifecycle data: endoflife.date (daily) plus operator overrides (lifecycle-overrides.yaml)."""

import asyncio
import json
import logging
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from secbrief.connectors.base import BulkConnector, require_ok
from secbrief.connectors.client import UpstreamClient
from secbrief.connectors.errors import UpstreamError
from secbrief.services.platforms import SLUGS
from secbrief.storage.lifecycle import ENDOFLIFE, OVERRIDE, LifecycleStore, derive_is_eol

log = logging.getLogger("secbrief.lifecycle")
BASE = "https://endoflife.date/api/v1/products/"
OVERRIDES_FILE = "lifecycle-overrides.yaml"
# Repo-shipped default (config/ sits beside src/ in the repo and in the container image).
DEFAULT_OVERRIDES = Path(__file__).resolve().parents[3] / "config" / OVERRIDES_FILE
_ALLOWED_KEYS = {"product", "release", "support_end", "security_end", "source_url"}


class OverridesError(ValueError):
    """The overrides file is invalid. Raised at load time so a bad file is never half-applied."""


def _iso(value: Any) -> str | None:
    """An ISO date string, else None (booleans/missing mean 'no date')."""
    if isinstance(value, str):
        try:
            return date.fromisoformat(value).isoformat()
        except ValueError:
            return None
    return None


def _https_url(value: Any) -> str | None:
    """Upstream URLs are untrusted: only absolute https URLs with a host may become links."""
    if isinstance(value, str):
        parts = urlsplit(value)
        if parts.scheme == "https" and parts.hostname:
            return value
    return None


def parse_product(data: dict[str, Any], today: date | None = None) -> list[dict[str, Any]]:
    """endoflife.date v1 product document -> `lifecycle` rows."""
    result = data["result"]
    links = result.get("links") or {}
    # Prefer the vendor's own policy page, then the endoflife.date page; never an unsafe scheme.
    url = (
        _https_url(links.get("releasePolicy"))
        or _https_url(links.get("html"))
        or f"https://endoflife.date/{result['name']}"
    )
    rows = []
    for rel in result["releases"]:
        security_end = _iso(rel.get("eolFrom"))
        rows.append(
            {
                "product": result["name"],
                "release": str(rel["name"]),
                "support_end": _iso(rel.get("eoasFrom")),
                "security_end": security_end,
                "extended_end": _iso(rel.get("eoesFrom")),  # P-09: Ubuntu ESM, SLES LTSS, ...
                "is_eol": int(derive_is_eol(security_end, bool(rel.get("isEol")), today)),
                "source_url": url,
                "origin": ENDOFLIFE,
            }
        )
    return rows


def load_overrides(path: Path | None, today: date | None = None) -> list[dict[str, Any]]:
    """Validate and load an overrides file. Every entry needs product, release and an https
    vendor `source_url`; anything else raises OverridesError (all problems listed together)."""
    if path is None or not path.exists():
        return []
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (yaml.YAMLError, UnicodeDecodeError, OSError) as exc:
        raise OverridesError(
            f"{path.name}: cannot be read as YAML ({type(exc).__name__})"
        ) from None
    entries = doc.get("overrides", []) if isinstance(doc, dict) else None
    if entries is None:
        entries = []
    if not isinstance(doc, dict) or not isinstance(entries, list):
        raise OverridesError(f"{path.name}: expected a top-level 'overrides' list")
    problems: list[str] = []
    rows: list[dict[str, Any]] = []
    for i, e in enumerate(entries, 1):
        where = f"{path.name} entry {i}"
        before = len(problems)
        if not isinstance(e, dict):
            problems.append(f"{where}: must be a mapping")
            continue
        for key in sorted(set(e) - _ALLOWED_KEYS, key=str):
            problems.append(f"{where}: unknown key '{key}'")
        for key in ("product", "release"):
            if not isinstance(e.get(key), str) or not e[key].strip():
                problems.append(f"{where}: '{key}' is required and must be a quoted string")
        url = e.get("source_url")
        if _https_url(url) is None:
            problems.append(
                f"{where}: 'source_url' (the vendor's https lifecycle page) is required"
            )
        dates: dict[str, str | None] = {}
        for key in ("support_end", "security_end"):
            raw = e.get(key)
            raw = raw.isoformat() if isinstance(raw, date) else raw
            if raw is not None and _iso(raw) is None:
                problems.append(f"{where}: '{key}' must be a date like 2027-06-30")
            dates[key] = _iso(raw)
        if len(problems) == before:
            rows.append(
                {
                    "product": e["product"].strip(),
                    "release": e["release"].strip(),
                    **dates,
                    "is_eol": int(derive_is_eol(dates["security_end"], False, today)),
                    "source_url": url,
                    "origin": OVERRIDE,
                }
            )
    if problems:
        raise OverridesError("; ".join(problems))
    return rows


def overrides_path(data_dir: Path) -> Path | None:
    """A file in the data directory replaces the repo default when present."""
    custom = data_dir / OVERRIDES_FILE
    if custom.exists():
        return custom
    return DEFAULT_OVERRIDES if DEFAULT_OVERRIDES.exists() else None


class LifecycleConnector(BulkConnector):
    source_id = "endoflife.date"
    allowed_hosts = frozenset({"endoflife.date"})

    def __init__(
        self,
        client: UpstreamClient,
        store: LifecycleStore,
        data_dir: Path,
        slugs: frozenset[str] = SLUGS,
    ) -> None:
        super().__init__(client)
        self._store = store
        self._data_dir = data_dir
        self._slugs = slugs

    async def sync(self) -> int:
        overrides = load_overrides(overrides_path(self._data_dir))  # fail fast, before any network
        rows: list[dict[str, Any]] = []
        synced: set[str] = set()
        failures: list[str] = []
        for slug in sorted(self._slugs):
            try:
                resp = await self.client.get(BASE + slug)
                require_ok(self.source_id, resp)
                rows += parse_product(resp.json())
                synced.add(slug)
            except UpstreamError as exc:
                failures.append(f"{slug}: {exc}")
            except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
                failures.append(f"{slug}: unexpected response format")

        def store() -> int:
            self._store.upsert(rows)
            self._store.prune(ENDOFLIFE, synced, {(r["product"], r["release"]) for r in rows})
            self._store.upsert(overrides, only_over=OVERRIDE)  # fills gaps; endoflife.date wins
            self._store.prune_overrides({(r["product"], r["release"]) for r in overrides})
            self._store.link_platforms()
            return len(rows) + len(overrides)

        changed = await asyncio.to_thread(store)
        if failures:  # data from the products that worked is kept; the failure is still reported
            raise UpstreamError(
                f"{len(failures)} of {len(self._slugs)} products failed: " + "; ".join(failures)
            )
        return changed
