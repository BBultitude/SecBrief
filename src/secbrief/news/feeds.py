"""Load and validate the news feed list (`feeds.yaml`, repo default replaceable from /data)."""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

FEEDS_FILE = "feeds.yaml"
DEFAULT_FEEDS = Path(__file__).resolve().parents[3] / "config" / FEEDS_FILE
REGIONS = ("AU", "Global")
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
_KEYS = {"id", "name", "url", "region", "category", "enabled"}


class FeedsError(ValueError):
    """The feeds file is invalid. Raised at load time so a bad file is never half-applied."""


@dataclass(frozen=True)
class Feed:
    id: str
    name: str
    url: str
    region: str
    category: str
    enabled: bool = True

    @property
    def host(self) -> str:
        return (urlsplit(self.url).hostname or "").lower()


def _text(entry: dict[str, Any], key: str, limit: int) -> str | None:
    v = entry.get(key)
    return v.strip() if isinstance(v, str) and 0 < len(v.strip()) <= limit else None


def load_feeds(path: Path | None) -> list[Feed]:
    """Validate and load a feeds file; every problem is reported together. A missing file is an
    empty list (the news ingester then simply has nothing to poll)."""
    if path is None or not path.exists():
        return []
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError, OSError) as exc:
        raise FeedsError(f"{path.name}: cannot read as YAML ({type(exc).__name__})") from None
    if doc is None:
        return []
    entries = doc.get("feeds") or [] if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise FeedsError(f"{path.name}: expected a top-level 'feeds' list")
    problems: list[str] = []
    feeds: list[Feed] = []
    seen: set[str] = set()
    for i, e in enumerate(entries, 1):
        where, before = f"{path.name} feed #{i}", len(problems)
        if not isinstance(e, dict):
            problems.append(f"{where}: must be a mapping")
            continue
        if extra := set(e) - _KEYS:
            problems.append(f"{where}: unknown key(s) {sorted(extra)}")
        fid, name = e.get("id"), _text(e, "name", 100)
        url, category = e.get("url"), _text(e, "category", 40)
        if not (isinstance(fid, str) and _ID.match(fid)):
            problems.append(f"{where}: 'id' must be lower-case letters, digits and hyphens")
        elif fid in seen:
            problems.append(f"{where}: duplicate id {fid!r}")
        else:
            seen.add(fid)
        if name is None:
            problems.append(f"{where}: 'name' is required (max 100 characters)")
        if category is None:
            problems.append(f"{where}: 'category' is required (max 40 characters)")
        parts = urlsplit(url) if isinstance(url, str) else None
        if not (parts and parts.scheme == "https" and parts.hostname and not parts.username):
            problems.append(f"{where}: 'url' must be an absolute https URL")
        if e.get("region") not in REGIONS:
            problems.append(f"{where}: 'region' must be one of {list(REGIONS)}")
        enabled = e.get("enabled", True)
        if not isinstance(enabled, bool):
            problems.append(f"{where}: 'enabled' must be true or false")
        if len(problems) == before:
            feeds.append(
                Feed(str(fid), str(name), str(url), str(e["region"]), str(category), bool(enabled))
            )
    if problems:
        raise FeedsError("; ".join(problems))
    return feeds


def feeds_path(data_dir: Path) -> Path | None:
    """A file in the data directory replaces the repo default when present."""
    custom = data_dir / FEEDS_FILE
    if custom.exists():
        return custom
    return DEFAULT_FEEDS if DEFAULT_FEEDS.exists() else None
