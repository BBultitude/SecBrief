"""Environment configuration (Design-v1 §13.2). Invalid values fail fast at start-up."""

import logging
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

Network = IPv4Network | IPv6Network


def _int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer") from None
    if value < 1:
        raise ValueError(f"{name} must be >= 1")
    return value


def _hours(env: Mapping[str, str], name: str, default: int) -> int:
    value = _int(env, name, default)
    if not 2 <= value <= 24:  # NVD asks for updates no more than once every two hours (DC4-10)
        raise ValueError(f"{name} must be between 2 and 24")
    return value


def _float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{name} must be a number") from None
    if not 0 < value <= 1:
        raise ValueError(f"{name} must be > 0 and <= 1")
    return value


# Settings of the retired live NVD keyword search (Design-v3 §7.9): still accepted, but ignored.
RETIRED_SETTINGS = ("SECBRIEF_KEYWORD_CACHE_TTL_HOURS", "SECBRIEF_KEYWORD_QUERIES_PER_HOUR")


def retired_in_use(env: Mapping[str, str]) -> list[str]:
    """The retired settings that are set (and so ignored), for one start-up warning each."""
    return [name for name in RETIRED_SETTINGS if env.get(name, "").strip()]


@dataclass(frozen=True)
class Settings:
    data_dir: Path = Path("/data")
    rate_limit_per_min: int = 60
    lookup_miss_limit_per_min: int = 10
    client_ip_header: str = ""
    trusted_proxies: tuple[Network, ...] = ()
    log_level: str = "INFO"
    cve_cache_ttl_hours: int = 24
    display_tz: str = "UTC"
    kev_window_days: int = 30
    epss_mover_threshold: float = 0.1
    news_retention_days: int = 360
    news_poll_minutes: int = 30
    news_group_similarity: float = 0.6
    nvd_sync_hours: int = 6
    public_url: str = ""  # own origin, e.g. https://security.example.com; empty = not indexed
    nvd_api_key: str = field(default="", repr=False)  # secret: never logged or rendered

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env
        level = env.get("SECBRIEF_LOG_LEVEL", "INFO").strip().upper() or "INFO"
        if level not in logging.getLevelNamesMapping() or level == "NOTSET":
            raise ValueError("SECBRIEF_LOG_LEVEL must be a standard logging level")
        proxies: list[Network] = []
        for item in env.get("SECBRIEF_TRUSTED_PROXIES", "").split(","):
            if item.strip():
                try:
                    proxies.append(ip_network(item.strip(), strict=False))
                except ValueError:
                    raise ValueError("SECBRIEF_TRUSTED_PROXIES must list IPs or CIDRs") from None
        tz = env.get("SECBRIEF_DISPLAY_TZ", "UTC").strip() or "UTC"
        try:
            ZoneInfo(tz)
        except (ZoneInfoNotFoundError, ValueError):
            raise ValueError("SECBRIEF_DISPLAY_TZ must be an IANA time zone name") from None
        public_url = env.get("SECBRIEF_PUBLIC_URL", "").strip().rstrip("/")
        if public_url and not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d{1,5})?", public_url):
            raise ValueError(
                "SECBRIEF_PUBLIC_URL must be a site address with no path, for example https://security.example.com"
            )
        return cls(
            data_dir=Path(env.get("SECBRIEF_DATA_DIR", "/data") or "/data"),
            rate_limit_per_min=_int(env, "SECBRIEF_RATE_LIMIT_PER_MIN", 60),
            lookup_miss_limit_per_min=_int(env, "SECBRIEF_LOOKUP_MISS_LIMIT_PER_MIN", 10),
            client_ip_header=env.get("SECBRIEF_CLIENT_IP_HEADER", "").strip(),
            trusted_proxies=tuple(proxies),
            log_level=level,
            cve_cache_ttl_hours=_int(env, "SECBRIEF_CVE_CACHE_TTL_HOURS", 24),
            display_tz=tz,
            kev_window_days=_int(env, "SECBRIEF_KEV_WINDOW_DAYS", 30),
            epss_mover_threshold=_float(env, "SECBRIEF_EPSS_MOVER_THRESHOLD", 0.1),
            news_retention_days=_int(env, "SECBRIEF_NEWS_RETENTION_DAYS", 360),
            news_poll_minutes=_int(env, "SECBRIEF_NEWS_POLL_MINUTES", 30),
            news_group_similarity=_float(env, "SECBRIEF_NEWS_GROUP_SIMILARITY", 0.6),
            nvd_sync_hours=_hours(env, "SECBRIEF_NVD_SYNC_HOURS", 6),
            public_url=public_url,
            nvd_api_key=env.get("SECBRIEF_NVD_API_KEY", "").strip(),
        )
