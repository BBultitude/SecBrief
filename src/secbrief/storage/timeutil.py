"""UTC timestamp helpers. All stored timestamps are `YYYY-MM-DDTHH:MM:SSZ` (Design-v1 §8)."""

from datetime import UTC, datetime


def to_utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        raise ValueError("naive datetime: timestamps must be timezone-aware")
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def utcnow_iso() -> str:
    return to_utc_iso(datetime.now(UTC))
