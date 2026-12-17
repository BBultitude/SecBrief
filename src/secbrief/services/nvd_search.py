"""Search over the local NVD copy (Design-v3 §7.9, §7.14, N3-02).

Reads `nvd_cve` and `nvd_fts` only: no call leaves the process. `index_status` is the one place
that decides never / building / ok / failing / stale, so `/sources`, `/search` and the JSON
responses always agree."""

from collections.abc import Collection
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Engine, bindparam, text

from secbrief.aliases import Aliases, expand_query
from secbrief.news.text import fts_match
from secbrief.storage.nvd_mirror import NvdMirrorStore, NvdState
from secbrief.storage.timeutil import to_utc_iso

NVD_STALE_AFTER = timedelta(hours=24)  # four missed runs at the default interval (Design-v3 §7.14)
PAGE_LIMIT = 100  # rows on /search (the newest)
API_LIMIT = 200  # ids and rows in the keyword API (the newest)


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def index_status(st: NvdState, now: datetime) -> str:
    """never / building / ok / failing / stale (Design-v3 §7.14)."""
    last_success = _dt(st.last_success_at)
    if st.last_attempt_at is None:
        return "never"
    if st.mode == "backfill":
        return "failing" if st.last_error else "building"
    if last_success is None or now - last_success > NVD_STALE_AFTER:
        return "stale"
    return "failing" if st.last_error else "ok"


def index_info(engine: Engine, now: datetime) -> dict[str, Any]:
    """The `index` object shared by search, keyword and summary responses (Design-v3 §13.2)."""
    st = NvdMirrorStore(engine).state()
    status = index_status(st, now)
    last = _dt(st.last_success_at)
    return {
        "state": status,
        "records_held": st.records_held,
        "total_results": st.total_results,
        "last_success_at": to_utc_iso(last) if last else None,
        "stale": status == "stale",
    }


def api_status(index: dict[str, Any]) -> str:
    """`status` of /api/v1/keyword: ok | building | stale."""
    if index["state"] in ("never", "building"):
        return "building"
    return "stale" if index["stale"] else "ok"


def search_nvd(
    engine: Engine,
    keyword: str,
    *,
    limit: int = PAGE_LIMIT,
    exclude: Collection[str] = (),
    aliases: Aliases | None = None,
) -> tuple[int, list[dict[str, Any]]]:
    """(total matches, newest `limit` matches) for an eligible keyword, rejected CVEs excluded
    (they are never in the index). `exclude` holds ids already shown elsewhere on the page.

    Each word becomes a quoted FTS token (`fts_match`) passed as a bound parameter, so no operator
    can reach the query; words are ANDed and alias alternatives ORed."""
    match = fts_match(expand_query(keyword, aliases).alternatives)
    if match is None:
        return 0, []
    skip = sorted(set(exclude))
    with engine.connect() as c:
        total = (
            c.execute(
                text("SELECT count(*) FROM nvd_fts WHERE nvd_fts MATCH :m"), {"m": match}
            ).scalar()
            or 0
        )
        if skip:  # only the excluded ids that are matches reduce the total
            total -= (
                c.execute(
                    text(
                        "SELECT count(*) FROM nvd_fts JOIN nvd_cve c ON c.rowid = nvd_fts.rowid "
                        "WHERE nvd_fts MATCH :m AND c.cve_id IN :skip"
                    ).bindparams(bindparam("skip", expanding=True)),
                    {"m": match, "skip": skip},
                ).scalar()
                or 0
            )
        sql = (
            "SELECT c.cve_id, c.description, c.published_at, c.cvss_severity, c.cvss_score, "
            "EXISTS (SELECT 1 FROM kev WHERE kev.cve_id = c.cve_id) AS in_kev "
            "FROM nvd_fts JOIN nvd_cve c ON c.rowid = nvd_fts.rowid WHERE nvd_fts MATCH :m "
        )
        params: dict[str, Any] = {"m": match, "n": limit}
        stmt = text(
            sql
            + ("AND c.cve_id NOT IN :skip " if skip else "")
            + "ORDER BY c.published_at DESC, c.cve_id DESC LIMIT :n"
        )  # noqa: E501  # nosec B608
        if skip:
            stmt = stmt.bindparams(bindparam("skip", expanding=True))
            params["skip"] = skip
        rows = [dict(r) for r in c.execute(stmt, params).mappings()]
    return int(total), rows


def nvd_by_id(engine: Engine, cve_id: str) -> dict[str, Any] | None:
    """One mirror row by exact id (rejected CVEs are not searchable), for a query that is an id."""
    with engine.connect() as c:
        row = (
            c.execute(
                text(
                    "SELECT cve_id, description, published_at, cvss_severity, cvss_score "
                    "FROM nvd_cve WHERE cve_id = :id AND is_rejected = 0"
                ),
                {"id": cve_id},
            )
            .mappings()
            .first()
        )
    return dict(row) if row else None


def keyword_ids(
    engine: Engine, keywords: list[str], aliases: Aliases | None = None
) -> dict[str, list[str]]:
    """keyword -> the newest `API_LIMIT` matching CVE ids, for the watchlist summary."""
    return {
        kw: [r["cve_id"] for r in search_nvd(engine, kw, limit=API_LIMIT, aliases=aliases)[1]]
        for kw in keywords
    }
