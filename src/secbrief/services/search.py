"""Full-text search over cached CVEs (Design-v1 FR-06). News search lives in NewsStore."""

from typing import Any

from sqlalchemy import Engine, text

from secbrief.aliases import Aliases, expand_query
from secbrief.cve_id import normalise_cve_id
from secbrief.news.text import fts_match

MAX_QUERY = 200  # Design-v1 §9
CVE_LIMIT = 25


def search_cves(
    engine: Engine, q: str, limit: int = CVE_LIMIT, aliases: Aliases | None = None
) -> tuple[int, list[dict[str, Any]]]:
    """(total matches, best `limit` matches) among cached CVEs by id, description or product.

    Free text is turned into quoted FTS tokens (`fts_match`, with alias alternatives) passed as a
    bound parameter, so no operator can reach the query. A cached CVE id always comes first."""
    exact_id = normalise_cve_id(q.strip())
    match = fts_match(expand_query(q, aliases).alternatives)
    with engine.connect() as c:
        exact = (
            c.execute(
                text(
                    "SELECT cve_id, description, published_at, state, cna "
                    "FROM cve WHERE cve_id = :i"
                ),
                {"i": exact_id},
            )
            .mappings()
            .first()
            if exact_id
            else None
        )
        total, rows = 0, []
        if match is not None:
            total = (
                c.execute(
                    text("SELECT count(*) FROM cve_fts WHERE cve_fts MATCH :m"), {"m": match}
                ).scalar()
                or 0
            )
            rows = [
                dict(r)
                for r in c.execute(
                    text(
                        "SELECT c.cve_id, c.description, c.published_at, c.state, c.cna "
                        "FROM cve_fts JOIN cve c ON c.cve_id = cve_fts.cve_id "
                        "WHERE cve_fts MATCH :m ORDER BY cve_fts.rank LIMIT :n"
                    ),
                    {"m": match, "n": limit},
                ).mappings()
            ]
    if exact is not None and all(r["cve_id"] != exact["cve_id"] for r in rows):
        rows, total = [dict(exact), *rows[: limit - 1]], total + 1
    elif exact is not None:  # already matched: show it first
        rows.sort(key=lambda r: r["cve_id"] != exact["cve_id"])
    return int(total), rows
