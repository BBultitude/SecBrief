import sqlite3
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import IntegrityError

from secbrief.storage.db import backup, database_path, migrate, open_db, reflect_tables
from secbrief.storage.timeutil import to_utc_iso, utcnow_iso

TS = "2026-01-02T03:04:05Z"
TABLES = {
    "cve", "cve_metric", "cve_reference", "platform", "affected_platform", "remediation",
    "lifecycle", "kev", "epss_latest", "epss_snapshot", "news_source", "news_item",
    "news_group", "news_item_cve", "sync_run", "cve_source", "cve_cwe", "cve_advisory",
    "affected_vendor_product", "debian_tracker", "alpine_secfixes", "amazon_alas",
    "nvd_cve", "nvd_sync_state", "cve_cna_affected",
}  # fmt: skip


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


def add_cve(conn, cve_id: str = "CVE-2024-0001", desc: str = "heap overflow") -> None:  # type: ignore[no-untyped-def]
    conn.execute(
        text(
            "INSERT INTO cve(cve_id, description, state, cached_at) VALUES (:i, :d, 'published', :t)"
        ),
        {"i": cve_id, "d": desc, "t": TS},
    )


def add_source(conn) -> None:  # type: ignore[no-untyped-def]
    conn.execute(
        text("INSERT INTO news_source(source_id, name, feed_url, region, category) "
             "VALUES ('s1', 'S', 'https://x', 'AU', 'News')")
    )  # fmt: skip


def add_news(conn, guid: str | None, url: str, title: str = "t", desc: str = "d") -> None:  # type: ignore[no-untyped-def]
    conn.execute(
        text("INSERT INTO news_item(source_id, guid, canonical_url, title, description, "
             "published_at, first_seen_at, content_hash) "
             "VALUES ('s1', :g, :u, :t, :d, :ts, :ts, 'h')"),
        {"g": guid, "u": url, "t": title, "d": desc, "ts": TS},
    )  # fmt: skip


def test_database_created_in_wal_mode(engine: Engine, tmp_path: Path) -> None:
    assert database_path(tmp_path).exists()
    with engine.connect() as c:
        assert c.execute(text("PRAGMA journal_mode")).scalar() == "wal"


def test_all_entities_and_indexes_exist(engine: Engine) -> None:
    insp = inspect(engine)
    assert TABLES <= set(insp.get_table_names())
    assert {"cve_fts", "news_fts"} <= set(insp.get_table_names())
    idx = {i["name"] for t in TABLES for i in insp.get_indexes(t)}
    assert {
        "ix_news_item_published_at", "ix_remediation_cve_id",
        "ix_affected_platform_cve_id", "ix_kev_date_added",
    } <= idx  # fmt: skip
    uniques = {tuple(u["column_names"]) for u in insp.get_unique_constraints("news_item")}
    assert uniques == {("source_id", "guid"), ("source_id", "canonical_url")}
    assert insp.get_pk_constraint("epss_snapshot")["constrained_columns"] == [
        "cve_id",
        "score_date",
    ]


def test_news_uniqueness_enforced(engine: Engine) -> None:
    with engine.begin() as c:
        add_source(c)
        add_news(c, "g1", "https://a/1")
    with pytest.raises(IntegrityError), engine.begin() as c:
        add_news(c, "g1", "https://a/2")
    with pytest.raises(IntegrityError), engine.begin() as c:
        add_news(c, "g2", "https://a/1")


def test_foreign_keys_enforced(engine: Engine) -> None:
    with pytest.raises(IntegrityError), engine.begin() as c:
        c.execute(
            text("INSERT INTO cve_metric(cve_id, source, version) VALUES ('CVE-1-1', 'nvd', '3.1')")
        )


def test_cve_fts_tracks_insert_update_delete_and_products(engine: Engine) -> None:
    def hits(q: str) -> list[str]:
        with engine.connect() as c:
            return [
                r[0]
                for r in c.execute(
                    text("SELECT cve_id FROM cve_fts WHERE cve_fts MATCH :q"), {"q": q}
                )
            ]

    with engine.begin() as c:
        add_cve(c)
        add_cve(c, "CVE-2024-00012", "other")
    assert hits("overflow") == ["CVE-2024-0001"]
    assert hits('cve_id:"CVE-2024-0001"') == ["CVE-2024-0001"]

    with engine.begin() as c:
        c.execute(text("UPDATE cve SET description='use after free' WHERE cve_id='CVE-2024-0001'"))
    assert hits("overflow") == []
    assert hits("free") == ["CVE-2024-0001"]

    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO platform(platform_id, family, product, release) VALUES (1, 'debian', 'Debian', 'bookworm')"
            )
        )
        c.execute(text("INSERT INTO affected_platform VALUES ('CVE-2024-0001', 1, 'affected')"))
    assert hits("bookworm") == ["CVE-2024-0001"]
    with engine.begin() as c:
        c.execute(text("UPDATE platform SET release='trixie' WHERE platform_id=1"))
    assert hits("bookworm") == []

    with engine.begin() as c:
        c.execute(text("DELETE FROM affected_platform"))
    assert hits("trixie") == []
    assert hits("free") == ["CVE-2024-0001"]  # description survives product removal

    with engine.begin() as c:
        c.execute(text("INSERT INTO affected_platform VALUES ('CVE-2024-0001', 1, 'affected')"))
        c.execute(
            text("DELETE FROM cve WHERE cve_id='CVE-2024-0001'")
        )  # cascades to affected_platform
    assert hits("free") == []
    assert hits("trixie") == []
    assert hits("other") == [
        "CVE-2024-00012"
    ]  # exact-ID delete didn't touch the prefix-sharing CVE


def test_news_fts_tracks_insert_update_delete(engine: Engine) -> None:
    def hits(q: str) -> int:
        with engine.connect() as c:
            return len(
                c.execute(
                    text("SELECT rowid FROM news_fts WHERE news_fts MATCH :q"), {"q": q}
                ).all()
            )

    with engine.begin() as c:
        add_source(c)
        add_news(c, "g", "https://a/1", title="Ransomware campaign", desc="hits hospitals")
    assert hits("ransomware") == 1
    with engine.begin() as c:
        c.execute(text("UPDATE news_item SET title='Phishing wave'"))
    assert hits("ransomware") == 0
    assert hits("phishing") == 1
    with engine.begin() as c:
        c.execute(text("DELETE FROM news_item"))
    assert hits("phishing") == 0


def test_migrate_is_idempotent(engine: Engine) -> None:
    migrate(engine)
    migrate(engine)
    with engine.connect() as c:
        assert c.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0012"


def test_reopen_existing_database(tmp_path: Path) -> None:
    e1 = open_db(tmp_path)
    with e1.begin() as c:
        add_cve(c)
    e1.dispose()
    e2 = open_db(tmp_path)
    with e2.connect() as c:
        assert c.execute(text("SELECT count(*) FROM cve")).scalar() == 1
    e2.dispose()


def test_non_utc_timestamps_rejected(engine: Engine) -> None:
    for bad in ("2026-01-02T03:04:05+10:00", "2026-01-02 03:04:05", "2026-01-02T03:04:05"):
        with pytest.raises(IntegrityError), engine.begin() as c:
            c.execute(
                text(
                    "INSERT INTO cve(cve_id, state, cached_at) VALUES ('CVE-1-1', 'published', :t)"
                ),
                {"t": bad},
            )


def test_timeutil_requires_aware_and_converts_to_utc() -> None:
    with pytest.raises(ValueError):
        to_utc_iso(datetime(2026, 1, 1))  # noqa: DTZ001
    aest = timezone(timedelta(hours=10))
    assert to_utc_iso(datetime(2026, 1, 1, 10, 0, 0, tzinfo=aest)) == "2026-01-01T00:00:00Z"
    assert utcnow_iso().endswith("Z")
    with sqlite3.connect(":memory:") as db:
        assert db.execute("SELECT ? GLOB '????-??-??T??:??:??Z'", (utcnow_iso(),)).fetchone()[0]


def test_reflect_tables_excludes_fts_and_version(engine: Engine) -> None:
    assert set(reflect_tables(engine).tables) == TABLES


def test_backup_is_a_consistent_copy(engine: Engine, tmp_path: Path) -> None:
    with engine.begin() as c:
        add_cve(c)
    dest = tmp_path / "backup.db"
    backup(engine, dest)
    copy = sqlite3.connect(dest)
    try:
        assert copy.execute("SELECT cve_id FROM cve").fetchall() == [("CVE-2024-0001",)]
        assert copy.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    finally:
        copy.close()


def test_cve_source_and_cwe_constraints_and_cascade(engine: Engine) -> None:
    with engine.begin() as c:
        add_cve(c)
        c.execute(
            text(
                "INSERT INTO cve_source(cve_id, source_id, source_url, retrieved_at, status, error) VALUES ('CVE-2024-0001','nvd','https://x',:t,'ok',NULL)"
            ),
            {"t": TS},
        )
        c.execute(
            text(
                "INSERT INTO cve_source(cve_id, source_id, source_url, retrieved_at, status, error) VALUES ('CVE-2024-0001','msrc','https://y',NULL,'error','boom')"
            )
        )
        c.execute(text("INSERT INTO cve_cwe VALUES ('CVE-2024-0001','CWE-79','nvd')"))
    for bad in (
        "INSERT INTO cve_source(cve_id, source_id, source_url, retrieved_at, status, error) VALUES ('CVE-2024-0001','nvd','https://x',NULL,'ok',NULL)",  # duplicate PK
        "INSERT INTO cve_source(cve_id, source_id, source_url, retrieved_at, status, error) VALUES ('CVE-2024-0001','z','https://x','2026-01-01','ok',NULL)",  # not UTC
        "INSERT INTO cve_source(cve_id, source_id, source_url, retrieved_at, status, error) VALUES ('CVE-2024-0001','z','https://x',NULL,'meh',NULL)",  # bad status
        "INSERT INTO cve_cwe VALUES ('CVE-2024-0001','CWE-79','nvd')",  # duplicate
        "INSERT INTO cve_cwe VALUES ('CVE-2024-0001','CWE-1','other')",  # bad source
        "INSERT INTO cve_source(cve_id, source_id, source_url, retrieved_at, status, error) VALUES ('CVE-9','a','u',NULL,'ok',NULL)",  # no parent cve
    ):
        with pytest.raises(IntegrityError), engine.begin() as c:
            c.execute(text(bad))
    with engine.begin() as c:
        c.execute(text("DELETE FROM cve"))
    with engine.connect() as c:
        assert (
            c.execute(
                text("SELECT (SELECT count(*) FROM cve_source) + (SELECT count(*) FROM cve_cwe)")
            ).scalar()
            == 0
        )


def test_migration_0011_adds_and_removes_the_kev_name_column(
    engine: Engine, tmp_path: Path
) -> None:
    def columns() -> set[str]:
        return {c["name"] for c in inspect(engine).get_columns("kev")}

    cfg = Config()
    cfg.set_main_option(
        "script_location", str(Path(__file__).parents[1] / "src/secbrief/storage/migrations")
    )
    assert "name" in columns()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO kev(cve_id, date_added, name) VALUES ('CVE-2026-0001','2026-12-01','n')"
            )
        )
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0010")
    assert "name" not in columns()
    with engine.connect() as c:
        assert c.execute(text("SELECT cve_id FROM kev")).scalar() == "CVE-2026-0001"  # rows kept
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0011")
    assert "name" in columns()


def test_migration_0012_adds_the_cna_table_and_columns_and_down_removes_them(
    engine: Engine,
) -> None:
    def cols(table: str) -> set[str]:
        return {c["name"] for c in inspect(engine).get_columns(table)}

    cfg = Config()
    cfg.set_main_option(
        "script_location", str(Path(__file__).parents[1] / "src/secbrief/storage/migrations")
    )
    assert "cve_cna_affected" in inspect(engine).get_table_names()
    assert "cna_affected_truncated" in cols("cve") and "extended_end" in cols("lifecycle")
    with engine.connect() as c:  # the inspector does not list expression indexes
        idx = set(c.execute(text("SELECT name FROM sqlite_master WHERE type='index'")).scalars())
    assert {"ix_cna_affected_cve", "ix_cna_affected_product"} <= idx
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO cve(cve_id,state,cached_at) VALUES ('CVE-2026-1','published',:t)"),
            {"t": TS},
        )
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0011")
    assert "cve_cna_affected" not in inspect(engine).get_table_names()
    assert "cna_affected_truncated" not in cols("cve") and "extended_end" not in cols("lifecycle")
    with engine.connect() as c:
        assert c.execute(text("SELECT cve_id FROM cve")).scalar() == "CVE-2026-1"  # rows kept
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0012")
    assert "cve_cna_affected" in inspect(engine).get_table_names()
