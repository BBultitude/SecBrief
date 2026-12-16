"""Keyword eligibility (Design-v2 §7.10) and the 0008 migration. The live NVD keyword path was
retired by TASK-041; the search itself is tested in test_nvd_search.py."""

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text

from secbrief.keyword import check_keyword
from secbrief.storage.db import open_db

# --- eligibility ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Meraki", "meraki"),
        ("  Apache   HTTP  Server ", "apache http server"),
        ("openssl-3.0_x", "openssl-3.0_x"),
        ("ab", "ab"),
        ("a" * 64, "a" * 64),
    ],
)
def test_eligible_keywords_are_normalised(raw: str, expected: str) -> None:
    assert check_keyword(raw) == (expected, None)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        " ",
        "a",
        "a" * 65,
        "one two three four five",
        "CVE-2021-44228",
        "cve-2021-44228 ",
        "foo&resultsPerPage=2000",
        "foo=bar",
        "a/b",
        'quote"',
        "tab\x00nul",
        "naïve",
        "日本語",
        "foo;bar",
        "<script>",
    ],
)
def test_ineligible_keywords_are_rejected_with_a_reason(raw: str) -> None:
    kw, reason = check_keyword(raw)
    assert kw is None and reason


# --- migration ---------------------------------------------------------------------------------


def test_migration_0008_down_drops_only_the_keyword_tables(tmp_path: Path) -> None:
    engine = open_db(tmp_path)
    try:
        cfg = Config()
        cfg.set_main_option(
            "script_location", str(Path(__file__).parents[1] / "src/secbrief/storage/migrations")
        )
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            command.downgrade(cfg, "0008")  # step down from head (0009 has its own test)
        before = set(inspect(engine).get_table_names())
        assert {"keyword_query", "keyword_hit"} <= before
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            command.downgrade(cfg, "0007")
        after = set(inspect(engine).get_table_names())
        assert before - after == {"keyword_query", "keyword_hit"}
        assert after - before == set()
    finally:
        engine.dispose()


def test_migration_0010_drops_the_keyword_cache_and_down_recreates_it_empty(tmp_path: Path) -> None:
    engine = open_db(tmp_path)
    try:
        assert not {"keyword_query", "keyword_hit"} & set(inspect(engine).get_table_names())
        cfg = Config()
        cfg.set_main_option(
            "script_location", str(Path(__file__).parents[1] / "src/secbrief/storage/migrations")
        )
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            command.downgrade(cfg, "0009")
        assert {"keyword_query", "keyword_hit"} <= set(inspect(engine).get_table_names())
        with engine.connect() as c:
            assert c.execute(text("SELECT count(*) FROM keyword_query")).scalar() == 0
            assert c.execute(text("SELECT count(*) FROM keyword_hit")).scalar() == 0
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "0010")
        assert not {"keyword_query", "keyword_hit"} & set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
