"""SQLite engine (WAL), automatic migrations, reflected tables and online backup."""

import sqlite3
import warnings
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, MetaData, create_engine, event

DB_FILENAME = "secbrief.db"
_FTS_PREFIXES = ("cve_fts", "news_fts", "nvd_fts")


def database_path(data_dir: Path) -> Path:
    return data_dir / DB_FILENAME


def make_engine(data_dir: Path) -> Engine:
    data_dir.mkdir(parents=True, exist_ok=True)
    engine = create_engine(f"sqlite:///{database_path(data_dir)}")

    @event.listens_for(engine, "connect")
    def _pragmas(dbapi_conn: sqlite3.Connection, _record: object) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()

    return engine


def migrate(engine: Engine) -> None:
    """Apply all pending migrations. Safe to call on every start-up."""
    cfg = Config()
    cfg.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "head")


def open_db(data_dir: Path) -> Engine:
    engine = make_engine(data_dir)
    migrate(engine)
    return engine


def reflect_tables(engine: Engine) -> MetaData:
    """Table objects for query building, reflected from the migrated database."""
    md = MetaData()
    with warnings.catch_warnings():
        # Only tables and columns are used; the product index is on lower() expressions (0012).
        warnings.filterwarnings("ignore", message="Skipped unsupported reflection of expression")
        md.reflect(engine, resolve_fks=False)
    for name in [t for t in md.tables if t.startswith(_FTS_PREFIXES) or t == "alembic_version"]:
        md.remove(md.tables[name])
    return md


def backup(engine: Engine, dest: Path) -> None:
    """Consistent online backup using SQLite's backup API (safe while the app is running)."""
    raw = engine.raw_connection()
    try:
        target = sqlite3.connect(dest)
        try:
            raw.driver_connection.backup(target)  # type: ignore[union-attr]
        finally:
            target.close()
    finally:
        raw.close()
