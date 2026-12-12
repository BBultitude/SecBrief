"""Initial schema (Design-v1 §8), FTS5 indexes and sync triggers.

Revision ID: 0001
"""

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

_TS = "GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'"


def _ts(col: str, nullable: bool = True) -> str:
    """Column CHECK: value must be a UTC timestamp."""
    null = f"{col} IS NULL OR " if nullable else ""
    return f"CHECK ({null}{col} {_TS})"


_CVE_RESYNC = [
    "DELETE FROM cve_fts WHERE cve_fts MATCH 'cve_id:\"' || {X} || '\"'",
    "INSERT INTO cve_fts(cve_id, description, products) "
    "SELECT c.cve_id, coalesce(c.description, ''), "
    "coalesce((SELECT group_concat(p.product || ' ' || p.release, ' ') "
    "FROM affected_platform ap JOIN platform p ON p.platform_id = ap.platform_id "
    "WHERE ap.cve_id = c.cve_id), '') "
    "FROM cve c WHERE c.cve_id = {X}",
]


def _trigger(name: str, event: str, table: str, x: str, where: str = "") -> str:
    body = "; ".join(s.replace("{X}", x) for s in _CVE_RESYNC)
    return f"CREATE TRIGGER {name} AFTER {event} ON {table} {where} BEGIN {body}; END"


def upgrade() -> None:
    ddl = [
        f"""CREATE TABLE cve (
            cve_id TEXT PRIMARY KEY,
            description TEXT,
            cna TEXT,
            published_at TEXT {_ts("published_at")},
            last_modified_at TEXT {_ts("last_modified_at")},
            state TEXT NOT NULL CHECK (state IN ('published', 'rejected')),
            cached_at TEXT NOT NULL {_ts("cached_at", False)}
        )""",
        """CREATE TABLE cve_metric (
            metric_id INTEGER PRIMARY KEY,
            cve_id TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
            source TEXT NOT NULL CHECK (source IN ('cna', 'nvd')),
            version TEXT NOT NULL,
            base_score REAL,
            severity TEXT,
            vector TEXT
        )""",
        """CREATE TABLE cve_reference (
            reference_id INTEGER PRIMARY KEY,
            cve_id TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
            url TEXT NOT NULL,
            tags TEXT,
            source TEXT NOT NULL
        )""",
        """CREATE TABLE lifecycle (
            lifecycle_id INTEGER PRIMARY KEY,
            product TEXT NOT NULL,
            release TEXT NOT NULL,
            support_end TEXT,
            security_end TEXT,
            is_eol INTEGER NOT NULL DEFAULT 0 CHECK (is_eol IN (0, 1)),
            source_url TEXT NOT NULL,
            origin TEXT NOT NULL CHECK (origin IN ('endoflife.date', 'override')),
            UNIQUE (product, release)
        )""",
        """CREATE TABLE platform (
            platform_id INTEGER PRIMARY KEY,
            family TEXT NOT NULL CHECK (family IN
                ('windows', 'debian', 'redhat', 'suse', 'photon', 'alpine', 'amazon')),
            product TEXT NOT NULL,
            release TEXT NOT NULL,
            is_appliance_base INTEGER NOT NULL DEFAULT 0 CHECK (is_appliance_base IN (0, 1)),
            lifecycle_id INTEGER REFERENCES lifecycle(lifecycle_id) ON DELETE SET NULL,
            UNIQUE (family, product, release)
        )""",
        """CREATE TABLE affected_platform (
            cve_id TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
            platform_id INTEGER NOT NULL REFERENCES platform(platform_id) ON DELETE CASCADE,
            status TEXT NOT NULL CHECK (status IN ('affected', 'fixed', 'not_affected',
                'under_investigation', 'will_not_fix', 'unknown')),
            PRIMARY KEY (cve_id, platform_id)
        )""",
        f"""CREATE TABLE remediation (
            remediation_id INTEGER PRIMARY KEY,
            cve_id TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
            platform_id INTEGER NOT NULL REFERENCES platform(platform_id) ON DELETE CASCADE,
            type TEXT NOT NULL CHECK (type IN ('update', 'kb', 'package_fix', 'mitigation',
                'workaround', 'config_change')),
            kb_number TEXT,
            fixed_version TEXT,
            text TEXT,
            source_id TEXT NOT NULL,
            source_url TEXT NOT NULL,
            retrieved_at TEXT NOT NULL {_ts("retrieved_at", False)}
        )""",
        """CREATE TABLE kev (
            cve_id TEXT PRIMARY KEY,
            vendor TEXT,
            product TEXT,
            date_added TEXT NOT NULL,
            due_date TEXT,
            known_ransomware_use TEXT,
            required_action TEXT,
            notes TEXT
        )""",
        """CREATE TABLE epss_latest (
            cve_id TEXT PRIMARY KEY,
            score REAL NOT NULL,
            percentile REAL NOT NULL,
            score_date TEXT NOT NULL
        )""",
        """CREATE TABLE epss_snapshot (
            cve_id TEXT NOT NULL,
            score_date TEXT NOT NULL,
            score REAL NOT NULL,
            percentile REAL NOT NULL,
            PRIMARY KEY (cve_id, score_date)
        )""",
        f"""CREATE TABLE news_source (
            source_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            feed_url TEXT NOT NULL,
            region TEXT NOT NULL CHECK (region IN ('AU', 'Global')),
            category TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
            etag TEXT,
            last_modified TEXT,
            last_success_at TEXT {_ts("last_success_at")},
            consecutive_failures INTEGER NOT NULL DEFAULT 0,
            last_error TEXT
        )""",
        # news_group.primary_item_id has no FK: it would form a cycle with news_item.group_id.
        f"""CREATE TABLE news_group (
            group_id INTEGER PRIMARY KEY,
            primary_item_id INTEGER NOT NULL,
            created_at TEXT NOT NULL {_ts("created_at", False)}
        )""",
        f"""CREATE TABLE news_item (
            item_id INTEGER PRIMARY KEY,
            source_id TEXT NOT NULL REFERENCES news_source(source_id) ON DELETE CASCADE,
            guid TEXT,
            canonical_url TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            published_at TEXT NOT NULL {_ts("published_at", False)},
            first_seen_at TEXT NOT NULL {_ts("first_seen_at", False)},
            updated_at TEXT {_ts("updated_at")},
            is_updated INTEGER NOT NULL DEFAULT 0 CHECK (is_updated IN (0, 1)),
            content_hash TEXT NOT NULL,
            group_id INTEGER REFERENCES news_group(group_id) ON DELETE SET NULL,
            UNIQUE (source_id, guid),
            UNIQUE (source_id, canonical_url)
        )""",
        # No FK on cve_id: news may mention CVEs that are not cached.
        """CREATE TABLE news_item_cve (
            item_id INTEGER NOT NULL REFERENCES news_item(item_id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL,
            PRIMARY KEY (item_id, cve_id)
        )""",
        f"""CREATE TABLE sync_run (
            run_id INTEGER PRIMARY KEY,
            job TEXT NOT NULL,
            started_at TEXT NOT NULL {_ts("started_at", False)},
            finished_at TEXT {_ts("finished_at")},
            status TEXT NOT NULL,
            records_changed INTEGER NOT NULL DEFAULT 0,
            error TEXT
        )""",
        # epss_snapshot(cve_id, score_date) is covered by its primary key.
        "CREATE INDEX ix_news_item_published_at ON news_item(published_at)",
        "CREATE INDEX ix_remediation_cve_id ON remediation(cve_id)",
        "CREATE INDEX ix_affected_platform_cve_id ON affected_platform(cve_id)",
        "CREATE INDEX ix_kev_date_added ON kev(date_added)",
        "CREATE INDEX ix_cve_metric_cve_id ON cve_metric(cve_id)",
        "CREATE INDEX ix_cve_reference_cve_id ON cve_reference(cve_id)",
        # --- FTS5 ---
        "CREATE VIRTUAL TABLE cve_fts USING fts5(cve_id, description, products)",
        "CREATE VIRTUAL TABLE news_fts USING fts5("
        "title, description, content='news_item', content_rowid='item_id')",
        _trigger("cve_fts_ai", "INSERT", "cve", "NEW.cve_id"),
        _trigger("cve_fts_au", "UPDATE", "cve", "NEW.cve_id"),
        "CREATE TRIGGER cve_fts_ad AFTER DELETE ON cve BEGIN "
        "DELETE FROM cve_fts WHERE cve_fts MATCH 'cve_id:\"' || OLD.cve_id || '\"'; END",
        _trigger("cve_fts_ap_ai", "INSERT", "affected_platform", "NEW.cve_id"),
        _trigger("cve_fts_ap_au", "UPDATE", "affected_platform", "NEW.cve_id"),
        _trigger("cve_fts_ap_ad", "DELETE", "affected_platform", "OLD.cve_id"),
        # Platform renames are rare, so a scan-based set delete is acceptable here.
        "CREATE TRIGGER cve_fts_p_au AFTER UPDATE OF product, release ON platform BEGIN "
        "DELETE FROM cve_fts WHERE cve_id IN "
        "(SELECT cve_id FROM affected_platform WHERE platform_id = NEW.platform_id); "
        "INSERT INTO cve_fts(cve_id, description, products) "
        "SELECT c.cve_id, coalesce(c.description, ''), "
        "coalesce((SELECT group_concat(p.product || ' ' || p.release, ' ') "
        "FROM affected_platform ap JOIN platform p ON p.platform_id = ap.platform_id "
        "WHERE ap.cve_id = c.cve_id), '') "
        "FROM cve c WHERE c.cve_id IN "
        "(SELECT cve_id FROM affected_platform WHERE platform_id = NEW.platform_id); END",
        "CREATE TRIGGER news_fts_ai AFTER INSERT ON news_item BEGIN "
        "INSERT INTO news_fts(rowid, title, description) "
        "VALUES (NEW.item_id, NEW.title, NEW.description); END",
        "CREATE TRIGGER news_fts_ad AFTER DELETE ON news_item BEGIN "
        "INSERT INTO news_fts(news_fts, rowid, title, description) "
        "VALUES ('delete', OLD.item_id, OLD.title, OLD.description); END",
        "CREATE TRIGGER news_fts_au AFTER UPDATE ON news_item BEGIN "
        "INSERT INTO news_fts(news_fts, rowid, title, description) "
        "VALUES ('delete', OLD.item_id, OLD.title, OLD.description); "
        "INSERT INTO news_fts(rowid, title, description) "
        "VALUES (NEW.item_id, NEW.title, NEW.description); END",
    ]
    for stmt in ddl:
        op.execute(stmt)


def downgrade() -> None:
    raise NotImplementedError("downgrades are not supported")
