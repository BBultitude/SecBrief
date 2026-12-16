import gzip
import time
from collections.abc import AsyncIterator
from datetime import date
from pathlib import Path

import pytest
from helpers import epss_gz
from sqlalchemy import Engine, text

from secbrief.storage.datasets import MIN_KEV_ROWS, Datasets
from secbrief.storage.db import open_db

TS = "2026-01-02T03:04:05Z"


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


@pytest.fixture
def ds(engine: Engine) -> Datasets:
    return Datasets(engine)


def kev_row(cve_id: str, added: str = "2026-12-01", **kw: str) -> dict[str, str | None]:
    return {
        "cve_id": cve_id, "vendor": kw.get("vendor", "V"), "product": "P", "name": "N", "date_added": added,
        "due_date": "2027-01-01", "known_ransomware_use": "Unknown", "required_action": "act", "notes": "n",
    }  # fmt: skip


def many(n: int = MIN_KEV_ROWS, prefix: str = "CVE-2010-") -> list[dict[str, str | None]]:
    return [kev_row(f"{prefix}{i:05d}") for i in range(n)]


def write_gz(tmp: Path, content: bytes, name: str = "e.csv.gz") -> Path:
    p = tmp / name
    p.write_bytes(content)
    return p


def count(engine: Engine, sql: str) -> int:
    with engine.connect() as c:
        return int(c.execute(text(sql)).scalar() or 0)


# --- KEV -------------------------------------------------------------------------------------
def test_kev_first_load_inserts_all_and_reports_new_ids(ds: Datasets, engine: Engine) -> None:
    rows = many()
    changed, new = ds.upsert_kev(rows)
    assert changed == MIN_KEV_ROWS and sorted(new) == sorted(r["cve_id"] for r in rows)  # type: ignore[type-var]
    assert count(engine, "SELECT count(*) FROM kev") == MIN_KEV_ROWS


def test_kev_reload_is_a_noop_then_detects_add_change_and_removal(
    ds: Datasets, engine: Engine
) -> None:
    rows = many()
    ds.upsert_kev(rows)
    assert ds.upsert_kev(rows) == (0, [])
    updated = [
        *rows[1:],
        kev_row("CVE-2026-0001"),
    ]  # first row removed, one added
    updated[0] = {**updated[0], "vendor": "Changed"}  # one changed
    changed, new = ds.upsert_kev(updated)
    assert (changed, new) == (3, ["CVE-2026-0001"])  # 1 new + 1 changed + 1 removed
    entry = ds.kev_entry("CVE-2010-00001")
    assert entry is not None and entry["vendor"] == "Changed"
    assert ds.kev_entry("CVE-2010-00000") is None
    assert count(engine, "SELECT count(*) FROM kev") == MIN_KEV_ROWS


def test_kev_tiny_feed_is_refused_and_does_not_wipe_the_table(ds: Datasets, engine: Engine) -> None:
    ds.upsert_kev(many())
    with pytest.raises(ValueError, match="refusing"):
        ds.upsert_kev(many(5, "CVE-2011-"))
    assert count(engine, "SELECT count(*) FROM kev") == MIN_KEV_ROWS  # untouched


# --- EPSS load --------------------------------------------------------------------------------
def test_epss_load_stores_latest_and_bounded_snapshots(
    ds: Datasets, engine: Engine, tmp_path: Path
) -> None:
    ds.upsert_kev([kev_row("CVE-2001-0001"), *many(MIN_KEV_ROWS - 1)])
    with engine.begin() as c:
        c.execute(
            text("INSERT INTO cve(cve_id,state,cached_at) VALUES ('CVE-2002-0002','published',:t)"),
            {"t": TS},
        )
    rows = [
        ("CVE-2021-44228", 0.99999, 1.0),  # percentile >= 0.90: snapshotted
        ("CVE-2001-0001", 0.05, 0.50),  # in KEV: snapshotted
        ("CVE-2002-0002", 0.02, 0.30),  # in the local cache: snapshotted
        ("CVE-2003-0003", 0.01, 0.20),  # none of the above: latest only
    ]
    changed = ds.store_epss_file(write_gz(tmp_path, epss_gz(rows)))
    assert changed == 1200
    assert count(engine, "SELECT count(*) FROM epss_latest") == 1200
    got = ds.epss_entry("CVE-2021-44228")
    assert got and (got["score"], got["percentile"], got["score_date"]) == (
        0.99999,
        1.0,
        "2026-12-11",
    )
    snapped = {r[0] for r in engine.connect().execute(text("SELECT cve_id FROM epss_snapshot"))}
    assert {"CVE-2021-44228", "CVE-2001-0001", "CVE-2002-0002"} <= snapped
    assert "CVE-2003-0003" not in snapped
    assert not any(
        c.startswith("CVE-2000-") for c in snapped
    )  # padding rows (low percentile) not kept


def test_epss_reload_same_day_changes_nothing_and_new_day_adds_snapshots(
    ds: Datasets, engine: Engine, tmp_path: Path
) -> None:
    rows = [("CVE-2021-44228", 0.5, 0.95)]
    f1 = write_gz(tmp_path, epss_gz(rows), "1.gz")
    assert ds.store_epss_file(f1) == 1200
    assert ds.store_epss_file(f1) == 0  # idempotent: only changed rows are written
    assert count(engine, "SELECT count(*) FROM epss_snapshot") == 1
    f2 = write_gz(tmp_path, epss_gz([("CVE-2021-44228", 0.7, 0.96)], "2026-12-12"), "2.gz")
    assert ds.store_epss_file(f2) >= 1
    entry = ds.epss_entry("CVE-2021-44228")
    assert entry and (entry["score"], entry["score_date"]) == (0.7, "2026-12-12")
    assert count(engine, "SELECT count(*) FROM epss_snapshot WHERE cve_id='CVE-2021-44228'") == 2


@pytest.mark.parametrize(
    "content",
    [
        b"cve,epss,percentile\nCVE-2021-1,0.1,0.1\n",  # no score_date comment
        b"#score_date:2026-12-11T00:00:00Z\ncve,score\nCVE-2021-1,0.1\n",  # wrong header
        gzip.compress(
            b"#score_date:2026-12-11T00:00:00Z\ncve,epss,percentile\nCVE-2021-0001,0.1,0.1\n"
        ),  # too few rows
    ],
)
def test_epss_bad_files_are_rejected_and_write_nothing(
    ds: Datasets, engine: Engine, tmp_path: Path, content: bytes
) -> None:
    data = content if content[:2] == b"\x1f\x8b" else gzip.compress(content)
    with pytest.raises(ValueError):
        ds.store_epss_file(write_gz(tmp_path, data))
    assert count(engine, "SELECT count(*) FROM epss_latest") == 0
    assert count(engine, "SELECT count(*) FROM epss_snapshot") == 0


def test_epss_too_many_invalid_rows_rolls_back_everything(
    ds: Datasets, engine: Engine, tmp_path: Path
) -> None:
    good = [f"CVE-2000-{i:05d},0.1,0.1" for i in range(1000)]
    bad = [
        "not-a-cve,0.1,0.1",
        "CVE-2000-99999,2.5,0.1",
        "CVE-2000-99998,abc,0.1",
        "CVE-2000-99997",
    ] * 5
    body = (
        "\n".join(["#score_date:2026-12-11T00:00:00Z", "cve,epss,percentile", *good, *bad]) + "\n"
    )
    with pytest.raises(ValueError, match="rejected"):
        ds.store_epss_file(write_gz(tmp_path, gzip.compress(body.encode())))
    assert (
        count(engine, "SELECT count(*) FROM epss_latest") == 0
    )  # the valid rows were rolled back too


def test_epss_few_invalid_rows_are_skipped(ds: Datasets, engine: Engine, tmp_path: Path) -> None:
    good = [f"CVE-2000-{i:05d},0.1,0.1" for i in range(1500)]
    body = (
        "\n".join(["#score_date:2026-12-11T00:00:00Z", "cve,epss,percentile", *good, "junk,1,1"])
        + "\n"
    )
    assert ds.store_epss_file(write_gz(tmp_path, gzip.compress(body.encode()))) == 1500


def test_upsert_epss_latest_never_overwrites_newer_data(ds: Datasets) -> None:
    ds.upsert_epss_latest("CVE-2021-1", 0.5, 0.5, "2026-12-11")
    ds.upsert_epss_latest("CVE-2021-1", 0.1, 0.1, "2026-12-01")  # older: ignored
    got = ds.epss_entry("CVE-2021-1")
    assert got and got["score"] == 0.5
    ds.upsert_epss_latest("CVE-2021-1", 0.9, 0.9, "2026-12-12")
    got = ds.epss_entry("CVE-2021-1")
    assert got and got["score"] == 0.9


def test_snapshots_older_than_30_days_are_pruned(ds: Datasets, engine: Engine) -> None:
    with engine.begin() as c:
        for d in ("2026-11-01", "2026-11-11", "2026-11-12", "2026-12-12"):
            c.execute(
                text("INSERT INTO epss_snapshot VALUES ('CVE-2021-1', :d, 0.1, 0.1)"), {"d": d}
            )
    assert ds.prune_epss_snapshots(date(2026, 12, 12)) == 2  # cutoff 2026-11-12 is kept
    assert count(engine, "SELECT count(*) FROM epss_snapshot") == 2


# --- views ------------------------------------------------------------------------------------
def test_kev_since_window_and_ordering(ds: Datasets) -> None:
    ds.upsert_kev([kev_row("CVE-2026-0001", "2026-12-10"), kev_row("CVE-2026-0002", "2026-12-12"),
                   kev_row("CVE-2026-0003", "2026-11-01"), *many(MIN_KEV_ROWS)])  # fmt: skip
    got = [r["cve_id"] for r in ds.kev_since(date(2026, 12, 10))]
    assert got == ["CVE-2026-0002", "CVE-2026-0001"]  # inclusive of the boundary, newest first


def test_older_cves_newly_exploited_needs_cached_publication_date(
    ds: Datasets, engine: Engine
) -> None:
    ds.upsert_kev([kev_row("CVE-2015-0001", "2026-12-10"), kev_row("CVE-2026-0002", "2026-12-10"),
                   kev_row("CVE-2025-0003", "2026-12-10"), kev_row("CVE-2000-0004", "2026-12-10"),
                   *many(MIN_KEV_ROWS)])  # fmt: skip
    pub = {"CVE-2015-0001": "2015-06-01T00:00:00Z", "CVE-2026-0002": "2026-11-01T00:00:00Z",
           "CVE-2025-0003": "2025-12-10T00:00:00Z"}  # exactly 365 days before: excluded  # fmt: skip
    with engine.begin() as c:
        for cve, p in pub.items():
            c.execute(text("INSERT INTO cve(cve_id,state,published_at,cached_at) VALUES (:i,'published',:p,:t)"),
                      {"i": cve, "p": p, "t": TS})  # fmt: skip
    out = ds.kev_older_newly_exploited(date(2026, 12, 1))
    assert [r["cve_id"] for r in out] == ["CVE-2015-0001"]  # CVE-2000-0004 is uncached: age unknown
    assert out[0]["age_days"] > 3000


def snap(engine: Engine, cve: str, d: str, score: float) -> None:
    with engine.begin() as c:
        c.execute(
            text("INSERT INTO epss_snapshot VALUES (:c,:d,:s,0.9)"), {"c": cve, "d": d, "s": score}
        )


def latest(engine: Engine, cve: str, d: str, score: float) -> None:
    with engine.begin() as c:
        c.execute(
            text("INSERT INTO epss_latest VALUES (:c,:s,0.99,:d)"), {"c": cve, "d": d, "s": score}
        )


def test_epss_movers(ds: Datasets, engine: Engine) -> None:
    for cve, old, new in (
        ("CVE-1-1111", 0.10, 0.50),
        ("CVE-1-2222", 0.10, 0.20),
        ("CVE-1-3333", 0.60, 0.20),
    ):
        snap(engine, cve, "2026-12-04", old)  # exactly 7 days before the latest date
        latest(engine, cve, "2026-12-11", new)
    snap(engine, "CVE-1-4444", "2026-12-10", 0.0)  # too recent to be a baseline
    latest(engine, "CVE-1-4444", "2026-12-11", 0.9)
    res = ds.epss_movers(0.1)
    assert res["baseline_date"] == "2026-12-04" and res["latest_date"] == "2026-12-11"
    got = {r["cve_id"]: round(r["delta"], 2) for r in res["rows"]}
    assert got == {
        "CVE-1-1111": 0.40,
        "CVE-1-2222": 0.10,
    }  # threshold is inclusive; drops are excluded
    assert [r["cve_id"] for r in res["rows"]] == ["CVE-1-1111", "CVE-1-2222"]  # biggest first


def test_epss_movers_without_baseline_or_data(ds: Datasets, engine: Engine) -> None:
    assert ds.epss_movers(0.1) == {"rows": [], "latest_date": None, "baseline_date": None}
    latest(engine, "CVE-1-1111", "2026-12-11", 0.5)
    snap(engine, "CVE-1-1111", "2026-12-10", 0.1)  # only a 1-day-old baseline
    res = ds.epss_movers(0.1)
    assert res["rows"] == [] and res["baseline_date"] is None and res["latest_date"] == "2026-12-11"


def test_last_sync_uses_latest_successful_run(ds: Datasets, engine: Engine) -> None:
    assert ds.last_sync("kev_sync") is None
    with engine.begin() as c:
        for t, st in (
            ("2026-12-10T00:00:00Z", "ok"),
            ("2026-12-11T00:00:00Z", "ok"),
            ("2026-12-12T00:00:00Z", "error"),
        ):
            c.execute(text("INSERT INTO sync_run(job,started_at,finished_at,status) VALUES ('kev_sync',:t,:t,:s)"),
                      {"t": t, "s": st})  # fmt: skip
    got = ds.last_sync("kev_sync")
    assert got and got.isoformat().startswith("2026-12-11")


# --- chunked commits ---------------------------------------------------------------------------
def test_epss_load_releases_the_write_lock_between_chunks(
    ds: Datasets, engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A concurrent writer with NO busy timeout must be able to get in at every chunk boundary
    (this is what keeps visitor lookups working during the daily load)."""
    import sqlite3

    import secbrief.storage.datasets as mod

    monkeypatch.setattr(mod, "COMMIT_ROWS", 400)
    monkeypatch.setattr(mod, "BATCH", 200)
    outcomes: list[str] = []

    def intruder(_seconds: float) -> None:  # runs in the pause between two chunks
        conn = sqlite3.connect(str(engine.url.database), timeout=0)
        try:
            conn.execute(
                "INSERT INTO sync_run(job,started_at,status) VALUES ('intruder','2026-01-01T00:00:00Z','ok')"
            )
            conn.commit()
            outcomes.append("ok")
        except sqlite3.OperationalError as exc:
            outcomes.append(str(exc))
        finally:
            conn.close()

    monkeypatch.setattr(time, "sleep", intruder)
    assert ds.store_epss_file(write_gz(tmp_path, epss_gz([("CVE-2021-44228", 0.5, 0.95)]))) == 1200
    assert outcomes == ["ok"] * 2  # 1200 rows / 400 per commit = 3 chunks = 2 boundaries


def test_chunked_load_gives_the_same_result_as_one_chunk(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import secbrief.storage.datasets as mod

    rows = [
        (f"CVE-2021-{i:04d}", 0.5, 0.95) for i in range(300)
    ]  # all snapshotted (percentile >= 0.9)
    f = write_gz(tmp_path, epss_gz(rows))

    def snapshot_of(e: Engine) -> list[tuple[object, ...]]:
        with e.connect() as c:
            a = c.execute(text("SELECT * FROM epss_latest ORDER BY cve_id")).all()
            b = c.execute(text("SELECT * FROM epss_snapshot ORDER BY cve_id")).all()
        return [tuple(r) for r in (*a, *b)]

    Datasets(engine).store_epss_file(f)
    whole = snapshot_of(engine)
    e2 = open_db(tmp_path / "second")
    monkeypatch.setattr(mod, "COMMIT_ROWS", 250)
    monkeypatch.setattr(mod, "COMMIT_PAUSE_S", 0)
    Datasets(e2).store_epss_file(f)
    assert snapshot_of(e2) == whole
    e2.dispose()


def test_interrupted_load_is_recoverable_by_rerunning(
    ds: Datasets, engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import secbrief.storage.datasets as mod

    f = write_gz(tmp_path, epss_gz([("CVE-2021-44228", 0.5, 0.95)]))
    monkeypatch.setattr(mod, "COMMIT_ROWS", 400)
    monkeypatch.setattr(mod, "COMMIT_PAUSE_S", 0)
    calls = {"n": 0}
    real_sleep = time.sleep

    def die_on_second_boundary(s: float) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("disk full")
        real_sleep(0)

    monkeypatch.setattr(time, "sleep", die_on_second_boundary)
    with pytest.raises(RuntimeError):
        ds.store_epss_file(f)
    partial = count(engine, "SELECT count(*) FROM epss_latest")
    assert 0 < partial < 1200  # earlier chunks stayed committed and valid
    monkeypatch.setattr(time, "sleep", real_sleep)
    assert ds.store_epss_file(f) == 1200 - partial  # only the missing rows are written
    assert count(engine, "SELECT count(*) FROM epss_latest") == 1200
