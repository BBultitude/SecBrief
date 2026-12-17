"""TASK-040: local NVD mirror, `nvd_sync` and its health row (Design-v3 §7.2, §7.7, §7.12, §7.14)."""

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from alembic import command
from alembic.config import Config
from helpers import Clock
from sqlalchemy import Engine, inspect, text

import secbrief.connectors.nvd_list as nvd_list
from secbrief.config import Settings
from secbrief.connectors.budget import Budget, nvd_budget
from secbrief.connectors.errors import UpstreamError
from secbrief.connectors.nvd_list import NvdListConnector, parse_nvd_page
from secbrief.scheduler.runner import Job, Scheduler
from secbrief.services.jobs import register_jobs
from secbrief.services.nvd_sync import RETRY_DELAYS_S, WINDOW, NvdSyncService
from secbrief.services.sources import as_json, collect, nvd_mirror
from secbrief.storage.db import open_db
from secbrief.storage.nvd_mirror import NVD_SYNC_JOB, NvdMirrorStore


# --- a fake NVD ------------------------------------------------------------------------------------
def cve(
    n: int, *, desc: str | None = None, status: str = "Analyzed", modified: str | None = None
) -> dict[str, Any]:
    day = 1 + n % 28
    return {
        "id": f"CVE-2026-{1000 + n}",
        "published": f"2026-01-{day:02d}T10:00:00.000",
        "lastModified": modified or f"2026-02-{day:02d}T10:00:00.000",
        "vulnStatus": status,
        "descriptions": [{"lang": "en", "value": desc or f"Widget {n} overflow in frobnicator"}],
        "metrics": {
            "cvssMetricV31": [
                {"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}
            ]
        },
    }


def page_body(records: list[dict[str, Any]], start: int, total: int) -> dict[str, Any]:
    return {
        "resultsPerPage": len(records),
        "startIndex": start,
        "totalResults": total,
        "vulnerabilities": [{"cve": r} for r in records],
    }


class FakeNvd:
    """Serves `records` like NVD's CVE endpoint and records every request's parameters."""

    def __init__(self, records: list[dict[str, Any]]) -> None:
        self.records = records
        self.requests: list[dict[str, str]] = []
        self.failures: list[int] = []  # status codes to return before serving normally

    def __call__(self, request: httpx.Request) -> httpx.Response:
        q = {k: v[0] for k, v in parse_qs(request.url.query.decode()).items()}
        self.requests.append(q)
        if self.failures:
            return httpx.Response(self.failures.pop(0))
        rows = self.records
        if "lastModStartDate" in q:
            lo, hi = q["lastModStartDate"], q["lastModEndDate"]
            rows = [r for r in rows if lo <= r["lastModified"] <= hi]
        start, size = int(q["startIndex"]), int(q["resultsPerPage"])
        return httpx.Response(200, json=page_body(rows[start : start + size], start, len(rows)))


class FakeTime:
    """One fake timeline for the budget and the sync's sleeps (no real waiting)."""

    def __init__(self) -> None:
        self.t = 0.0
        self.sleeps: list[float] = []

    def now(self) -> float:
        return self.t

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


class Rig:
    def __init__(self, engine: Engine, clock: Clock, records: list[dict[str, Any]], page: int = 2,
                 reserve: int = 2, lock: asyncio.Lock | None = None) -> None:  # fmt: skip
        self.fake, self.time, self.clock = FakeNvd(records), FakeTime(), clock
        self.budget = Budget(5, 30, self.time.now)
        self.store = NvdMirrorStore(engine)
        client = NvdListConnector.build_client(
            self.budget, transport=httpx.MockTransport(self.fake), reserve=reserve
        )
        self.lock = lock or asyncio.Lock()
        self.svc = NvdSyncService(
            NvdListConnector(client), self.store, self.budget, reserve, self.lock,
            page_size=page, now=clock, sleep=self.time.sleep,
        )  # fmt: skip


@pytest.fixture
def rig(engine: Engine, clock: Clock) -> Rig:
    return Rig(engine, clock, [cve(n) for n in range(5)])


def fts(engine: Engine, term: str) -> list[str]:
    with engine.connect() as c:
        return list(
            c.execute(
                text("SELECT cve_id FROM nvd_fts WHERE nvd_fts MATCH :t ORDER BY cve_id"),
                {"t": f'"{term}"'},
            ).scalars()
        )


# --- budget reserve ----------------------------------------------------------------------------
def test_budget_reserve_leaves_slots_for_others() -> None:
    t = FakeTime()
    b = Budget(5, 30, t.now)
    assert [b.try_acquire(2) for _ in range(4)] == [True, True, True, False]
    assert b.try_acquire() and b.try_acquire()  # the reserved two are still there for lookups
    assert not b.try_acquire()


def test_budget_retry_after_respects_the_reserve() -> None:
    t = FakeTime()
    b = Budget(5, 30, t.now)
    for _ in range(3):
        b.try_acquire(2)
        t.t += 1
    assert b.retry_after(0) == 0 and b.retry_after(2) == pytest.approx(27)  # first stamp at t=0
    t.t += 27
    assert b.try_acquire(2)
    assert Budget(2, 30, t.now).retry_after(5) == 30  # reserve larger than the budget: never free


def test_nvd_budget_is_unchanged() -> None:
    assert nvd_budget(None).max_requests == 5 and nvd_budget("k").max_requests == 50


# --- page parsing ------------------------------------------------------------------------------------
def test_parse_picks_primary_metric_english_description_and_rejected_flag() -> None:
    v2 = cve(1)
    v2["metrics"] = {
        "cvssMetricV2": [
            {"type": "Primary", "cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}
        ]
    }
    both = cve(2)
    both["metrics"] = {
        "cvssMetricV40": [
            {"type": "Secondary", "cvssData": {"baseScore": 9.1, "baseSeverity": "CRITICAL"}}
        ],
        "cvssMetricV30": [
            {"type": "Primary", "cvssData": {"baseScore": 6.1, "baseSeverity": "MEDIUM"}}
        ],
    }
    rejected = cve(3, status="Rejected")
    rejected["descriptions"] = [{"lang": "es", "value": "solo español"}]
    rejected["metrics"] = {}
    page = parse_nvd_page(page_body([cve(0), v2, both, rejected], 0, 4), 10)
    a, b, c, d = page.records
    assert (a.cvss_version, a.cvss_score, a.cvss_severity) == ("3.1", 7.5, "HIGH")
    assert (b.cvss_version, b.cvss_score, b.cvss_severity) == ("2.0", 5.0, "MEDIUM")  # v2 severity
    assert (c.cvss_version, c.cvss_score) == ("3.0", 6.1)  # Primary beats a newer Secondary
    assert d.is_rejected and d.description == "" and d.cvss_version is None
    assert a.published_at == "2026-01-01T10:00:00Z" + "" or a.published_at.endswith("Z")


def test_parse_falls_back_to_a_secondary_metric() -> None:
    r = cve(1)
    r["metrics"] = {
        "cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"baseScore": 4.0, "baseSeverity": "MEDIUM"}}
        ]
    }
    [rec] = parse_nvd_page(page_body([r], 0, 1), 10).records
    assert (rec.cvss_version, rec.cvss_score) == ("3.1", 4.0)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["vulnerabilities"][0]["cve"].update(id="CVE-26-1"),  # malformed id
        lambda d: d["vulnerabilities"].pop(),  # one record short of what the position implies
        lambda d: d.pop("totalResults"),
        lambda d: d["vulnerabilities"][0]["cve"].pop("published"),
    ],
)
def test_parse_refuses_malformed_pages(mutate: Any) -> None:
    data = page_body([cve(1), cve(2)], 0, 2)
    mutate(data)
    with pytest.raises(UpstreamError):
        parse_nvd_page(data, 2)


def test_parse_expects_a_short_last_page() -> None:
    assert len(parse_nvd_page(page_body([cve(4)], 4, 5), 2).records) == 1
    with pytest.raises(UpstreamError):
        parse_nvd_page(page_body([cve(3), cve(4)], 4, 5), 2)  # over-long for its position


async def test_oversized_page_is_refused(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nvd_list, "MAX_PAGE_BYTES", 100)
    with pytest.raises(UpstreamError, match="too large"):
        await rig.svc.sync()
    assert rig.store.count() == 0


# --- store and FTS ------------------------------------------------------------------------------------
def test_store_keeps_fts_in_step_with_updates_and_rejections(engine: Engine, clock: Clock) -> None:
    store = NvdMirrorStore(engine)
    ts = clock.iso()
    recs = parse_nvd_page(
        page_body(
            [
                cve(1, desc="alpha beta"),
                cve(2, desc="beta gamma"),
                cve(3, desc="delta", status="Rejected"),
            ],
            0,
            3,
        ),
        5,
    ).records
    assert store.write_page(recs, ts) == 3
    assert store.count() == 3 and store.state().records_held == 3
    assert fts(engine, "beta") == ["CVE-2026-1001", "CVE-2026-1002"]
    assert fts(engine, "delta") == []  # rejected: stored, never searchable
    with engine.connect() as c:
        assert (
            c.execute(text("SELECT is_rejected FROM nvd_cve WHERE cve_id='CVE-2026-1003'")).scalar()
            == 1
        )
    # a changed description drops its old terms; a record turning Rejected leaves the index;
    # a rejected record being re-published enters it
    update = parse_nvd_page(
        page_body(
            [
                cve(1, desc="omega"),
                cve(2, desc="beta gamma", status="Rejected"),
                cve(3, desc="delta now"),
            ],
            0,
            3,
        ),
        5,
    ).records
    store.write_page(update, ts)
    assert store.count() == 3 and store.state().records_held == 3  # updates are not new rows
    assert fts(engine, "alpha") == [] and fts(engine, "omega") == ["CVE-2026-1001"]
    assert fts(engine, "beta") == [] and fts(engine, "gamma") == []
    assert fts(engine, "delta") == ["CVE-2026-1003"]
    with engine.connect() as c:  # the index is consistent with the content table
        c.execute(text("INSERT INTO nvd_fts(nvd_fts) VALUES ('integrity-check')"))


# --- backfill -------------------------------------------------------------------------------------------
async def test_backfill_pages_through_the_list_then_switches_to_incremental(
    rig: Rig, engine: Engine
) -> None:
    assert await rig.svc.sync() == 5
    assert [r["startIndex"] for r in rig.fake.requests] == ["0", "2", "4"]
    assert all(
        r["resultsPerPage"] == "2" and "lastModStartDate" not in r for r in rig.fake.requests
    )
    st = rig.store.state()
    assert st.mode == "incremental" and st.records_held == 5 and st.total_results == 5
    assert st.last_window_end == st.backfill_started_at == rig.clock.iso()  # backfill-start rule
    assert st.last_success_at == rig.clock.iso() and st.last_error is None
    assert fts(engine, "frobnicator") == [f"CVE-2026-{1000 + n}" for n in range(5)]


async def test_a_failed_page_is_retried_on_the_schedule_and_then_succeeds(rig: Rig) -> None:
    rig.fake.failures = [503, 503]
    assert await rig.svc.sync() == 5
    assert rig.time.sleeps[:2] == [30, 60]  # retry delays, then normal paging


async def test_backfill_resumes_from_the_saved_position_after_a_failed_run(rig: Rig) -> None:
    await rig.svc.sync()  # complete once to learn the shape, then rewind to a half-built state
    rig.store.update_state(mode="backfill", next_start_index=2, records_held=2)
    rig.time.t += 60  # the budget window has passed
    rig.fake.requests.clear()
    rig.time.sleeps.clear()
    rig.fake.failures = [500] * 4  # first page after resume fails all 4 attempts
    with pytest.raises(UpstreamError):
        await rig.svc.sync()
    assert rig.time.sleeps == list(RETRY_DELAYS_S)
    st = rig.store.state()
    assert (
        st.mode == "backfill" and st.next_start_index == 2 and "HTTP 500" in (st.last_error or "")
    )
    rig.fake.requests.clear()
    await rig.svc.sync()  # next run (or start-up) resumes where it stopped
    assert rig.fake.requests[0]["startIndex"] == "2"
    assert rig.store.state().mode == "incremental"


# --- incremental ----------------------------------------------------------------------------------------
async def test_incremental_splits_a_long_gap_into_windows_oldest_first(
    rig: Rig, clock: Clock
) -> None:
    gap_start = clock.t - timedelta(days=300)
    rig.store.update_state(
        mode="incremental", last_window_end=gap_start.strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    await rig.svc.sync()
    windows = [
        (r["lastModStartDate"], r["lastModEndDate"])
        for r in rig.fake.requests
        if r["startIndex"] == "0"
    ]
    assert len(windows) == 3  # 300 days + 1 h overlap in windows of 119 days
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    first = windows[0][0]
    assert first == (gap_start - timedelta(hours=1)).strftime(fmt)  # the 1 h overlap
    from datetime import datetime

    spans = [(datetime.strptime(a, fmt), datetime.strptime(b, fmt)) for a, b in windows]
    assert all(b - a <= timedelta(days=120) and b - a <= WINDOW for a, b in spans)
    assert all(spans[i][1] == spans[i + 1][0] for i in range(2))  # consecutive, oldest first
    assert rig.store.state().last_window_end == clock.iso()


async def test_a_failed_window_keeps_progress_for_the_next_run(rig: Rig, clock: Clock) -> None:
    gap_start = clock.t - timedelta(days=200)
    rig.store.update_state(
        mode="incremental", last_window_end=gap_start.strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    rig.fake.requests.clear()
    # first window serves, then the second window's request fails every attempt
    served = {"n": 0}
    original = rig.fake.__call__

    def flaky(request: httpx.Request) -> httpx.Response:
        served["n"] += 1
        return httpx.Response(500) if served["n"] > 1 else original(request)

    rig.svc._conn.client._http = httpx.AsyncClient(transport=httpx.MockTransport(flaky))  # noqa: SLF001
    with pytest.raises(UpstreamError):
        await rig.svc.sync()
    after_first = gap_start - timedelta(hours=1) + WINDOW
    assert rig.store.state().last_window_end == after_first.strftime("%Y-%m-%dT%H:%M:%SZ")


# --- pacing and the lookup reserve ---------------------------------------------------------------------------
async def test_sync_never_takes_the_slots_reserved_for_lookups(
    engine: Engine, clock: Clock
) -> None:
    rig = Rig(engine, clock, [cve(n) for n in range(20)], page=2)  # 10 pages > the 3-slot ceiling
    free_after_request: list[int] = []
    original = rig.fake.__call__

    def watch(request: httpx.Request) -> httpx.Response:
        free_after_request.append(rig.budget.max_requests - len(rig.budget._stamps))  # noqa: SLF001
        return original(request)

    rig.svc._conn.client._http = httpx.AsyncClient(transport=httpx.MockTransport(watch))  # noqa: SLF001
    assert await rig.svc.sync() == 20
    assert min(free_after_request) >= 2  # a lookup could always have taken a slot
    assert any(s >= 20 for s in rig.time.sleeps)  # it waited for the window instead of failing


async def test_a_lookup_is_not_delayed_while_the_sync_waits_for_slots(
    engine: Engine, clock: Clock
) -> None:
    rig = Rig(engine, clock, [cve(n) for n in range(20)], page=2)
    task = asyncio.create_task(rig.svc.sync())
    await asyncio.sleep(0)  # let the sync start
    assert rig.budget.try_acquire(0) and rig.budget.try_acquire(0)  # lookups get their slots now
    await task


# --- heavy-job lock --------------------------------------------------------------------------------------------
async def test_heavy_jobs_never_overlap(engine: Engine) -> None:
    sched = Scheduler(engine)
    running = peak = 0

    async def work() -> int:
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(0.01)
        running -= 1
        return 0

    for name in ("a", "b", "c"):
        sched.add(Job(name, timedelta(days=1), work, dataset=name, heavy=True))
    await asyncio.gather(*(sched.run(n) for n in "abc"))
    assert peak == 1


async def test_a_bulk_job_waits_at_most_one_nvd_page(engine: Engine, clock: Clock) -> None:
    sched = Scheduler(engine)
    rig = Rig(engine, clock, [cve(n) for n in range(10)], page=2, lock=sched.heavy_lock)
    in_page = False
    pages_when_bulk_ran = 0
    original = rig.fake.__call__

    async def slow(request: httpx.Request) -> httpx.Response:
        nonlocal in_page
        in_page = True
        await asyncio.sleep(0.01)
        in_page = False
        return original(request)

    rig.svc._conn.client._http = httpx.AsyncClient(transport=httpx.MockTransport(slow))  # noqa: SLF001

    async def bulk() -> int:
        nonlocal pages_when_bulk_ran
        assert not in_page  # never mid-page
        pages_when_bulk_ran = len(rig.fake.requests)
        return 0

    sched.add(Job("bulk", timedelta(days=1), bulk, dataset="bulk", heavy=True))
    task = asyncio.create_task(rig.svc.sync())
    await asyncio.sleep(0.005)  # inside the first page
    await sched.run("bulk")
    await task
    assert pages_when_bulk_ran <= 2  # of 5 pages: it waited for the page in flight, no more


def test_register_jobs_marks_bulk_jobs_heavy_and_adds_nvd_sync(engine: Engine, rig: Rig) -> None:
    from types import SimpleNamespace

    sched = Scheduler(engine)
    stub: Any = SimpleNamespace(sync=lambda: 0)
    register_jobs(
        sched, stub, stub, stub, stub, None, None, 30,  # type: ignore[arg-type]
        alpine=stub, amazon=stub, nvd=rig.svc, nvd_sync_hours=3,
    )  # fmt: skip
    jobs = sched._jobs  # noqa: SLF001
    assert {n for n, j in jobs.items() if j.heavy} == {
        "epss_sync",
        "debian_sync",
        "alpine_sync",
        "amazon_sync",
    }
    assert jobs[NVD_SYNC_JOB].interval == timedelta(hours=3) and not jobs[NVD_SYNC_JOB].heavy


# --- migration, settings ------------------------------------------------------------------------------------------
def test_migration_0009_down_drops_only_the_mirror_tables(tmp_path: Path) -> None:
    engine = open_db(tmp_path)
    try:
        before = set(inspect(engine).get_table_names())
        assert {"nvd_cve", "nvd_sync_state"} <= before
        cfg = Config()
        cfg.set_main_option(
            "script_location", str(Path(__file__).parents[1] / "src/secbrief/storage/migrations")
        )
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            command.downgrade(cfg, "0008")
        after = set(inspect(engine).get_table_names())
        assert not {t for t in after if t.startswith("nvd_")}
        later = {
            "cve_cna_affected"
        }  # created by migration 0012, so a downgrade to 0008 drops it too
        assert {t for t in before - after if not t.startswith("nvd_")} == later
    finally:
        engine.dispose()


@pytest.mark.parametrize("value", ["0", "1", "25", "x", "-1"])
def test_nvd_sync_hours_must_be_2_to_24(value: str) -> None:
    with pytest.raises(ValueError, match="SECBRIEF_NVD_SYNC_HOURS"):
        Settings.from_env({"SECBRIEF_NVD_SYNC_HOURS": value})


def test_nvd_sync_hours_default_and_override() -> None:
    assert Settings.from_env({}).nvd_sync_hours == 6
    assert Settings.from_env({"SECBRIEF_NVD_SYNC_HOURS": "24"}).nvd_sync_hours == 24
    assert Settings.from_env({"SECBRIEF_NVD_SYNC_HOURS": "2"}).nvd_sync_hours == 2


# --- the health row -----------------------------------------------------------------------------------------------------
def test_health_row_states(engine: Engine, clock: Clock) -> None:
    store, now = NvdMirrorStore(engine), clock.t
    iso = clock.iso()
    assert nvd_mirror(engine, now).status == "never"
    store.update_state(
        last_attempt_at=iso, total_results=447814, records_held=1000, last_error=None
    )
    row = nvd_mirror(engine, now)
    assert (
        row.status == "building"
        and row.detail == "1,000 of 447,814 records"
        and not row.needs_attention
    )
    store.update_state(last_error="UpstreamError: nvd_sync: HTTP 503")
    assert nvd_mirror(engine, now).status == "failing"
    store.update_state(mode="incremental", last_error=None, last_success_at=iso)
    assert nvd_mirror(engine, now).status == "ok"
    store.update_state(last_error="UpstreamError: nvd_sync: HTTP 503")
    assert nvd_mirror(engine, now).status == "failing"  # failed, but succeeded within 24 h
    store.update_state(
        last_success_at=(clock.t - timedelta(hours=25)).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    stale = nvd_mirror(engine, now)
    assert stale.status == "stale" and stale.needs_attention
    store.update_state(
        last_error=None,
        last_success_at=(clock.t - timedelta(hours=23)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    assert nvd_mirror(engine, now).status == "ok"


def test_health_row_is_on_the_sources_api_with_additive_fields(
    engine: Engine, clock: Clock
) -> None:
    NvdMirrorStore(engine).update_state(
        last_attempt_at=clock.iso(), mode="backfill", total_results=10, records_held=4
    )
    payload = as_json(collect(engine, 30, clock.t), clock.t)
    [item] = [s for s in payload["sources"] if s["id"] == NVD_SYNC_JOB]
    assert item["status"] == "building" and item["kind"] == "dataset"
    assert (item["records_held"], item["total_results"], item["mode"]) == (4, 10, "backfill")
    assert "records_held" not in next(s for s in payload["sources"] if s["id"] == "kev_sync")
    assert json.dumps(payload)  # serialisable
