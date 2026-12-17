import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from helpers import LOG4J, Clock, Upstream
from sqlalchemy import Engine, text

from secbrief.connectors.budget import Budget
from secbrief.connectors.cveorg import CveOrgConnector
from secbrief.connectors.errors import CveNotFound
from secbrief.connectors.nvd import NvdConnector
from secbrief.services.lookup import CanonicalUnavailable, LookupService
from secbrief.storage.db import open_db


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = open_db(tmp_path)
    yield e
    e.dispose()


@pytest.fixture
def up() -> Upstream:
    return Upstream()


@pytest.fixture
def clock() -> Clock:
    return Clock()


def make(engine: Engine, up: Upstream, clock: Clock, **kw: object) -> LookupService:
    transport = httpx.MockTransport(up)
    nvd_client = NvdConnector.build_client(budget=kw.pop("nvd_budget", None), transport=transport)  # type: ignore[arg-type]
    return LookupService(
        engine,
        CveOrgConnector(CveOrgConnector.build_client(transport=transport)),
        [NvdConnector(nvd_client)],
        now=clock,
        **kw,  # type: ignore[arg-type]
    )


async def test_attempts_older_than_the_back_off_are_dropped(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    """`_attempts` must not grow for ever: an entry past the 5-minute back-off means nothing."""
    svc = make(engine, up, clock)
    svc._note_attempt("CVE-2021-0001", "nvd")  # noqa: SLF001
    clock.advance(minutes=4)
    svc._note_attempt("CVE-2021-0002", "nvd")  # noqa: SLF001
    assert len(svc._attempts) == 2  # noqa: SLF001  # both are inside the back-off, so both stay
    clock.advance(minutes=2)
    svc._note_attempt("CVE-2021-0003", "nvd")  # noqa: SLF001
    assert set(svc._attempts) == {  # noqa: SLF001
        ("CVE-2021-0002", "nvd"),
        ("CVE-2021-0003", "nvd"),
    }


async def test_full_lookup_stores_everything_with_provenance(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    svc = make(engine, up, clock)
    assert svc.view(LOG4J) is None and svc.due(LOG4J) == ["cve.org"]
    await svc.refresh(LOG4J)
    v = svc.view(LOG4J)
    assert v is not None and v.state == "published" and v.cna == "apache"
    assert v.description and "Log4j2" in v.description and len(v.references) == 53
    assert [(m["source"], m["version"], m["base_score"]) for m in v.metrics] == [
        ("nvd", "3.1", 10.0)
    ]
    assert {(w["cwe_id"], w["source"]) for w in v.cwes} >= {("CWE-502", "cna"), ("CWE-917", "nvd")}
    assert set(v.sources) == {"cve.org", "nvd"}
    for s in v.sources.values():
        assert s.status == "ok" and s.retrieved_at and s.source_url.startswith("https://")
    assert (
        not v.stale
        and v.sources["nvd"].source_url == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    )


async def test_fresh_cache_makes_no_upstream_calls_until_ttl_expires(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    svc = make(engine, up, clock)
    await svc.refresh(LOG4J)
    assert up.calls == {"cve.org": 1, "nvd": 1}
    clock.advance(hours=23)
    assert svc.due(LOG4J) == []
    await svc.refresh(LOG4J)
    assert up.calls == {"cve.org": 1, "nvd": 1}
    clock.advance(hours=2)
    assert svc.due(LOG4J) == ["cve.org", "nvd"]
    await svc.refresh(LOG4J)
    assert up.calls == {"cve.org": 2, "nvd": 2}


async def test_unknown_cve_is_not_found_and_spares_nvd(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    svc = make(engine, up, clock)
    with pytest.raises(CveNotFound):
        await svc.refresh("CVE-2099-99999")
    assert up.calls == {"cve.org": 1} and svc.view("CVE-2099-99999") is None


async def test_canonical_down_without_cache_is_unavailable(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    up.cve_status = 503
    svc = make(engine, up, clock)
    with pytest.raises(CanonicalUnavailable):
        await svc.refresh(LOG4J)
    assert svc.view(LOG4J) is None and up.calls == {"cve.org": 1}


async def test_canonical_down_with_cache_serves_stale(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    svc = make(engine, up, clock)
    await svc.refresh(LOG4J)
    first = svc.view(LOG4J)
    assert first
    clock.advance(hours=25)
    up.cve_status = 503
    await svc.refresh(LOG4J)  # does not raise
    v = svc.view(LOG4J)
    assert v and v.stale and v.description == first.description and len(v.references) == 53
    src = v.sources["cve.org"]
    assert src.stale and not src.busy and src.retrieved_at == first.sources["cve.org"].retrieved_at


async def test_enrichment_failure_degrades_only_that_section(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    up.nvd_status = 503
    svc = make(engine, up, clock)
    await svc.refresh(LOG4J)
    v = svc.view(LOG4J)
    assert v and v.description and v.sources["cve.org"].status == "ok"
    nvd = v.sources["nvd"]
    assert nvd.status == "error" and nvd.retrieved_at is None and not nvd.stale and not nvd.busy
    assert [m for m in v.metrics if m["source"] == "nvd"] == []
    # retry back-off: not retried within 5 minutes, retried after
    assert svc.due(LOG4J) == []
    clock.advance(minutes=6)
    assert svc.due(LOG4J) == ["nvd"]
    up.nvd_status = None
    await svc.refresh(LOG4J)
    v = svc.view(LOG4J)
    assert v and v.sources["nvd"].status == "ok" and v.metrics


async def test_busy_budget_after_success_shows_stale_busy(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    svc = make(engine, up, clock, nvd_budget=Budget(1, 3600))
    await svc.refresh(LOG4J)  # consumes the only NVD request
    clock.advance(hours=25)
    await svc.refresh(LOG4J)
    v = svc.view(LOG4J)
    assert v and up.calls["nvd"] == 1  # budget stopped the second call
    nvd = v.sources["nvd"]
    assert nvd.busy and nvd.stale and nvd.retrieved_at is not None
    assert any(m["source"] == "nvd" for m in v.metrics)  # cached NVD data still shown


async def test_refresh_replaces_rather_than_duplicates(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    svc = make(engine, up, clock)
    await svc.refresh(LOG4J)
    clock.advance(hours=25)
    await svc.refresh(LOG4J)
    v = svc.view(LOG4J)
    assert v and len(v.references) == 53 and len(v.metrics) == 1 and len(v.cwes) == 7


async def test_concurrent_visitors_share_one_upstream_call(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    svc = make(engine, up, clock)
    await asyncio.gather(*(svc.refresh(LOG4J) for _ in range(8)))
    assert up.calls == {"cve.org": 1, "nvd": 1}


async def test_slow_source_hits_deadline_but_others_survive(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    up.nvd_delay = 5
    svc = make(engine, up, clock, deadline_s=0.3)
    await svc.refresh(LOG4J)
    v = svc.view(LOG4J)
    assert v and v.sources["cve.org"].status == "ok"
    assert v.sources["nvd"].status == "error" and v.sources["nvd"].error == "deadline exceeded"


async def test_awaiting_analysis_shows_cna_score_and_empty_nvd(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    svc = make(engine, up, clock)
    await svc.refresh("CVE-2026-120011")
    v = svc.view("CVE-2026-120011")
    assert v and [(m["source"], m["base_score"]) for m in v.metrics] == [("cna", 4.3)]
    assert v.sources["nvd"].status == "ok"  # NVD answered; it just has no analysis yet


async def test_rejected_cve_is_stored_as_rejected(
    engine: Engine, up: Upstream, clock: Clock
) -> None:
    svc = make(engine, up, clock)
    await svc.refresh("CVE-2016-1000014")
    v = svc.view("CVE-2016-1000014")
    assert v and v.state == "rejected" and v.description and "DO NOT USE" in v.description


async def test_search_index_follows_lookups(engine: Engine, up: Upstream, clock: Clock) -> None:
    svc = make(engine, up, clock)
    await svc.refresh(LOG4J)
    with engine.connect() as c:
        hit = c.execute(
            text("SELECT cve_id FROM cve_fts WHERE cve_fts MATCH 'jndi OR log4j2'")
        ).all()
    assert [r[0] for r in hit] == [LOG4J]
    with engine.begin() as c:
        c.execute(text("UPDATE cve SET description='renamed thing' WHERE cve_id=:i"), {"i": LOG4J})
    with engine.connect() as c:
        assert (
            c.execute(text("SELECT count(*) FROM cve_fts WHERE cve_fts MATCH 'renamed'")).scalar()
            == 1
        )
