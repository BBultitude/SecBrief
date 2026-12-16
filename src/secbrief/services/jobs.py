"""Scheduled data jobs (Design-v1 §6.7): KEV sync + new-CVE prefetch, EPSS sync and pruning."""

import asyncio
import logging
from datetime import UTC, datetime, timedelta

from secbrief.connectors.alpine import AlpineSecdbConnector
from secbrief.connectors.amazon import AmazonAlasConnector
from secbrief.connectors.debian import DebianTrackerConnector
from secbrief.connectors.epss import EpssBulkConnector
from secbrief.connectors.errors import CveNotFound
from secbrief.connectors.kev import KevConnector
from secbrief.connectors.lifecycle import LifecycleConnector
from secbrief.news.ingester import NewsIngester
from secbrief.news.store import NEWS_POLL_JOB, NEWS_PURGE_JOB, NewsStore
from secbrief.scheduler.runner import Job, Scheduler
from secbrief.services.lookup import CanonicalUnavailable, LookupService
from secbrief.services.nvd_sync import NvdSyncService
from secbrief.storage.alpine import ALPINE_JOB
from secbrief.storage.amazon import AMAZON_JOB
from secbrief.storage.datasets import EPSS_JOB, KEV_JOB, Datasets
from secbrief.storage.debian import DEBIAN_JOB
from secbrief.storage.keywords import KEYWORD_PRUNE_JOB, KeywordStore
from secbrief.storage.lifecycle import LIFECYCLE_JOB
from secbrief.storage.nvd_mirror import NVD_SYNC_JOB

log = logging.getLogger("secbrief.jobs")
PREFETCH_CAP = 50  # per KEV sync: bounds upstream use on a large catalogue change


async def prefetch_new_kev(
    lookup: LookupService, datasets: Datasets, new_ids: list[str], window_days: int
) -> int:
    """Fetch full records for CVEs newly added to KEV within the window. The very first sync
    reports the whole catalogue as new, so older entries are deliberately not prefetched.
    Source budgets still apply: a busy source is recorded and retried on a later visit."""
    since = datetime.now(UTC).date() - timedelta(days=window_days)
    wanted = {r["cve_id"] for r in await asyncio.to_thread(datasets.kev_since, since)} & set(
        new_ids
    )
    done = 0
    for cve_id in sorted(wanted)[:PREFETCH_CAP]:
        try:
            await lookup.refresh(cve_id)
            done += 1
        except (CveNotFound, CanonicalUnavailable):
            log.warning("kev prefetch skipped %s", cve_id)
        except Exception:  # best effort: a prefetch problem must not fail the KEV sync itself
            log.exception("kev prefetch failed for %s", cve_id)
    return done


def register_jobs(
    scheduler: Scheduler,
    kev: KevConnector,
    epss: EpssBulkConnector,
    lifecycle: LifecycleConnector,
    debian: DebianTrackerConnector,
    datasets: Datasets,
    lookup: LookupService,
    window_days: int,
    *,
    alpine: AlpineSecdbConnector | None = None,
    amazon: AmazonAlasConnector | None = None,
    news: NewsIngester | None = None,
    news_store: NewsStore | None = None,
    news_poll_minutes: int = 30,
    news_retention_days: int = 360,
    keyword_store: KeywordStore | None = None,
    nvd: NvdSyncService | None = None,
    nvd_sync_hours: int = 6,
) -> None:
    async def kev_job() -> int:
        changed = await kev.sync()
        await prefetch_new_kev(lookup, datasets, kev.new_ids, window_days)
        return changed

    async def prune_job() -> int:
        return await asyncio.to_thread(datasets.prune_epss_snapshots)

    scheduler.add(Job(KEV_JOB, timedelta(hours=6), kev_job, dataset="kev"))
    scheduler.add(Job(EPSS_JOB, timedelta(days=1), epss.sync, dataset="epss", heavy=True))
    scheduler.add(Job(LIFECYCLE_JOB, timedelta(days=1), lifecycle.sync, dataset="lifecycle"))
    scheduler.add(Job(DEBIAN_JOB, timedelta(days=1), debian.sync, dataset="debian", heavy=True))
    scheduler.add(Job("epss_prune", timedelta(days=1), prune_job, dataset="epss"))
    if alpine is not None:
        scheduler.add(Job(ALPINE_JOB, timedelta(days=1), alpine.sync, dataset="alpine", heavy=True))
    if amazon is not None:
        scheduler.add(Job(AMAZON_JOB, timedelta(days=1), amazon.sync, dataset="amazon", heavy=True))
    if news is not None and news_store is not None:

        async def purge_news() -> int:
            return await asyncio.to_thread(news_store.purge, news_retention_days, datetime.now(UTC))

        scheduler.add(
            Job(NEWS_POLL_JOB, timedelta(minutes=news_poll_minutes), news.poll, dataset="news")
        )
        scheduler.add(Job(NEWS_PURGE_JOB, timedelta(days=1), purge_news, dataset="news"))
    if keyword_store is not None:

        async def prune_keywords() -> int:
            return await asyncio.to_thread(keyword_store.prune, datetime.now(UTC))

        scheduler.add(Job(KEYWORD_PRUNE_JOB, timedelta(days=1), prune_keywords, dataset="keyword"))
    if nvd is not None:
        # Not `heavy`: the sync takes the heavy lock itself, one page at a time.
        scheduler.add(Job(NVD_SYNC_JOB, timedelta(hours=nvd_sync_hours), nvd.sync, dataset="nvd"))
