# SecBrief

Self-hosted, single-container web app for infrastructure engineers:

- **CVE remediation lookup** — vendor-published remediation only (Windows and six Linux families). Nothing is generated or inferred.
- **Security news** — de-duplicated RSS headlines (Australian focus, PKI coverage) plus an Exploited / Now Critical view from CISA KEV and FIRST EPSS.

No LLM, no accounts, no server-side personal data. Designed for Raspberry Pi (arm64) and x86-64 Docker hosts.

## Status

Under development (pre-release). Architecture: `Docs/Design-v1.md`. Full operator documentation (configuration, deployment, backup) is added in TASK-019.

## Development

```bash
uv sync                      # install runtime + dev dependencies
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest
```

## Backup

The database is a single SQLite file at `${SECBRIEF_DATA_DIR}/secbrief.db` (WAL mode). Either copy the whole data directory while the container is stopped, or take an online backup while it is running:

```bash
docker compose exec secbrief python -c "from pathlib import Path; from secbrief.storage.db import make_engine, backup; backup(make_engine(Path('/data')), Path('/data/backup.db'))"
```

Restore by stopping the container and replacing `secbrief.db` (delete any `-wal`/`-shm` files) with the backup. Backup is tested in `tests/test_storage.py`; full operator docs follow in TASK-019.

## Licence

MIT — see [LICENSE](LICENSE).
