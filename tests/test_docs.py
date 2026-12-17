"""Documentation checks (TASK-019): the README, the code and docker-compose.yml must agree.

These fail in CI when someone adds, renames or re-defaults a setting without updating the README, or
ships proxy/tunnel configuration, which Design-v1 §13.1.1 says must stay documentation only.
"""

import importlib
import re
from pathlib import Path

import yaml

from secbrief.config import RETIRED_SETTINGS, Settings

ROOT = Path(__file__).parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
SRC = ROOT / "src"
VAR = re.compile(r"SECBRIEF_[A-Z][A-Z_]*")
# Set by the image and not passed through Compose (the container, not the operator, owns them).
IMAGE_FIXED = {"SECBRIEF_DATA_DIR", "SECBRIEF_HOST", "SECBRIEF_PORT"}


def code_vars() -> set[str]:
    return {v for f in SRC.rglob("*.py") for v in VAR.findall(f.read_text(encoding="utf-8"))}


def readme_table() -> dict[str, str]:
    """Variable -> default text, from the configuration table's rows."""
    rows = re.findall(r"^\| `(SECBRIEF_[A-Z_]+)` \| (.+?) \| .+ \|$", README, flags=re.M)
    return {name: re.sub(r"[`*()]|\bempty\b", "", default).strip() for name, default in rows}


def compose_vars() -> set[str]:
    doc = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    return set(doc["services"]["secbrief"]["environment"])


def test_every_variable_in_the_code_is_documented_and_vice_versa() -> None:
    documented = set(readme_table())
    live = code_vars() - set(
        RETIRED_SETTINGS
    )  # retired names appear in code only to be warned about
    assert documented == live, (
        f"undocumented: {sorted(live - documented)}; "
        f"documented but not in the code: {sorted(documented - live)}"
    )


def test_the_readme_lists_exactly_the_retired_settings() -> None:
    section = README.split("**Retired settings.**")[1].split("\n\n")[0]
    assert set(VAR.findall(section)) == set(RETIRED_SETTINGS)
    assert not set(RETIRED_SETTINGS) & set(readme_table())  # no longer in the configuration table
    assert not set(RETIRED_SETTINGS) & compose_vars()


def test_documented_defaults_match_the_code() -> None:
    s = Settings.from_env({})
    expected = {
        "SECBRIEF_NEWS_RETENTION_DAYS": s.news_retention_days,
        "SECBRIEF_NEWS_POLL_MINUTES": s.news_poll_minutes,
        "SECBRIEF_NEWS_GROUP_SIMILARITY": s.news_group_similarity,
        "SECBRIEF_CVE_CACHE_TTL_HOURS": s.cve_cache_ttl_hours,
        "SECBRIEF_NVD_SYNC_HOURS": s.nvd_sync_hours,
        "SECBRIEF_KEV_WINDOW_DAYS": s.kev_window_days,
        "SECBRIEF_EPSS_MOVER_THRESHOLD": s.epss_mover_threshold,
        "SECBRIEF_RATE_LIMIT_PER_MIN": s.rate_limit_per_min,
        "SECBRIEF_LOOKUP_MISS_LIMIT_PER_MIN": s.lookup_miss_limit_per_min,
        "SECBRIEF_DISPLAY_TZ": s.display_tz,
        "SECBRIEF_PUBLIC_URL": s.public_url,
        "SECBRIEF_LOG_LEVEL": s.log_level,
        "SECBRIEF_DATA_DIR": str(s.data_dir),
        "SECBRIEF_CLIENT_IP_HEADER": s.client_ip_header,
        "SECBRIEF_TRUSTED_PROXIES": ",".join(map(str, s.trusted_proxies)),
        "SECBRIEF_NVD_API_KEY": "",
    }
    table = readme_table()
    for var, value in expected.items():
        assert table[var] == str(value), (var, table[var], value)
    # The two settings read straight from the environment in __main__.py:
    main = (SRC / "secbrief/__main__.py").read_text(encoding="utf-8")
    assert 'environ.get("SECBRIEF_PORT", "8080")' in main and table["SECBRIEF_PORT"] == "8080"
    assert 'environ.get("SECBRIEF_HOST", "127.0.0.1")' in main
    assert table["SECBRIEF_HOST"].startswith("127.0.0.1")


def test_compose_passes_every_operator_setting_and_nothing_undocumented() -> None:
    documented = set(readme_table())
    assert compose_vars() == documented - IMAGE_FIXED
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert re.findall(r"SECBRIEF_[A-Z_]+: \$\{SECBRIEF_[A-Z_]+:-\}", compose).__len__() == len(
        compose_vars()
    )
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    for var in IMAGE_FIXED & set(VAR.findall(dockerfile)):
        assert var in documented


def test_the_values_documented_as_defaults_are_accepted_and_empty_means_default() -> None:
    """Compose passes empty strings for unset variables; every one must validate as 'use the default'."""
    empty = dict.fromkeys(compose_vars(), "")
    assert Settings.from_env(empty) == Settings.from_env({})


def test_readme_warns_against_publishing_port_8080() -> None:
    assert "## Never publish port 8080" in README
    section = README.split("## Never publish port 8080")[1].split("\n## ")[0]
    assert "Never publish port 8080" in section and "127.0.0.1:8080:8080" in section
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert '"127.0.0.1:8080:8080"' in compose and "0.0.0.0:8080" not in compose


def test_readme_has_every_required_section() -> None:
    headings = set(re.findall(r"^#{2,3} (.+)$", README, flags=re.M))
    for needed in (
        "Quick start",
        "Never publish port 8080",
        "Configuration",
        "API keys",
        "Putting it on the internet",
        "Reference setup: Cloudflare Tunnel",
        "Any other reverse proxy (Caddy, Nginx, Traefik, ...)",
        "Customising feeds and lifecycle data",
        "News feeds: `/data/feeds.yaml`",
        "Lifecycle data: `/data/lifecycle-overrides.yaml`",
        "Product aliases: `/data/aliases.yaml`",
        "Backup and restore",
        "What can be rebuilt",
        "Back up",
        "Restore",
        "Rebuild from scratch",
        "Rolling back to an older version",
        "Raspberry Pi",
        "Operating",
        "Development",
        "Licence",
    ):
        assert needed in headings, needed
    assert "SSD" in README.split("## Raspberry Pi")[1].split("\n## ")[0]
    backup = README.split("## Backup and restore")[1].split("\n## ")[0]
    for kept in (
        "feeds.yaml",
        "lifecycle-overrides.yaml",
        "aliases.yaml",
        "secbrief.db*",
        "downgrade",
    ):
        assert kept in backup, (
            kept
        )  # the owner-authored files, the rebuild and the rollback (§11.1, §16.5)
    assert "NVD" in README.split("## API keys")[1].split("\n## ")[0]


def test_readme_links_point_at_files_that_exist() -> None:
    for target in re.findall(r"\]\((?!https?://|#|mailto:)([^)\s]+)\)", README):
        assert (ROOT / target.split("#")[0]).exists(), target


def test_documented_docker_commands_use_the_real_service_name() -> None:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    (service,) = compose["services"]  # exactly one service, as the design requires
    assert service == "secbrief"
    blocks = re.findall(r"^```\w*\n(.*?)^```$", README, flags=re.S | re.M)
    commands = [ln for b in blocks for ln in b.splitlines() if ln.startswith("docker compose ")]
    assert len(commands) >= 8  # the quick start, backup and restore steps are all there
    for cmd in (c for c in commands if re.match(r"docker compose (exec|run|cp)\b", c)):
        assert "secbrief" in cmd, cmd


def test_the_documented_backup_command_uses_functions_that_exist() -> None:
    cmd = next(
        c for c in re.findall(r"python -c \"(from pathlib[^\"]+)\"", README) if "backup" in c
    )
    module, names = re.search(r"from (secbrief[\w.]+) import ([\w, ]+);", cmd).groups()  # type: ignore[union-attr]
    for name in (n.strip() for n in names.split(",")):
        assert hasattr(importlib.import_module(module), name), name


def test_no_proxy_or_tunnel_configuration_is_shipped() -> None:
    """Design-v1 §13.1.1: reverse proxy, TLS and tunnel setups are documentation only."""
    banned_names = re.compile(
        r"(caddyfile|nginx.*\.conf|traefik.*\.ya?ml|haproxy.*\.cfg|cloudflared.*|.*\.pem|.*\.crt)$",
        re.I,
    )
    skip = {
        ".git",
        ".venv",
        "node_modules",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".playwright-mcp",
        ".remember",
    }
    found = [
        str(p.relative_to(ROOT))
        for p in ROOT.rglob("*")
        if p.is_file()
        and not (set(p.relative_to(ROOT).parts) & skip)
        and banned_names.match(p.name)
    ]
    assert found == []
    for shipped in ("docker-compose.yml", "Dockerfile"):
        text = (ROOT / shipped).read_text(encoding="utf-8").lower()
        assert not re.search(r"cloudflared|caddy|traefik|nginx|certbot|letsencrypt", text), shipped
