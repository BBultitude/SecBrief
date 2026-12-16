"""TASK-039: no test file mixes a hard-coded "now" with the real clock.

The fixed instant lives once in helpers.FIXED_NOW (shared `clock` fixture). A test that genuinely
needs the real clock says so with a `# real-clock:` comment on or just above the line.
"""

import re
from pathlib import Path

TESTS = Path(__file__).parent
FILES = [
    "test_distro.py",
    "test_news.py",
    "test_msrc.py",
    "test_cve_connectors.py",
    "test_linux_families.py",
    "test_keyword.py",
    "test_redhat.py",
]
BANNED = re.compile(r"datetime\(2026|2026-12-12|datetime\.now\(")


def offenders() -> list[str]:
    found = []
    for name in FILES:
        lines = (TESTS / name).read_text().splitlines()
        for i, line in enumerate(lines):
            marked = "real-clock:" in line or (i > 0 and "real-clock:" in lines[i - 1])
            if BANNED.search(line) and not marked:
                found.append(f"{name}:{i + 1}: {line.strip()}")
    return found


def test_no_hard_coded_now_in_the_clock_sensitive_test_files() -> None:
    assert offenders() == []
