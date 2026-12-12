"""Keyword eligibility for NVD keyword search (Design-v2 §7.10).

Rules: trimmed and whitespace-collapsed, 2-64 characters, at most 4 words, only letters, digits,
space, '.', '-' and '_'. The lower-cased form is the cache key. A CVE id is not a keyword. The
connector re-checks with the same function, so no other string can reach an upstream URL."""

import re

from secbrief.cve_id import normalise_cve_id

MIN_LEN, MAX_LEN, MAX_WORDS = 2, 64, 4
_ALLOWED = re.compile(r"^[A-Za-z0-9 ._-]+$")  # explicit ASCII: \w and \d also match other scripts


def check_keyword(raw: str) -> tuple[str | None, str | None]:
    """(normalised keyword, None) when eligible, else (None, short explanation for the visitor)."""
    kw = " ".join(raw.split()).lower()
    if normalise_cve_id(kw):
        return None, "That is a CVE id: use the lookup box on the home page."
    if not MIN_LEN <= len(kw) <= MAX_LEN:
        return None, f"Keyword search needs {MIN_LEN} to {MAX_LEN} characters."
    if len(kw.split()) > MAX_WORDS:
        return None, f"Keyword search accepts at most {MAX_WORDS} words."
    if not _ALLOWED.match(kw):
        return None, "Keyword search accepts letters, digits, spaces and . - _ only."
    return kw, None


def normalise_keyword(raw: str) -> str | None:
    return check_keyword(raw)[0]
