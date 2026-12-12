"""CVE ID validation (Design-v1 §7.1)."""

import re

_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_LEN = 40  # bounds pathological digit runs before the regex runs


def normalise_cve_id(raw: str) -> str | None:
    """Upper-cased valid CVE ID, or None."""
    value = raw.strip().upper()
    return value if len(value) <= MAX_LEN and _RE.match(value) else None
