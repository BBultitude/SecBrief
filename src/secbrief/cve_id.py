"""CVE ID validation (Design-v1 §7.1)."""

import re

_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_LEN = 40  # bounds pathological digit runs before the regex runs


def normalise_cve_id(raw: str) -> str | None:
    """Upper-cased valid CVE ID, or None."""
    value = raw.strip().upper()
    return value if len(value) <= MAX_LEN and _RE.match(value) else None


def cve_path(cve_id: str) -> str:
    """`/cve/<id>` for an ID that `normalise_cve_id` accepted, rebuilt from its parsed numbers.

    Redirects use this so no request text is ever copied into a `Location` header. Real IDs have a
    four-digit year and a sequence of at least four digits with no extra leading zeros, so they
    come back unchanged.
    """
    _, year, seq = cve_id.split("-")
    return f"/cve/CVE-{int(year):04d}-{int(seq):04d}"
