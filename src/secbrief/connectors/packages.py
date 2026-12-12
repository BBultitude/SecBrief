"""Small helpers for turning many binary packages into one readable line."""

import re

_NVR = re.compile(r"^(?P<name>.+)-(?P<vr>[^-]+-[^-]+)$")  # name-version-release


def split_nvr(nvr: str) -> tuple[str, str | None]:
    """('openssh-clients', '9.6p1-150600.6.3.1') from 'openssh-clients-9.6p1-150600.6.3.1';
    (nvr, None) when it does not look like name-version-release."""
    m = _NVR.match(nvr)
    return (m["name"], m["vr"]) if m else (nvr, None)


def join_names(names: set[str], limit: int = 6) -> str:
    """'a, b, c and 4 more' with a stable order and a bounded length."""
    ordered = sorted(names)
    shown = ", ".join(ordered[:limit])
    return shown + (f" and {len(ordered) - limit} more" if len(ordered) > limit else "")
