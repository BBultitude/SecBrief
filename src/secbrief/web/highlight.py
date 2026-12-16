"""Search-term highlighting (Design-v3 §7.1, §10; N3-14).

The text is HTML-escaped first, then matches are wrapped in `<mark>`. Nothing but `<mark>` is ever
added, and character references the escaping produced (`&amp;`, `&#39;`) are skipped so a search for
`amp` cannot break them."""

import re
from collections.abc import Iterable

from markupsafe import Markup, escape

_ENTITY = r"&#?\w+;"


def terms_of(alternatives: Iterable[Iterable[str]]) -> tuple[str, ...]:
    """Distinct words of every alternative, longest first (a long term wins over its prefix)."""
    return tuple(sorted({w for alt in alternatives for w in alt}, key=lambda w: (-len(w), w)))


def highlight(text: str | None, terms: Iterable[str]) -> Markup:
    """`text` escaped, with each token that starts with a search term marked (term part only)."""
    safe = str(escape(text or ""))
    words = [re.escape(t) for t in terms if t]
    if not words or not safe:
        return Markup(safe)  # noqa: S704  # nosec B704  # already escaped above
    pattern = re.compile(rf"({_ENTITY})|(?<!\w)({'|'.join(words)})", re.IGNORECASE)
    marked = pattern.sub(lambda m: m.group(1) or f"<mark>{m.group(2)}</mark>", safe)
    return Markup(marked)  # noqa: S704  # nosec B704  # escaped text plus our own <mark> tags
