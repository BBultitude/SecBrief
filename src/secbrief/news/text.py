"""Plain-text, URL and similarity helpers for the news ingester (Design-v1 §6.5, §9)."""

import html
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import nh3

MAX_DESCRIPTION = 300
MAX_TITLE = 300
MAX_CVES = 50
_WS = re.compile(r"\s+")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_TOKEN = re.compile(r"[a-z0-9]{3,}")
_TRACKING = ("utm_", "fbclid", "gclid", "mc_cid", "mc_eid", "msclkid", "ref_src")


def plain_text(raw: str | None) -> str:
    """Strip all HTML (script/style content included), decode entities, collapse whitespace.
    The result is plain text: templates escape it, so a literal '<' is shown, never executed."""
    if not raw:
        return ""
    stripped = nh3.clean(raw, tags=set(), attributes={}, strip_comments=True)
    return _WS.sub(" ", html.unescape(stripped)).strip()


def truncate(text: str, limit: int = MAX_DESCRIPTION) -> str:
    """At most `limit` characters, cut at a word boundary, with an ellipsis when shortened."""
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    if " " in cut and not text[limit - 1].isspace():
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:.-–—") + "…"


def canonical_url(url: str | None) -> str | None:
    """http(s) URLs only (never javascript: and friends): lower-case scheme and host, tracking
    parameters and the fragment removed. None when the URL is unusable."""
    if not url:
        return None
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname or parts.username:
        return None
    query = urlencode(
        [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
         if not k.lower().startswith(_TRACKING)]
    )  # fmt: skip
    netloc = (parts.hostname or "").lower() + (f":{parts.port}" if parts.port else "")
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", query, ""))


def cve_ids(*texts: str) -> list[str]:
    """Distinct CVE ids mentioned in the texts, upper-cased, in order of appearance."""
    found = dict.fromkeys(m.upper() for t in texts for m in _CVE.findall(t))
    return list(found)[:MAX_CVES]


def title_tokens(title: str) -> frozenset[str]:
    return frozenset(_TOKEN.findall(title.lower()))


def jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def fts_query(q: str) -> str | None:
    """A safe FTS5 MATCH expression for free text: every word becomes a quoted token, so no FTS
    operator, column filter, NEAR, prefix or quote from user input can reach the query. None when
    the text contains no searchable word."""
    words = re.findall(r"\w+", q.lower())[:10]
    return " ".join(f'"{w}"' for w in words) or None
