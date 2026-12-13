"""Allow-list HTML sanitiser for vendor text (links, lists, code, emphasis only)."""

import html
import re

import nh3
from markupsafe import Markup, escape

ALLOWED_TAGS = {
    "a",
    "p",
    "br",
    "ul",
    "ol",
    "li",
    "code",
    "pre",
    "em",
    "strong",
    "b",
    "i",
    "blockquote",
}


def sanitise_html(text: str) -> str:
    return nh3.clean(
        text,
        tags=ALLOWED_TAGS,
        attributes={"a": {"href"}},
        url_schemes={"http", "https", "mailto"},
        link_rel="noopener noreferrer nofollow",
        strip_comments=True,
    )


def vendor_html(text: str | None) -> Markup:
    """Jinja filter: `{{ vendor_text|vendor_html }}`. Output is safe to embed."""
    return Markup(sanitise_html(text or ""))  # noqa: S704  # nosec B704 - input sanitised by the nh3 allow-list above


def plain_text(text: str | None) -> str:
    """Jinja filter for plain-text upstream text (CVE.org, NVD, KEV).

    Some CNAs send HTML entities such as `&nbsp;` inside plain text. Decode them once; the
    template then escapes the result as usual, so this adds no markup.
    """
    return html.unescape(text or "")


_FENCE = re.compile(r"```[^\n`]*\n(.*?)\n?```", re.DOTALL)
_INLINE = re.compile(r"`([^`\n]+)`")


def _inline(chunk: str) -> str:
    return _INLINE.sub(lambda m: f"<code>{m.group(1)}</code>", str(escape(chunk)))


def plain_code(text: str | None) -> Markup:
    """Jinja filter for vendor text that is plain, not HTML (Red Hat's, for example).

    Some of it is Markdown-style: `inline code` and fenced blocks. Everything is HTML-escaped
    first, then only those two patterns become <code> and <pre>; `.desc` keeps line breaks.
    """
    text, out, pos = text or "", [], 0
    for m in _FENCE.finditer(text):
        before = text[pos : m.start()]
        out.append(_inline((before.lstrip("\n") if pos else before).rstrip("\n")))
        out.append(f'<pre tabindex="0"><code>{escape(m.group(1))}</code></pre>')
        pos = m.end()
    out.append(_inline(text[pos:].lstrip("\n") if pos else text))
    return Markup("".join(out))  # noqa: S704  # nosec B704 - every text part is escaped above
