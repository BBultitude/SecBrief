"""Allow-list HTML sanitiser for vendor text (links, lists, code, emphasis only)."""

import nh3
from markupsafe import Markup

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
