"""TASK-021: the stylesheet's colour tokens meet WCAG 2.1 AA in both themes, and it stays CSP-safe.

The tokens are read from `app.css` (dark in `:root`, light in `:root[data-theme="light"]`), so
changing a colour that breaks contrast fails here instead of being found by eye.
"""

import re
from pathlib import Path

import pytest

STATIC = Path(__file__).parents[1] / "src/secbrief/web/static"
CSS = (STATIC / "app.css").read_text(encoding="utf-8")
ACCENTS = ("red", "blue", "purple", "orange", "green")


def tokens(block: str) -> dict[str, str]:
    return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b", block))


LIGHT_BLOCK = ':root[data-theme="light"]'


def themes() -> dict[str, dict[str, str]]:
    dark, _, rest = CSS.partition(LIGHT_BLOCK)
    light = rest.split("*, *::before")[0]
    return {"dark": tokens(dark), "light": {**tokens(dark), **tokens(light)}}


def rgb(hex_: str) -> tuple[float, float, float]:
    h = hex_.lstrip("#")
    return tuple(int(h[i : i + 2], 16) / 255 for i in (0, 2, 4))  # type: ignore[return-value]


def mix(fg: str, bg: str, pct: float) -> str:
    """`color-mix(in srgb, fg pct%, bg)` as a hex colour."""
    a, b = rgb(fg), rgb(bg)
    return "#" + "".join(
        f"{round((x * pct + y * (1 - pct)) * 255):02x}" for x, y in zip(a, b, strict=True)
    )


def luminance(hex_: str) -> float:
    def lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (lin(c) for c in rgb(hex_))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def ratio(a: str, b: str) -> float:
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def surfaces(t: dict[str, str]) -> dict[str, str]:
    """Every background text can sit on: the base surfaces and the tinted notices, rows and panels."""
    out = {"bg": t["bg"], "card": t["card"], "card-2": t["card-2"]}
    out["platform-family"] = mix(t["bg"], t["card"], 0.55)
    for name in ACCENTS:
        out[f"card+{name}10"] = mix(t[name], t["card"], 0.10)
        out[f"bg+{name}10"] = mix(t[name], t["bg"], 0.10)
    out["row-hover"] = mix(t["blue"], t["bg"], 0.06)
    return out


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_body_text_meets_aa_on_every_surface(theme: str) -> None:
    t = themes()[theme]
    for sname, surface in surfaces(t).items():
        for fg in ("text", "muted", "link"):
            assert ratio(t[fg], surface) >= 4.5, (theme, fg, sname, ratio(t[fg], surface))


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_accent_text_meets_aa_on_the_surfaces_it_is_used_on(theme: str) -> None:
    t = themes()[theme]
    s = surfaces(t)
    for name in ACCENTS:
        for sname in ("bg", "card", "card-2", f"card+{name}10", f"bg+{name}10", "platform-family"):
            assert ratio(t[name], s[sname]) >= 4.5, (theme, name, sname, ratio(t[name], s[sname]))


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_button_text_meets_aa(theme: str) -> None:
    t = themes()[theme]
    assert ratio(t["btn-text"], t["btn-bg"]) >= 4.5
    # the outlined secondary buttons use body text on the card or page background
    assert ratio(t["btn-bg"], t["bg"]) >= 3.0  # the red button's edge is visible against the page


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_primary_button_hover_keeps_aa(theme: str) -> None:
    # the hover used to be `filter: brightness(1.12)`, which took white-on-red below 4.5:1 in dark
    t = themes()[theme]
    assert ratio(t["btn-text"], t["btn-bg-hover"]) >= 4.5, ratio(t["btn-text"], t["btn-bg-hover"])
    assert "brightness(" not in CSS


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_chip_text_meets_aa_on_its_own_tint(theme: str) -> None:
    t = themes()[theme]
    fill = int(re.search(r"--chip-fill:\s*(\d+)%", CSS).group(1)) / 100  # type: ignore[union-attr]
    for surface in ("bg", "card", "card-2"):
        for name in (*ACCENTS, "muted"):
            tinted = mix(t[name], t[surface], fill)
            assert ratio(t[name], tinted) >= 4.5, (theme, name, surface, ratio(t[name], tinted))


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_non_text_elements_meet_3_to_1(theme: str) -> None:
    t = themes()[theme]
    for surface in ("bg", "card", "card-2"):  # panels and collapsible group headers sit on card-2
        assert ratio(t["focus"], t[surface]) >= 3.0, (theme, "focus ring", surface)
        assert ratio(t["field-border"], t[surface]) >= 3.0, (theme, "input border", surface)
        assert ratio(t["link"], t[surface]) >= 3.0, (theme, "group chevron", surface)


def test_both_themes_define_every_token_the_dark_theme_does() -> None:
    all_tokens = themes()
    assert set(all_tokens["dark"]) == set(all_tokens["light"])
    assert {
        "bg",
        "card",
        "text",
        "muted",
        "link",
        "focus",
        "red",
        "blue",
        "purple",
        "orange",
        "btn-bg",
    } <= set(all_tokens["dark"])


def test_stylesheet_is_csp_safe_and_self_contained() -> None:
    assert "@import" not in CSS and "@font-face" not in CSS
    assert not re.search(r"url\(\s*['\"]?(https?:)?//", CSS)  # no external assets or fonts
    assert not re.search(r"url\(\s*['\"]?data:", CSS)
    # dark is the default for everyone; light only through the toggle (TASK-028)
    assert LIGHT_BLOCK in CSS and "color-scheme: dark" in CSS and "prefers-color-scheme" not in CSS


def test_no_template_or_script_uses_inline_styles() -> None:
    root = Path(__file__).parents[1] / "src/secbrief/web"
    for path in [*root.glob("templates/**/*.html"), *STATIC.glob("*.js")]:
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"""\sstyle\s*=""", text), path
        assert ".style." not in text and 'setAttribute("style"' not in text, path


def test_stylesheet_has_exactly_two_palettes_and_no_media_query_palette() -> None:
    """TASK-048: System is resolved by theme.js into data-theme, so the CSS needs only dark and light."""
    assert len(re.findall(r"^\s*--bg:", CSS, re.M)) == 2
    assert "prefers-color-scheme" not in CSS


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_search_highlight_meets_aa(theme: str) -> None:
    """TASK-046: `mark` is --text on 30% --orange over --card (the CSS rule), in both palettes."""
    t = themes()[theme]
    assert "color-mix(in srgb, var(--orange) 30%, var(--card))" in CSS
    assert ratio(t["text"], mix(t["orange"], t["card"], 0.30)) >= 4.5
