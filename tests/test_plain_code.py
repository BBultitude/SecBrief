"""`plain_code`: Markdown-style code in plain-text vendor text is shown as code, and nothing else becomes markup."""

from secbrief.web.sanitise import plain_code

RED_HAT = (
    "1. Bind to `127.0.0.1` in `vite.config.js`:\n```javascript\nexport default {\nserver: {\nhost: '127.0.0.1'\n}\n}\n```\n"
    "2. Close the port:\n```bash\nsudo firewall-cmd --reload\n```\nCaveats: none."
)


def test_inline_and_fenced_code_become_code_elements() -> None:
    html = str(plain_code(RED_HAT))
    assert "<code>127.0.0.1</code>" in html and "<code>vite.config.js</code>" in html
    assert html.count("<pre") == 2 and "```" not in html
    assert "<code>export default {\nserver: {\nhost: &#39;127.0.0.1&#39;\n}\n}</code>" in html
    assert (
        "<code>sudo firewall-cmd --reload</code></pre>\nCaveats: none." not in html
    )  # no stray blank line
    assert "</pre>Caveats: none." in html


def test_html_in_the_text_and_inside_code_is_escaped() -> None:
    html = str(
        plain_code("<script>alert(1)</script> and `<b>x</b>`\n```\n<img src=x onerror=1>\n```")
    )
    assert "<script" not in html and "<img" not in html and "<b>" not in html
    assert "<code>&lt;b&gt;x&lt;/b&gt;</code>" in html and "&lt;img src=x onerror=1&gt;" in html


def test_plain_text_and_none_pass_through() -> None:
    assert str(plain_code("line one\nline two")) == "line one\nline two"
    assert str(plain_code(None)) == ""
    assert str(plain_code("an unclosed `tick")) == "an unclosed `tick"


def test_plain_text_decodes_entities_once_and_adds_no_markup() -> None:
    from secbrief.web.sanitise import plain_text

    assert plain_text("could&nbsp;result in root &amp; more") == "could\xa0result in root & more"
    assert plain_text("&lt;script&gt;") == "<script>"  # the template escapes this again on output
    assert plain_text(None) == ""


def test_no_stray_blank_lines_around_consecutive_blocks() -> None:
    html = str(plain_code("a\n```\none\n```\nb\n```\ntwo\n```\nc"))
    assert (
        html
        == 'a<pre tabindex="0"><code>one</code></pre>b<pre tabindex="0"><code>two</code></pre>c'
    )
