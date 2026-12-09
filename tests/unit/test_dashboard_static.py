"""The dashboard renders attacker-influenced audit data: keep it free of HTML-injection sinks."""

from importlib import resources


def _read(name: str) -> str:
    return resources.files("agentwall.dashboard").joinpath("static", name).read_text()


def test_no_html_sinks_in_ui():
    js = _read("app.js")
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                 "setTimeout(\"", "javascript:"):
        assert sink not in js, sink


def test_no_inline_script_or_remote_assets():
    html = _read("index.html")
    assert "<script>" not in html and "onload=" not in html and "http" not in html.replace("http-equiv", "")
    assert "{{CSRF}}" in html
    assert "@import" not in _read("style.css") and "url(" not in _read("style.css")
