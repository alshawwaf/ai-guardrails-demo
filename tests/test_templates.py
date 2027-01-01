"""Templates name endpoints as text, so a renamed view breaks them only at run time."""

import re
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parent.parent / "templates"
URL_FOR = re.compile(r"""url_for\(\s*['"]([\w.]+)['"]\s*[,)]""")
ENDPOINT_TEST = re.compile(r"""request\.endpoint\s*(?:==|!=|in|not in)\s*(\[[^\]]*\]|\([^)]*\)|['"][^'"]*['"])""")


def endpoints_named_in(text):
    yield from URL_FOR.findall(text)
    for names in ENDPOINT_TEST.findall(text):
        yield from re.findall(r"""['"]([^'"]+)['"]""", names)


def test_templates_name_only_endpoints_that_exist(app_module):
    known = set(app_module.app.view_functions)
    unknown = {
        "%s: %s" % (path.name, name)
        for path in TEMPLATES.rglob("*.html")
        for name in endpoints_named_in(path.read_text(encoding="utf-8"))
        if name not in known
    }
    assert unknown == set()


def test_endpoint_names_are_found():
    text = """{{ url_for('pages.logs') }} {{ 'active' if request.endpoint in ['a.b', "c"] }}
              {% if request.endpoint == 'd' %} {{ url_for('gateway.' ~ id) }}"""
    assert list(endpoints_named_in(text)) == ["pages.logs", "a.b", "c", "d"]
