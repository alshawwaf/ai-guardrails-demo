"""Rules every stylesheet, script and template has to keep, checked on the source files."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
STATIC = ROOT / "static"
VENDOR = STATIC / "vendor"
JS = STATIC / "js"
TEMPLATES = ROOT / "templates"

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")


def text(path):
    return path.read_text(encoding="utf-8")


def own_files(folder, pattern):
    return sorted(p for p in folder.rglob(pattern) if VENDOR not in p.parents)


def without_comments(css):
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def ids(path):
    return path.relative_to(ROOT).as_posix()


# ---- third-party files --------------------------------------------------------


def test_vendor_files_are_the_pinned_ones():
    listed = dict(reversed(line.split(maxsplit=1)) for line in re.findall(r"^[0-9a-f]{64}  \S+$", text(VENDOR / "README.md"), re.M))
    present = {p.relative_to(VENDOR).as_posix() for p in VENDOR.rglob("*") if p.is_file()} - {"README.md", ".gitattributes"}
    assert set(listed) == present
    for name, digest in listed.items():
        assert hashlib.sha256((VENDOR / name).read_bytes()).hexdigest() == digest, name


def test_pages_load_nothing_from_another_host():
    load = re.compile(
        r"""(?:<(?:script|link|img|iframe|source)\b[^>]*?(?:src|href)=["']|url\(["']?|@import\s+(?:url\()?["']|"""
        r"""\bfrom\s+["']|\bimport\(["']|\bfetch\(["'])\s*(?:https?:)?//""",
        re.I,
    )
    files = own_files(TEMPLATES, "*.html") + own_files(STATIC, "*.css") + own_files(JS, "*.js")
    assert [ids(p) for p in files if load.search(text(p))] == []


def test_every_picture_is_used():
    named = "".join(text(p) for p in own_files(TEMPLATES, "*.html") + own_files(STATIC, "*.css") + own_files(JS, "*.js"))
    pictures = [p for suffix in ("png", "svg", "jpg", "webp", "ico") for p in own_files(STATIC, "*." + suffix)]
    assert [ids(p) for p in pictures if p.name not in named] == []


def test_the_icon_of_the_tab_is_small_and_square():
    data = (STATIC / "favicon.png").read_bytes()
    assert data[16:20] == data[20:24] and len(data) < 10_000  # width and height in the PNG header


def test_class_names_of_a_page_are_its_own():
    """A plain name in two page files, or a bare element of a shared component, breaks when both are loaded."""
    css = {path.name: without_comments(text(path)) for path in own_files(STATIC / "css/pages", "*.css")}
    assert [name for name, rules in css.items() if re.search(r"(?m)^\s*\.scenario\b", rules)] == ["playground.css"]
    assert [name for name, rules in css.items() if re.search(r"(?m)^\s*\.dialog ul\b", rules)] == []


def test_words_do_not_fade():
    """Opacity makes the contrast of a text worse than its colours say. Busy content may fade for a moment."""
    found = []
    for path in own_files(STATIC / "css", "*.css"):
        for selector, body in re.findall(r"([^{}]*)\{([^{}]*)\}", without_comments(text(path))):
            if re.search(r"opacity:\s*0?\.\d", body) and not re.search(r"aria-busy|\.icon|switch__track|:disabled", selector):
                found.append(selector.strip())
    assert found == []


def test_sizes_that_are_defined_are_used():
    sheets = "".join(without_comments(text(path)) for path in own_files(STATIC / "css", "*.css"))
    spaces = set(re.findall(r"(--(?:sp|fs|radius)-[\w-]+)\s*:", sheets))
    assert {name for name in spaces if "var(%s)" % name not in sheets} == set()


def test_stripes_are_drawn_on_paper():
    """Chromium leaves a repeating gradient out of a printed page, so a failed result looked empty there."""
    assert [ids(p) for p in own_files(STATIC / "css", "*.css") if "repeating-linear-gradient" in without_comments(text(p))] == []


# ---- CSS ------------------------------------------------------------------------


@pytest.mark.parametrize("path", own_files(STATIC / "css", "*.css"), ids=ids)
def test_colours_only_in_the_tokens(path):
    if path.name == "tokens.css":
        return
    css = without_comments(text(path))
    assert re.findall(r"#[0-9a-fA-F]{3,8}\b(?=[^{}]*[;}])|\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch)\([^)]*\)", css) == []
    assert re.findall(r":[^;{}]*\b(?:white|black|red|green|blue|gray|grey|orange|yellow|purple|pink)\b[^;{}]*;", css) == []


@pytest.mark.parametrize("path", own_files(STATIC / "css", "*.css"), ids=ids)
def test_important_only_where_it_must_win(path):
    css = without_comments(text(path))
    css = re.sub(r"@media \(prefers-reduced-motion: reduce\)\s*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}", "", css)
    for selector, body in re.findall(r"([^{}]*)\{([^{}]*)\}", css):
        if "!important" in body:
            assert re.search(r"\.hidden|\[hidden\]|\.sr-only", selector), selector.strip()


@pytest.mark.parametrize("path", own_files(STATIC / "css", "*.css"), ids=ids)
def test_every_rule_is_in_a_cascade_layer(path):
    """One file without a layer would beat every component."""
    assert outside_of_layers(without_comments(text(path))) == []


def outside_of_layers(css):
    """The top-level statements that are neither in a layer nor a font or a layer statement."""
    found, start, depth = [], 0, 0
    for end, char in enumerate(css):
        depth += {"{": 1, "}": -1}.get(char, 0)
        if depth == 0 and char in ";}":
            found.append(css[start : end + 1].strip())
            start = end + 1
    found.append(css[start:].strip())
    allowed = re.compile(r"@layer\b|@font-face\b|@import\b[^;]*\blayer\(")
    return [statement for statement in found if statement and not allowed.match(statement)]


def test_a_rule_after_a_layer_is_noticed():
    assert outside_of_layers("@layer base; @layer base { a { top: 0 } } b { top: 0 }") == ["b { top: 0 }"]
    assert outside_of_layers('@import url("x.css");') == ['@import url("x.css");']


def test_tokens_that_are_used_exist():
    defined = set()
    for path in own_files(STATIC / "css", "*.css"):
        defined |= set(re.findall(r"(--[\w-]+)\s*:", text(path)))
    for path in own_files(STATIC / "css", "*.css"):
        used = set(re.findall(r"var\((--[\w-]+)\s*\)", without_comments(text(path))))
        assert used - defined == set(), ids(path)


def test_both_themes_define_the_same_colours():
    css = without_comments(text(STATIC / "css/tokens.css"))
    light = set(re.findall(r"(--[\w-]+)\s*:", css.split('[data-theme="light"]', 1)[1].split("}", 1)[0]))
    dark = set(re.findall(r"(--[\w-]+)\s*:", css.split('[data-theme="light"]', 1)[0]))
    assert light and light <= dark


# ---- templates --------------------------------------------------------------------


@pytest.mark.parametrize("path", sorted(TEMPLATES.rglob("*.html")), ids=ids)
def test_templates_have_no_inline_code(path):
    """The content security policy makes the browser ignore it."""
    html = text(path)
    assert not re.search(r"\sstyle=", html)
    assert not re.search(r"\son(?:click|change|submit|load|input)=", html)
    assert "<style" not in html
    assert not re.search(r"<script(?![^>]*\b(?:src=|type=\"application/json\"))", html)


@pytest.mark.parametrize("path", own_files(JS, "*.js"), ids=ids)
def test_scripts_write_no_style_attribute(path):
    """element.style works under the content security policy, style="" in HTML does not."""
    assert not re.search(r"\bstyle=[\"'$]|setAttribute\([\"']style", text(path))


def test_every_page_names_a_module_that_exists():
    pages = set(re.findall(r"^  (\w+): \(\) => import\(\"\./pages/\1\.js\"\)", text(JS / "main.js"), re.M))
    named = set()
    for path in TEMPLATES.rglob("*.html"):
        named |= set(re.findall(r"{% block page %}(\w+){% endblock %}", text(path)))
    assert named == pages
    for page in pages:
        assert re.search(r"^export (?:async )?function init\(", text(JS / "pages" / (page + ".js")), re.M), page


# ---- scripts ----------------------------------------------------------------------


@pytest.mark.parametrize("path", [p for d in ("core", "domain", "components") for p in own_files(JS / d, "*.js")], ids=ids)
def test_components_never_build_html_from_strings(path):
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function", text(path))


def test_imports_point_to_files_and_names_that_exist():
    """A wrong name in an import stops the whole page, and node --check does not see it."""
    statement = re.compile(r"(?:import|export)\s*\{([^}]*)\}\s*from\s*[\"'](\.[^\"']+)[\"']")
    for path in own_files(JS, "*.js"):
        for names, target in statement.findall(text(path)):
            module = (path.parent / target).resolve()
            assert module.is_file(), "%s: %s" % (ids(path), target)
            source = text(module)
            for name in (part.split(" as ")[0].strip() for part in names.split(",") if part.strip()):
                exported = re.search(r"export\s+(?:async\s+)?(?:const|let|function|class)\s+%s\b" % re.escape(name), source)
                exported = exported or re.search(r"export\s*\{[^}]*\b%s\b[^}]*\}" % re.escape(name), source)
                assert exported, "%s imports %s, which %s does not export" % (ids(path), name, target)


@needs_node
def test_scripts_parse():
    for path in own_files(JS, "*.js"):
        done = subprocess.run([NODE, "--check", str(path)], capture_output=True, text=True, encoding="utf-8")
        assert done.returncode == 0, done.stderr


@needs_node
def test_node_unit_tests():
    files = [str(p) for p in sorted(Path(__file__).parent.glob("*.test.mjs"))]
    done = subprocess.run([NODE, "--test", *files], capture_output=True, text=True, encoding="utf-8", cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
