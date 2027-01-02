"""The documents name only what exists: links, settings, make targets and files.

A reader copies commands from them. These tests read the Markdown files of the repository
and compare them with the files, the Makefile and .env.example.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import html
import json
import re
import runpy
import shutil
import subprocess
from pathlib import Path
from urllib.parse import unquote

import pytest

from aiguard.cli.args import build_parser

ROOT = Path(__file__).resolve().parent.parent

# Names in capitals that are not settings of the app.
NOT_SETTINGS = {
    "RUN_E2E": "a switch of the browser tests",
    "OLLAMA_HOST": "a setting of Ollama itself",
    "REQUESTS_CA_BUNDLE": "read by the Python package requests",
    "SSL_CERT_FILE": "read by OpenSSL",
    "DOCKER_DEFAULT_PLATFORM": "read by Docker",
    "NO_COLOR": "a convention of command lines",
    "NODE_EXTRA_CA_CERTS": "read by Node.js",
    "YOUR_PASSWORD": "the reader puts a value here",
    "PLAN_ID": "the reader puts a value here",
    "PROJECT_ID": "the reader puts a value here",
    "AIGUARD_GUARD_KEY": "an example: the reader chooses the name",
    "AIGUARD_MGMT_KEY": "an example: the reader chooses the name",
}
# Files a document may name although they are not in the repository.
NOT_FILES = {
    "guardrails/providers/yours.py": "the reader writes it",
    "static/js/pages/NAME.js": "the reader writes it",
    "certs/*.crt": "the reader puts it there",
    "certs/outbound-ca.crt": "the reader puts it there",
    "results.json": "the reader names it",
    "state.json": "the aiguard command line writes it",
    "reports/": "the aiguard command line makes this folder",
    "dist/chart.umd.min.js": "the path in the npm package",
}
# What an update removed. Only the texts for that update name it, and it must be gone.
REMOVED_FILES = {"data/triggers.json", "docker-compose-dev.yml", "scripts/backup_db.py", "scripts/start_production.sh",
                 "scripts/warmup_models.py", "docs/PRODUCTION.md", "docs/PRODUCTION_GUIDE.md", "docs/DEVELOPER_GUIDE.md",
                 "demo_guides/"}
REMOVED_SETTINGS = {"GUNICORN_WORKERS", "GUNICORN_BIND"}
# Folders that the running app or the reader fills: their files are not in the repository.
FILLED_LATER = ("instance/", "logs/", "backups/", "models_cache/", "nginx/ssl/", "guardrails-backups/", ".venv/")
FILE_TYPES = ("py", "md", "yml", "yaml", "toml", "json", "js", "mjs", "css", "html", "sh", "conf", "txt", "in", "svg", "png")


def tracked_files():
    """Every file of the repository, also one that is not committed yet."""
    if shutil.which("git") and (ROOT / ".git").exists():
        listed = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"],
                                cwd=str(ROOT), capture_output=True, text=True, check=True).stdout.splitlines()
        return [name for name in listed if (ROOT / name).is_file()]
    skipped = {".venv", "node_modules", ".git", "__pycache__"}
    return [path.relative_to(ROOT).as_posix() for path in ROOT.rglob("*")
            if path.is_file() and not skipped & set(path.relative_to(ROOT).parts)]


FILES = tracked_files()


DOCUMENTS = sorted(name for name in FILES if name.endswith(".md"))
# These name buttons and pages of the app in bold.
WALK_THROUGHS = [name for name in DOCUMENTS if name == "docs/DEMO.md" or name.startswith("docs/guides/")]
each_document = pytest.mark.parametrize("name", DOCUMENTS)


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Taking a document apart
# ---------------------------------------------------------------------------

FENCE = re.compile(r"^[ \t]*(```+|~~~+)[^\n]*\n(.*?)^[ \t]*\1[ \t]*$", re.M | re.S)
INLINE = re.compile(r"(`+)(.+?)\1", re.S)


def without_code(text):
    return INLINE.sub("", FENCE.sub("", text))


def code(text):
    """The content of every code block and every piece of inline code."""
    blocks = [match.group(2) for match in FENCE.finditer(text)]
    return blocks + [match.group(2) for match in INLINE.finditer(FENCE.sub("", text))]


def links(text):
    """The targets of links and images, in Markdown and in HTML."""
    text = without_code(text)
    yield from re.findall(r"\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)", text)
    yield from re.findall(r"^\[[^\]]+\]:\s*(\S+)", text, re.M)
    yield from re.findall(r"<(?:a|img|source)\b[^>]*?\b(?:href|src|srcset)=\"([^\"\s]+)", text)


def anchors(text):
    """The ids GitHub gives the headings, and those written in HTML."""
    seen = {}
    for line in re.findall(r"^#{1,6}[ \t]+(.+?)[ \t]*#*$", FENCE.sub("", text), re.M):
        title = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", line).replace("`", "").lower()
        slug = re.sub(r"[^\w\- ]", "", title).replace(" ", "-")
        number = seen.get(slug, 0)
        seen[slug] = number + 1
        yield "%s-%d" % (slug, number) if number else slug
    yield from re.findall(r"<a\s[^>]*?\b(?:id|name)=\"([^\"]+)\"", text)


def link_problem(name, target):
    """Why a link of a document does not work, or None. Other sites are not asked."""
    if re.match(r"[a-z][a-z0-9+.-]*:", target, re.I):
        return None
    path, _, anchor = unquote(target).partition("#")
    page = (ROOT / name).parent / path if path else ROOT / name
    if path.startswith("/") or not page.exists():
        return "there is no %s" % path
    if anchor and page.suffix == ".md" and anchor not in set(anchors(page.read_text(encoding="utf-8"))):
        return "%s has no heading #%s" % (path or name, anchor)
    return None


def named_paths(text):
    """Pieces of code that look like a file or a folder of this repository."""
    top = {name.split("/")[0] for name in FILES if "/" in name}
    for piece in code(text):
        for token in re.split(r"[\s\"'()=,;]+", piece):
            token = re.sub(r"^\./", "", token).rstrip(".:")
            if not re.fullmatch(r"[\w.*-]+(/[\w.*-]+)*/?", token) or token.startswith(FILLED_LATER):
                continue
            is_file = re.search(r"[\w*]\.(%s)$" % "|".join(FILE_TYPES), token)
            is_folder = token.endswith("/") or ("/" in token and token.split("/")[0] in top)
            if is_file or is_folder:
                yield token


def exists(token, name):
    """True for a path from the root, from the document, or the end of a path (runs/store.py)."""
    if any((folder / token).exists() for folder in (ROOT, (ROOT / name).parent)):
        return True
    if token.endswith("/"):
        return any(("/" + path).find("/" + token) >= 0 for path in FILES)
    return any(fnmatch.fnmatchcase(path, pattern) for path in FILES for pattern in (token, "*/" + token))


# ---------------------------------------------------------------------------
# Every document
# ---------------------------------------------------------------------------


@each_document
def test_links_and_images_work(name):
    found = {target: link_problem(name, target) for target in links(read(name))}
    assert {target: problem for target, problem in found.items() if problem} == {}


@each_document
def test_named_files_exist(name):
    gone = REMOVED_FILES if name in ("CHANGELOG.md", "docs/MOVE_DATA.md") else set()
    missing = sorted({token for token in named_paths(read(name)) if not exists(token, name)} - set(NOT_FILES) - gone)
    assert missing == []


@each_document
def test_no_long_dashes(name):
    assert re.findall("[\u2013\u2014]", read(name)) == []


@each_document
def test_links_to_other_repositories_of_the_owner_are_not_used(name):
    """Some of them are private, and a reader would get an error page."""
    owned = set(re.findall(r"github(?:usercontent)?\.com/alshawwaf/([\w.-]+)", read(name)))
    assert {repository.removesuffix(".git") for repository in owned} <= {"ai-guardrails-demo"}


@each_document
def test_make_targets_exist(name):
    targets = set(re.findall(r"^([a-z][a-z-]*):", read("Makefile"), re.M))
    used = {target for piece in code(read(name)) for target in re.findall(r"(?:^|[\s;&|])make ([a-z][a-z-]*)", piece)}
    assert used - targets == set()


def paths_git_bash_rewrites(text):
    """Arguments of docker exec that start with /. Git Bash turns them into a path on Windows."""
    return [word for piece in code(text) for line in piece.splitlines()
            for call in re.findall(r"\bdocker (?:compose )?exec (.+)", line)
            for word in re.sub(r"'[^']*'|\"[^\"]*\"", "", call).split() if word.startswith("/")]


@each_document
def test_docker_commands_work_in_git_bash(name):
    assert paths_git_bash_rewrites(read(name)) == []


def template_settings():
    """{name: default} from .env.example."""
    return dict(re.findall(r"^#?([A-Z][A-Z0-9_]+)=(.*)$", read(".env.example"), re.M))


def names_in_the_code():
    """Constants such as MODEL_PROVIDERS, and the variables the shell scripts read."""
    sources = [name for name in FILES if name.endswith((".py", ".js")) and not name.startswith(("tests/", "static/vendor/"))]
    constant = re.compile(r"^(?:const |export const )?([A-Z][A-Z0-9_]+)\s*(?::[^=\n]+)?=", re.M)
    scripts = [name for name in FILES if name.startswith("scripts/") and name.endswith(".sh")]
    return ({found for name in sources for found in constant.findall(read(name))}
            | {found for name in scripts for found in re.findall(r"\$\{([A-Z][A-Z0-9_]+):-", read(name))})


def settings_named_in(text):
    """Names with an underscore in code. One that ends with it stands for a group (AIGUARD_MGMT_)."""
    return {found for piece in code(text) for found in re.findall(r"(?<![\w$./-])([A-Z][A-Z0-9]*(?:_[A-Z0-9]*)+)(?![\w-]|\.\w)", piece)}


@each_document
def test_named_settings_exist(name):
    known = set(template_settings()) | (REMOVED_SETTINGS if name == "CHANGELOG.md" else set())
    unknown = {
        found for found in settings_named_in(read(name)) - known - set(NOT_SETTINGS)
        if not (found.endswith("_") and any(setting.startswith(found) for setting in known))
    }
    if unknown:
        unknown -= names_in_the_code()
    assert unknown == set()


# ---------------------------------------------------------------------------
# README.md and the pictures
# ---------------------------------------------------------------------------


def test_the_readme_stays_short():
    assert len(read("README.md").splitlines()) <= 180


SCREENS = "docs/images/screens/"


def captured_pictures():
    """Every picture that tests/e2e/capture_docs.py makes. Its views are the keys of its dictionaries."""
    command = ast.parse(read("tests/e2e/capture_docs.py"))
    names = {key.value for node in ast.walk(command) if isinstance(node, ast.Dict)
             for key, value in zip(node.keys, node.values, strict=True)
             if isinstance(key, ast.Constant) and isinstance(value, ast.Call) and getattr(value.func, "id", "") == "Shot"}
    return {"%s%s-%s.png" % (SCREENS, name, theme) for name in names for theme in ("dark", "light")}


def pictures_in(name, text):
    """The PNG pictures a document shows, as paths from the root."""
    return {((ROOT / name).parent / unquote(target)).resolve().relative_to(ROOT).as_posix()
            for target in links(text) if target.endswith(".png") and "://" not in target}


def other_theme(picture):
    return picture.replace("-dark.", "-light.") if "-dark." in picture else picture.replace("-light.", "-dark.")


@each_document
def test_every_screenshot_comes_from_the_command_in_both_themes(name):
    shown = pictures_in(name, read(name))
    assert shown - captured_pictures() == set(), "tests/e2e/capture_docs.py does not make these"
    assert {other_theme(picture) for picture in shown} == shown, "a picture is there for one theme only"


def test_no_screenshot_is_left_over():
    shown = set().union(*(pictures_in(name, read(name)) for name in DOCUMENTS))
    assert {name for name in FILES if name.startswith(SCREENS)} == shown == captured_pictures()


def test_the_pictures_of_the_readme_are_up_to_date():
    draw = runpy.run_path(str(ROOT / "docs" / "readme" / "draw.py"))
    spec = json.loads(read("docs/readme/art.json"))
    for theme in ("light", "dark"):
        assert draw["banner"](spec, theme) == read("docs/readme/banner-%s.svg" % theme), "run docs/readme/draw.py"


def test_the_numbers_of_the_readme_are_those_of_the_app():
    from guardrails.providers.registry import MODEL_PROVIDERS
    from guardrails.scanners.registry import VENDORS

    scenarios = json.loads(read("guardrails/scenarios/library.json"))["scenarios"]
    stories = json.loads(read("guardrails/scenarios/walkthroughs.json"))
    blocked = sum(scenario["expect"] == "block" for scenario in scenarios)
    shown = {what: (number, more) for number, what, more in json.loads(read("docs/readme/art.json"))["stats"]}
    assert shown["scenarios"] == (str(len(scenarios)), "%d to stop, %d to pass" % (blocked, len(scenarios) - blocked))
    assert shown["agent stories"][0] == str(len(stories))
    assert shown["model providers"][0] == str(len(MODEL_PROVIDERS))
    assert shown["vendors"][0] == str(len(VENDORS))
    for document in ("README.md", "docs/DEMO.md"):
        assert set(re.findall(r"(\d+) scenarios", read(document))) == {str(len(scenarios))}


# ---------------------------------------------------------------------------
# docs/DEMO.md and docs/guides: buttons and pages have the names they have on the screen
# ---------------------------------------------------------------------------

# Bold words that are not on a page of the app.
NOT_ON_A_PAGE = {
    "Ten minutes:", "Thirty minutes:", "With a lab:", "In trouble:",
    "Do:", "Say:", "They see:", "If not:", "If they doubt it:", "If the model on the left keeps the secret:", "To show more:",
    "If nothing is stopped:", "If some are not as expected:", "Good to know:", "If the numbers are too high:", "Be honest:",
    "If a vendor is not set up:", "Be fair:",
    "Resource Management",  # the Azure portal
    "Logs & Events", "Integration & Services", "Install Policy Details",  # SmartConsole
}


def bold_names(text):
    """The names in bold. "Setup > Settings" is two names, and a full sentence is emphasis."""
    for words in re.findall(r"\*\*(.+?)\*\*", without_code(text), re.S):
        words = " ".join(words.split())
        if not words.endswith("."):
            yield from words.split(" > ")


def words_of_the_app():
    """The sources that hold the texts of the pages, with entities and line breaks resolved."""
    sources = [name for name in FILES if re.match(r"(?:templates/.+\.html|static/js/.+\.js|(?:guardrails|gateway_mode|aiguard)/.+\.(?:py|json))$", name)]
    return " ".join(html.unescape(" ".join(read(name).split())) for name in sources)


def unknown_names(text, app):
    """Names in bold that no source has with a word border on both sides."""
    return sorted({name for name in bold_names(text) if not re.search(r"(?<!\w)%s(?!\w)" % re.escape(name), app)})


@pytest.mark.parametrize("name", WALK_THROUGHS)
def test_named_buttons_and_pages_exist(name):
    assert set(unknown_names(read(name), words_of_the_app())) - NOT_ON_A_PAGE == set()


# ---------------------------------------------------------------------------
# docs/CONFIGURATION.md
# ---------------------------------------------------------------------------


def configuration_rows():
    """{name: text of the Default column} from the tables."""
    rows = {}
    for names, default in re.findall(r"^\| (`[A-Z][^|]*?) \| ([^|]*?) \|", read("docs/CONFIGURATION.md"), re.M):
        for name in re.findall(r"`([A-Z][A-Z0-9_]+)`", names):
            assert name not in rows, "%s is described twice" % name
            rows[name] = default
    return rows


def test_the_configuration_describes_every_setting_once():
    described, listed = set(configuration_rows()), set(template_settings())
    assert described == listed, "missing: %s, unknown: %s" % (sorted(listed - described), sorted(described - listed))


def test_the_configuration_shows_the_real_defaults():
    template = template_settings()
    wrong = {name: (shown, template[name]) for name, shown in configuration_rows().items()
             if not (shown.startswith("`%s`" % template[name]) if template[name] else shown.startswith("empty"))}
    assert not wrong, "(document, .env.example): %s" % wrong


# ---------------------------------------------------------------------------
# docs/MOVE_DATA.md: a reader who misreads it can lose the data
# ---------------------------------------------------------------------------


def test_the_data_move_quotes_the_script():
    document, script = read("docs/MOVE_DATA.md"), read("scripts/migrate_to_volumes.sh")
    for text in ("Dry run: everything is ready, nothing was changed.", "Done. The data is in the volumes ", "STOPPED"):
        assert text in document and text in script
    volumes = set(re.findall(r"-([a-z]+)$", read("docker-compose.yml"), re.M))
    removed = re.search(r"docker volume rm (.+)", document).group(1).split()
    assert removed == ["ai-guardrails-demo-%s" % name for name in ("instance", "logs", "backups", "models")]
    assert {name.rpartition("-")[2] for name in removed} <= volumes


@pytest.mark.parametrize("name", ["README.md", "CHANGELOG.md", "docs/DEPLOYMENT.md", "docs/README.md"])
def test_who_updates_is_sent_to_the_data_move(name):
    assert any(target.endswith("MOVE_DATA.md") for target in links(read(name)))


# ---------------------------------------------------------------------------
# CHANGELOG.md, docs/GATEWAY_CLI.md and docs/TROUBLESHOOTING.md
# ---------------------------------------------------------------------------


def test_what_the_changelog_calls_removed_is_gone():
    assert [name for name in FILES if name.startswith(tuple(REMOVED_FILES))] == []
    assert REMOVED_SETTINGS & set(template_settings()) == set()


def commands_and_options():
    """{command: its option strings} of the aiguard command line, as its parser defines them."""
    parser = build_parser()
    commands = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
    return {name: {option for action in command._actions for option in action.option_strings}
            for name, command in commands.choices.items()}


def missing_options(text):
    """Commands and long options of the parser that the code of a document does not name."""
    words = {word for piece in code(text) for word in re.findall(r"(?<![\w-])--?[a-z][a-z-]*|[a-z][\w-]*", piece)}
    used = {name for piece in code(text) for name in re.findall(r"\baiguard ([a-z][a-z-]*)", piece)}
    parser = commands_and_options()
    options = {option for found in parser.values() for option in found if option.startswith("--")}
    return sorted(set(parser) - used) + sorted(options - words)


def unknown_commands(text):
    """(command, option) in the code of a document that the parser does not have."""
    parser = commands_and_options()
    unknown = []
    for piece in code(text):
        for line in piece.splitlines():
            for command, rest in re.findall(r"\baiguard ([a-z][a-z-]*)([^|;&]*)", line):
                options = re.findall(r"(?<![\w-])(--[a-z][a-z-]*)", rest)
                unknown += [(command, option) for option in options or [""]
                            if command not in parser or (option and option not in parser[command])]
    return unknown


def test_the_command_line_document_names_every_command_and_option():
    assert missing_options(read("docs/GATEWAY_CLI.md")) == []


@each_document
def test_aiguard_commands_exist(name):
    assert unknown_commands(read(name)) == []


ERROR_CODE = re.compile(r"(?:aiguard|cli|connect|engine|lakera|mgmt|plan|probe|scene|tls|web)\.[a-z][a-z0-9_]*")


def error_codes_in_the_code():
    """Every text in the Python code of Gateway Mode that is an error code."""
    found = set()
    for name in FILES:
        if name.startswith(("aiguard/", "gateway_mode/")) and name.endswith(".py"):
            found |= {node.value for node in ast.walk(ast.parse(read(name)))
                      if isinstance(node, ast.Constant) and isinstance(node.value, str) and ERROR_CODE.fullmatch(node.value)}
    return found


def error_codes_named_in(text):
    return {piece for piece in code(text) if ERROR_CODE.fullmatch(piece)}


def test_the_error_codes_are_those_of_the_code():
    documented, real = error_codes_named_in(read("docs/TROUBLESHOOTING.md")), error_codes_in_the_code()
    assert len(real) > 100, "the codes were not found in the code"
    assert documented - real == set(), "documented, but not in the code"
    assert real - documented == set(), "in the code, but not documented"


def test_the_codes_of_model_errors_are_described():
    listed = re.search(r"``code`` is (.+?)\.", read("guardrails/providers/base.py"), re.S).group(1)
    for name in re.findall(r"[a-z]+_[a-z]+|busy|refused|unauthorized", listed):
        assert "| `%s` |" % name in read("docs/TROUBLESHOOTING.md")


# ---------------------------------------------------------------------------
# The checks find the mistakes they are for
# ---------------------------------------------------------------------------


def test_a_broken_link_is_found():
    text = "[a](gone.md) [b](CONFIGURATION.md#gone) ![c](images/run.svg) `[d](not-a-link.md)` [e](https://example.com/x)"
    assert [link_problem("docs/ARCHITECTURE.md", target) for target in links(text)] == [
        "there is no gone.md", "CONFIGURATION.md has no heading #gone", None, None]


def test_a_removed_file_is_found():
    text = "Run `python scripts/backup_db.py`, read `data/triggers.json`.\n\n```bash\nbash scripts/gone.sh\n```\n`runs/store.py` `/health`"
    assert [token for token in named_paths(text) if not exists(token, "README.md")] == [
        "scripts/gone.sh", "scripts/backup_db.py", "data/triggers.json"]


def test_headings_get_the_ids_of_github():
    text = "# Redis (optional)\n## `make` and more\n## Same\n## Same\n```\n# not a heading\n```\n"
    assert list(anchors(text)) == ["redis-optional", "make-and-more", "same", "same-1"]


def test_a_path_that_git_bash_rewrites_is_found():
    text = "`docker compose exec web tail /app/x.log` `docker exec web tail logs/x.log` `docker exec web sh -c 'ls /app'`"
    assert paths_git_bash_rewrites(text) == ["/app/x.log"]


def test_an_unknown_setting_is_found():
    assert settings_named_in("`GUNICORN_BIND=x` and `$GONE_NAME` but not NOT_CODE, `AIGUARD_MGMT_`, `docs/GATEWAY_MODE.md`") == {
        "GUNICORN_BIND", "AIGUARD_MGMT_"}


def test_a_wrong_command_is_found():
    text = "`aiguard apply --approve X` `aiguard plan --approve X` `aiguard undo` and `aiguard fix https-inspection --add-rule`"
    assert unknown_commands(text) == [("plan", "--approve"), ("undo", "")]
    assert "rollback" in missing_options(text) and "--scope" in missing_options(text)


def test_an_unknown_error_code_is_found():
    named = error_codes_named_in("`web.no_plan`, `web.gone` and `app.py`, but not web.not_code")
    assert named == {"web.no_plan", "web.gone"}
    assert named - error_codes_in_the_code() == {"web.gone"}


def test_a_picture_from_elsewhere_is_found():
    text = '![a](../images/screens/gone-dark.png) <img src="../images/screens/start-light.png"> ![b](https://example.com/c.png)'
    shown = pictures_in("docs/guides/playground.md", text)
    assert shown == {SCREENS + "gone-dark.png", SCREENS + "start-light.png"}
    assert shown - captured_pictures() == {SCREENS + "gone-dark.png"}


def test_an_unknown_button_is_found():
    text = "**Setup > Settings**, **Save\nchanges**, **Update Settings**, **Sen**, `**code**` and **This is a sentence.**"
    assert unknown_names(text, words_of_the_app()) == ["Sen", "Update Settings"]
