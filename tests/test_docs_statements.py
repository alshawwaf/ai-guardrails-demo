"""What the documents say about the image, the security log and the needs of Gateway Mode is true.

tests/test_docs.py compares names. Here it is about a few sentences that were wrong once.
"""

from __future__ import annotations

import html
import re

import pytest
from test_docs import each_document, read

from aiguard.engine import PORTAL_CONNECTIVITY_FIX
from guardrails.settings.form import changes_for_audit

# True for an older version only. CHANGELOG.md may still tell what it was.
OUTDATED = {
    "Chart.js from another site": r"jsdelivr",
    "the old Python of the image": r"python:? ?3\.11-slim",
    "a prompt preview in the log": r"\b60[- ]char",
    "Redis without a password": r"redis[^.|\n]*\b(?:no|without a) password",
}


def outdated(text):
    return [what for what, pattern in OUTDATED.items() if re.search(pattern, text, re.I)]


@each_document
def test_no_statement_about_an_older_version_is_left(name):
    if name != "CHANGELOG.md":
        assert outdated(read(name)) == []


def test_an_outdated_statement_is_found():
    text = ("Chart.js comes from cdn.jsdelivr.net. The image is python:3.11-slim. The log keeps a redacted 60-character preview.\n"
            "Redis has no password.")
    assert outdated(text) == list(OUTDATED)
    assert outdated("Set a password for Redis. Python 3.10, 3.11 or 3.12.") == []


def section(name, title):
    """The text below a heading, up to the next one of the same or a higher level."""
    level, rest = re.search(r"^(#+) %s\n(.*)" % re.escape(title), read(name), re.M | re.S).groups()
    return re.split(r"^#{1,%d} " % len(level), rest, maxsplit=1, flags=re.M)[0]


def test_automatic_deploys_stop_before_the_merge():
    """The merge itself can start the deploy that deletes the old data."""
    first_step = re.search(r"^1\. (.*?)^2\. ", section("docs/MOVE_DATA.md", "The steps"), re.M | re.S).group(1)
    assert "before the new version is merged" in first_step
    assert "before the merge" in re.search(r"^1\. (.*?)^2\. ", section("CHANGELOG.md", "Before you update"), re.M | re.S).group(1)


def test_the_move_names_the_settings_that_lock_people_out():
    steps = section("docs/MOVE_DATA.md", "The steps")
    assert [name for name in ("APP_BIND", "APP_ORIGIN", "DEFAULT_ADMIN_PASSWORD", "CHANGELOG.md") if name not in steps] == []


def test_the_processor_of_the_image_is_named():
    """One x86_64 runner builds the image. Change the documents when that changes."""
    workflow = read(".github/workflows/ci.yml")
    assert set(re.findall(r"runs-on: (\S+)", workflow)) == {"ubuntu-24.04"}
    assert "arm64" not in workflow
    assert "x86_64" in section("docs/DEPLOYMENT.md", "Start it on one host")
    assert "x86_64" in section("docs/GATEWAY_MODE.md", "Switch it on")
    assert "linux/arm64" in read("docs/TROUBLESHOOTING.md")


def needs_on_the_connect_page():
    card = re.search(r'<ul class="gw-needs">(.*?)</ul>', read("templates/gateway/connect.html"), re.S).group(1)
    return html.unescape(re.sub(r"<[^>]+>", "", card))


@pytest.mark.parametrize("needs", [lambda: section("docs/GATEWAY_MODE.md", "What you need"), needs_on_the_connect_page],
                         ids=["document", "connect page"])
def test_gateway_mode_names_the_portal_connection_and_the_license(needs):
    place = "Manage & Settings > Integrations & Services"
    assert any(place in fix for fix in PORTAL_CONNECTIVITY_FIX)
    text = needs()
    assert place in text
    assert re.search(r"connect\w* to the Check Point Portal", text, re.I)
    assert "AI Guardrails license" in text


def test_the_security_document_says_what_the_security_log_holds():
    line = changes_for_audit({"AZURE_OPENAI_ENDPOINT": "https://new.example.com/path"})
    assert line.endswith("changed to new.example.com")
    records = re.search(r"^\| Records \|.*", read("SECURITY.md"), re.M).group()
    assert "the server of a changed address" in records and "names only" not in records


def test_the_list_of_accepted_problems_is_not_called_complete():
    paragraph = re.search(r"^- .*(?:\n  .*)*\.trivyignore\.yaml(?:.*\n  .*)*", read("SECURITY.md"), re.M).group()
    assert "make audit" in paragraph and "not the full list" in paragraph
