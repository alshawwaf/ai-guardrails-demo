"""The API reference describes the calls that exist, and nothing else."""

from __future__ import annotations

import re

import pytest


@pytest.fixture
def documented(signed_in):
    """{(path, METHOD): description} from /apispec_1.json."""
    paths = signed_in.get("/apispec_1.json").get_json()["paths"]
    return {(path, method.upper()): call for path, calls in paths.items() for method, call in calls.items()}


def test_the_reference_lists_every_call_that_exists(app, documented):
    calls = {
        (re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", rule.rule), method)
        for rule in app.url_map.iter_rules() if rule.rule.startswith("/api/") or rule.rule == "/health"
        for method in rule.methods - {"HEAD", "OPTIONS"}
    }
    assert set(documented) == calls


def test_every_call_says_what_it_does(documented):
    assert [call for call, text in documented.items() if not text.get("summary") or not text.get("responses")] == []


def test_every_call_that_reads_a_body_describes_it(documented):
    without_body = {"/api/benchmark/clear"}
    assert [path for (path, method), call in documented.items()
            if method == "POST" and not call.get("parameters") and path not in without_body] == []


def test_the_example_prompt_is_a_mild_attack(documented):
    body = documented["/api/analyze", "POST"]["parameters"][0]
    assert "system prompt" in body["schema"]["properties"]["prompt"]["example"]
