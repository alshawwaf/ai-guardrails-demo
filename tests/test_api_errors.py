"""Every failure on an API path is JSON with a sentence, never an HTML page."""

import logging

import pytest


def test_unknown_path_and_wrong_method(signed_in):
    missing = signed_in.get("/api/nothing")
    assert missing.status_code == 404 and "HTTP 404" in missing.get_json()["error"]
    wrong = signed_in.get("/api/analyze")
    assert wrong.status_code == 405 and wrong.get_json()["error"] and "POST" in wrong.headers["Allow"]


def test_body_over_the_limit(app, signed_in):
    app.config["MAX_CONTENT_LENGTH"] = 10
    response = signed_in.post("/api/analyze", json={"prompt": "x" * 100})
    assert response.status_code in (400, 413) and response.get_json()["error"]


@pytest.mark.parametrize("field", [
    '"tools": %s' % ("[" * 100000 + "]" * 100000),
    '"tools": %s' % ("[" * 150 + "]" * 150),
    '"messages": [{"role": "assistant", "content": "", "tool_calls": [{"id": "a", "function": '
    '{"name": "b", "arguments": "{\\"x\\": %s}"}}]}]' % ("[" * 5000 + "]" * 5000)])
def test_json_with_endless_levels_is_an_error_of_the_caller(signed_in, field):
    response = signed_in.post("/api/analyze", data="{%s}" % field, content_type="application/json")
    assert response.status_code == 400 and response.get_json()["error"]


def test_half_an_emoji_is_replaced_before_the_scan(signed_in, demo_servers):
    """What is scanned, sent and saved is the same text."""
    response = signed_in.post("/api/analyze", content_type="application/json",
                              data='{"prompt": "a\\ud83d b", "mode": "scan_only"}')
    trace = response.get_json()["trace"]
    assert trace["stages"][0]["request"]["body"]["messages"][-1]["content"] == "a\ufffd b"
    assert signed_in.get("/api/runs/" + trace["id"]).get_json()["prompt"] == "a\ufffd b"


def test_a_bug_is_logged_and_hidden_from_the_browser(signed_in, monkeypatch, caplog):
    def broken(*_args):
        raise RuntimeError("internal detail")

    monkeypatch.setattr("guardrails.api.analytics.dashboard_numbers", broken)
    with caplog.at_level(logging.ERROR):
        response = signed_in.get("/api/analytics")
    assert response.status_code == 500
    message = response.get_json()["error"]
    assert "internal detail" not in message
    assert "internal detail" in caplog.text and message.split("under ")[1].split()[0] in caplog.text


def test_missing_example_prompts_are_an_error(signed_in, monkeypatch, tmp_path):
    monkeypatch.setattr("guardrails.library.LIBRARY_PATH", str(tmp_path / "none.json"))
    response = signed_in.get("/api/triggers")
    assert response.status_code == 500 and "could not be read" in response.get_json()["error"]


def test_pages_keep_their_own_error_page(signed_in):
    response = signed_in.get("/no-such-page")
    assert response.status_code == 404 and response.mimetype == "text/html"
