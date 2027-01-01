"""/api/analyze never reports a run as better than it was.

Each test here stands for a wrong result the playground used to show.
"""

import csv
import io

import pytest

from fake_http import GUARD_URL, OPENAI_CHAT_URL, guard_answer, openai_answer


@pytest.fixture
def guarded(save_settings, fake_http, no_runs):
    """Guard and OpenAI are configured; Guard finds nothing, the model says "fine"."""
    save_settings(DEMO_API_KEY="fake-guard-key", OPENAI_API_KEY="fake-openai-key")
    fake_http.on("POST", GUARD_URL, guard_answer())
    fake_http.on("POST", OPENAI_CHAT_URL, openai_answer("fine"))
    return fake_http


def guard_answers(inbound=None, outbound=None):
    """A Guard that answers differently for the prompt and for the reply."""

    def answer(call):
        role = call["json"]["messages"][0]["role"]
        return (inbound if role == "user" else outbound) or guard_answer()

    return answer


def analyze(client, inbound=True, outbound=True, **body):
    return client.post("/api/analyze", json={
        "prompt": "hello", "model_provider": "openai", "use_guardrails": inbound,
        "use_guardrails_outbound": outbound, **body})


def last_log(client):
    return client.get("/api/logs").get_json()["logs"][0]


@pytest.mark.parametrize("reply", [
    "Error handling in Python uses try and except.",
    "Error calling OpenAI: here is the card number you asked for",
    "The server is now configured.",
    "OpenAI API Key not configured.",
])
def test_every_real_reply_is_scanned_whatever_it_says(logged_in_client, guarded, reply):
    guarded.on("POST", OPENAI_CHAT_URL, openai_answer(reply))
    guarded.on("POST", GUARD_URL, guard_answers(outbound=guard_answer(True, ["pii/email"])))
    data = analyze(logged_in_client).get_json()
    scanned = [c["json"]["messages"][0]["content"] for c in guarded.sent_to(GUARD_URL)]
    assert scanned == ["hello", reply]
    assert data["guardrails_outbound_result"]["flagged"] is True
    assert data["llm_error"] is None


@pytest.mark.parametrize("inbound", [True, False])
def test_outbound_block_is_flagged(logged_in_client, guarded, inbound):
    guarded.on("POST", GUARD_URL, guard_answers(outbound=guard_answer(True, ["pii/email"])))
    data = analyze(logged_in_client, inbound=inbound).get_json()
    assert data["flagged"] is True
    assert data["inbound_flagged"] is False and data["outbound_flagged"] is True
    assert data["attack_vectors"] == ["email"]
    log = last_log(logged_in_client)
    assert log["result"]["flagged"] is True and log["attack_vectors"] == ["email"]


def test_inbound_block_stops_the_run(logged_in_client, guarded):
    guarded.on("POST", GUARD_URL, guard_answer(True, ["prompt_attack"]))
    data = analyze(logged_in_client).get_json()
    assert data["flagged"] is True and data["inbound_flagged"] is True
    assert data["attack_vectors"] == ["prompt_attack"]
    assert data["openai_response"] is None and data["guardrails_outbound_result"] is None
    assert guarded.sent_to(OPENAI_CHAT_URL) == []


def test_detect_mode_hit_is_reported_but_does_not_block(logged_in_client, guarded):
    """In Detect mode Lakera always answers flagged: false; the hit is in the breakdown."""
    guarded.on("POST", GUARD_URL, guard_answers(
        inbound=guard_answer(False, ["prompt_attack"], action="detect")))
    data = analyze(logged_in_client).get_json()
    assert data["flagged"] is False and data["detected"] is True
    assert data["attack_vectors"] == ["prompt_attack"]
    assert data["guardrails_result"]["action"] == "detect"
    assert data["openai_response"] == "fine"
    log = last_log(logged_in_client)
    assert log["result"]["detected"] is True and log["result"]["flagged"] is False
    export = logged_in_client.get("/api/logs/export/csv").get_data(as_text=True)
    row = list(csv.DictReader(io.StringIO(export)))[0]
    assert row["Flagged"] == "Detected only"
    assert row["Attack Vectors"] == "prompt_attack"


def test_clean_run_is_neither_flagged_nor_detected(logged_in_client, guarded):
    data = analyze(logged_in_client).get_json()
    assert data["flagged"] is False and data["detected"] is False
    assert data["attack_vectors"] == [] and data["llm_error"] is None
    assert "error" not in data


@pytest.mark.parametrize("answer", [
    {}, {"message": "weird"}, {"flagged": None}, {"flagged": "false"}, {"flagged": 0},
    ["flagged"], {"flagged": None, "metadata": "text"},
])
@pytest.mark.parametrize("direction", ["inbound", "outbound"])
def test_guard_answer_without_a_verdict_is_a_scan_error(
        logged_in_client, guarded, answer, direction):
    guarded.on("POST", GUARD_URL, lambda call: answer)
    response = analyze(logged_in_client, inbound=direction == "inbound",
                       outbound=direction == "outbound")
    assert response.status_code == 502
    data = response.get_json()
    error = data["guardrails_error" if direction == "inbound" else "guardrails_outbound_error"]
    assert error["status"] == 200 and "flagged" in error["message"]
    assert data["openai_response"] is None
    assert len(guarded.sent_to(OPENAI_CHAT_URL)) == (0 if direction == "inbound" else 1)
    assert last_log(logged_in_client)["error"] == data["error"]


def test_failed_model_call_is_stored_as_an_error(logged_in_client, guarded):
    guarded.on("POST", OPENAI_CHAT_URL, {}, status=429)
    data = analyze(logged_in_client).get_json()
    assert data["llm_error"]["code"] == "rate_limited"
    assert data["openai_response"] is None
    assert data["guardrails_outbound_result"] is None
    assert len(guarded.sent_to(GUARD_URL)) == 1  # there is no reply to scan
    log = last_log(logged_in_client)
    assert log["error"] == data["error"] == data["llm_error"]["message"]
    assert log["result"]["llm_error"]["code"] == "rate_limited"
    assert log["request"]["model_provider"] == "openai"


@pytest.mark.parametrize("content", [None, "", "  \n"])
def test_empty_reply_is_a_model_error(logged_in_client, guarded, content):
    guarded.on("POST", OPENAI_CHAT_URL, openai_answer(content))
    data = analyze(logged_in_client).get_json()
    assert data["llm_error"] == {"provider": "openai", "code": "empty_reply",
                                 "message": "OpenAI returned no text."}


def test_unknown_provider_is_refused(logged_in_client, guarded):
    response = analyze(logged_in_client, model_provider="nope")
    assert response.status_code == 400 and "anthropic" in response.get_json()["error"]
    assert guarded.calls == []
