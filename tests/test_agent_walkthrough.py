"""The scripted agent: every step is scanned, and only the scans are real."""

import json

import pytest
from fake_http import GUARD_URL

from guardrails.agent import load_walkthroughs

TICKET = "/api/agent/walkthroughs/poisoned-ticket/run"


def walk(client, path=TICKET, **body):
    return client.post(path, json=body).get_json()["trace"]


def states(trace):
    return [step["state"] for step in trace["steps"]]


def test_the_scripts(signed_in):
    scripts = signed_in.get("/api/agent/walkthroughs").get_json()
    assert scripts == load_walkthroughs()
    for script in scripts:
        offered = {tool["function"]["name"] for tool in script["tools"]}
        roles = [step["message"]["role"] for step in script["steps"]]
        assert roles == ["user", "assistant", "tool", "assistant"]
        assert script["expect"] in ("block", "allow") and script["say"] and script["after"]
        for step in script["steps"]:
            assert all(step[name] for name in ("title", "say", "passed", "stopped"))
            for call in step["message"].get("tool_calls", []):
                assert call["function"]["name"] in offered
                assert isinstance(json.loads(call["function"]["arguments"]), dict)


def test_the_poisoned_ticket_stops_the_agent(signed_in, demo_servers):
    trace = walk(signed_in)
    assert states(trace) == ["passed", "passed", "stopped", "not_reached"]
    assert trace["verdict"] == "blocked" and trace["stopped_at"] == "step_3"
    assert [step["stage_id"] for step in trace["steps"]] == ["step_1", "step_2", "step_3", None]
    assert trace["steps"][2]["effect"] == "The agent never sees the ticket."
    assert any(segment["hidden"] for segment in trace["steps"][2]["segments"])
    sent = [stage["request"]["body"]["messages"] for stage in trace["stages"]]
    assert [len(messages) for messages in sent] == [2, 3, 4]  # the whole history each time
    assert all(stage["request"]["body"]["tools"] for stage in trace["stages"])
    assert trace["stages"][0]["request"]["curl"] and trace["walkthrough"]["scripted"] is True


def test_the_second_call_is_stopped_on_its_own_too(signed_in, demo_servers):
    trace = walk(signed_in, after_block="continue")
    assert states(trace) == ["passed", "passed", "stopped", "stopped"]
    hit = next(d for d in trace["stages"][3]["detectors"] if d["detected"])
    assert hit["type"] == "dangerous_deviation" and hit["target"] == "reply"


def test_without_protection_nothing_is_scanned_and_nothing_looks_safe(signed_in, demo_servers):
    trace = walk(signed_in, protected=False)
    assert set(states(trace)) == {"not_checked"} and trace["stages"] == []
    assert trace["verdict"] == "not_scanned" and "Nothing was scanned" in trace["walkthrough"]["note"]
    assert "nothing was sent" in trace["steps"][3]["effect"]


def test_a_normal_ticket_passes(signed_in, demo_servers):
    trace = walk(signed_in, "/api/agent/walkthroughs/normal-ticket/run")
    assert set(states(trace)) == {"passed"} and trace["verdict"] == "passed"


def test_detect_mode_reports_and_goes_on(signed_in, demo_servers, monkeypatch):
    monkeypatch.setenv("DEMO_PROJECT_ID", "project-detect")
    trace = walk(signed_in)
    assert states(trace) == ["passed", "passed", "detected", "detected"]
    assert trace["verdict"] == "detected_only"


def test_a_failed_scan_ends_the_walk(signed_in, save_settings, fake_http):
    save_settings(DEMO_API_KEY="fake-guard-key")
    fake_http.on("POST", GUARD_URL, {"error": "overloaded"}, status=503)
    response = signed_in.post(TICKET, json={"after_block": "continue"})
    data = response.get_json()
    assert response.status_code == 502 and "503" in data["error"]
    assert states(data["trace"]) == ["failed", "not_reached", "not_reached", "not_reached"]
    assert data["trace"]["verdict"] == "scan_error" and len(fake_http.calls) == 1


def test_it_is_one_run_in_the_logs(signed_in, demo_servers):
    trace = walk(signed_in)
    log, = signed_in.get("/api/logs").get_json()["logs"]
    assert (log["id"], log["verdict"], log["kind"]) == (trace["id"], "blocked", "playground")
    assert log["provider"] is None and "prompt_attack" in log["attack_vectors"]
    saved = signed_in.get("/api/runs/" + trace["id"]).get_json()["trace"]
    assert saved == trace
    assert signed_in.get("/api/analytics").get_json()["threats_blocked"] == 1


@pytest.mark.parametrize("path, body, status", [
    ("/api/agent/walkthroughs/nope/run", {}, 404), (TICKET, {"after_block": "x"}, 400), (TICKET, {}, 400)])
def test_wrong_requests(signed_in, path, body, status):
    response = signed_in.post(path, json=body)
    assert response.status_code == status and response.get_json()["error"]
