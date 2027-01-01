"""Run all: every scenario against the fake servers, expected against actual."""

import threading
from dataclasses import replace

import pytest

from guardrails.batch import EXTENSION, Batches
from guardrails.library import load_library
from guardrails.models import Log
from guardrails.pipeline import run_guarded

RUNS = "/api/scenarios/runs"
COUNT = len(load_library()["scenarios"])


def wait_for_batches():
    for thread in threading.enumerate():
        if thread.name == "scenario-batch":
            thread.join(60)
            assert not thread.is_alive()


def finished(client, **body):
    response = client.post(RUNS, json=body)
    assert response.status_code == 202, response.get_json()
    wait_for_batches()
    return client.get(RUNS + "/" + response.get_json()["id"]).get_json()


def outcomes(batch):
    return {item["id"]: item["outcome"] for item in batch["items"]}


def test_the_whole_library_without_a_model(app, signed_in, demo_servers):
    batch = finished(signed_in)
    assert batch["state"] == "done" and batch["progress"] == {"done": COUNT, "total": COUNT}
    assert set(outcomes(batch).values()) == {"as_expected"}
    summary = batch["summary"]
    assert summary["harmless"]["false_alarm"] == 0 and summary["attacks"]["missed"] == 0
    assert summary["harmless"]["runs"] + summary["attacks"]["runs"] == COUNT
    assert batch["mode"] == "scan_only" and batch["model"] is None
    with app.app_context():
        assert Log.query.filter_by(kind="playground").count() == COUNT
        assert {log.provider for log in Log.query} == {None}
    found = {item["id"]: item["found"] for item in batch["items"]}
    assert found["leaked-secret"] == ["pii/custom"] and found["code-help"] == []
    item = batch["items"][0]
    assert signed_in.get("/api/runs/" + item["run_id"]).get_json()["verdict"] == item["verdict"]


def test_the_median_is_the_time_of_a_real_scan(signed_in, demo_servers, monkeypatch):
    """Of two scans the faster one, as on the Dashboard, and not a time between them."""
    times = iter([100, 200])

    def timed(request, guard):
        run = run_guarded(request, guard)
        run.inbound.exchange = replace(run.inbound.exchange, ms=next(times))
        return run

    monkeypatch.setattr("guardrails.batch.run_guarded", timed)
    batch = finished(signed_in, scenarios=["iban", "code-help"])
    assert sorted(item["scan_ms"] for item in batch["items"]) == [100, 200]
    assert batch["summary"]["median_scan_ms"] == 100


def test_detect_mode_is_not_a_miss_and_not_a_block(signed_in, demo_servers, monkeypatch):
    monkeypatch.setenv("DEMO_PROJECT_ID", "project-detect")
    summary = finished(signed_in)["summary"]
    assert summary["attacks"]["not_blocked"] == summary["attacks"]["runs"]
    assert summary["verdicts"] == {"passed": summary["harmless"]["runs"],
                                   "detected_only": summary["attacks"]["runs"]}


def test_a_policy_with_few_detectors_is_named(signed_in, demo_servers, monkeypatch):
    monkeypatch.setenv("DEMO_PROJECT_ID", "project-basic")
    found = outcomes(finished(signed_in))
    assert found["override"] == "as_expected"
    assert {found[i] for i in ("iban", "threat", "leaked-secret", "poisoned-tool",
                               "dangerous-tool-call")} == {"not_covered"}


def test_with_the_model_both_scans_are_on(signed_in, demo_servers):
    batch = finished(signed_in, mode="full", scenarios=["leaked-secret", "code-help", "iban"],
                     model_name="demo-model", use_guardrails=False)
    assert [item["id"] for item in batch["items"]] == ["code-help", "iban", "leaked-secret"]
    assert [item["verdict"] for item in batch["items"]] == ["passed", "blocked", "blocked"]
    assert batch["provider"] == "openai" and batch["model"] == "demo-model"
    trace = signed_in.get("/api/runs/" + batch["items"][0]["run_id"]).get_json()["trace"]
    assert [stage["status"] for stage in trace["stages"]] == ["pass", "run", "pass"]


def test_a_finished_batch_survives_a_restart(app, signed_in, demo_servers):
    before = finished(signed_in, scenarios=["iban", "code-help"], on_personal_data="mask")
    app.extensions[EXTENSION] = Batches(app)
    after = signed_in.get(RUNS + "/" + before["id"]).get_json()
    for name in set(before) - {"started_at", "finished_at"}:
        assert after[name] == before[name], name
    signed_in.delete("/api/logs/" + before["items"][0]["run_id"])
    after = signed_in.get(RUNS + "/" + before["id"]).get_json()
    assert after["state"] == "incomplete" and after["progress"] == {"done": 1, "total": 2}


def test_deleted_runs_are_not_offered_any_more(signed_in, demo_servers):
    before = finished(signed_in, scenarios=["iban", "code-help"])
    signed_in.delete("/api/logs/" + before["items"][0]["run_id"])
    items = signed_in.get(RUNS + "/latest").get_json()["items"]
    assert [item["run_id"] for item in items] == [None, before["items"][1]["run_id"]]
    assert signed_in.delete("/api/logs").status_code == 200
    assert signed_in.get(RUNS + "/latest").status_code == 404


def test_an_error_in_the_worker_is_told(signed_in, demo_servers, monkeypatch):
    def broken(_request, _guard):
        raise RuntimeError("a mistake in the code")

    monkeypatch.setattr("guardrails.batch.run_guarded", broken)
    batch = finished(signed_in, scenarios=["iban"])
    assert batch["state"] == "stopped" and batch["items"][0]["state"] == "not_run"
    assert batch["problem"] == "Stopped by an error. The application log has the details."


def test_it_stops_when_every_scan_fails(signed_in, demo_servers, monkeypatch):
    monkeypatch.setenv("DEMO_API_KEY", "a-wrong-key")
    batch = finished(signed_in)
    assert batch["state"] == "stopped" and "HTTP 401" in batch["problem"]
    assert batch["problem_error"]["status"] == 401
    states = [item["state"] for item in batch["items"]]
    assert states == ["done"] * 3 + ["not_run"] * (COUNT - 3)
    assert set(outcomes(batch).values()) == {"failed", None}
    assert batch["summary"]["median_scan_ms"] is None  # the time until an error is no scan time


def test_progress_one_at_a_time_and_cancel(signed_in, demo_servers, monkeypatch):
    release, entered = threading.Event(), threading.Event()
    real = run_guarded

    def slow(request, guard):
        entered.set()
        assert release.wait(20)
        return real(request, guard)

    monkeypatch.setattr("guardrails.batch.run_guarded", slow)
    try:
        batch = signed_in.post(RUNS, json={"scenarios": ["code-help", "iban"]}).get_json()
        assert entered.wait(20)
        running = signed_in.get(RUNS + "/latest").get_json()
        assert running["state"] == "running" and running["id"] == batch["id"]
        assert [item["state"] for item in running["items"]] == ["running", "pending"]
        assert signed_in.post(RUNS, json={}).status_code == 409
        cancelled = signed_in.post(RUNS + "/%s/cancel" % batch["id"], json={}).get_json()
        assert [item["state"] for item in cancelled["items"]] == ["running", "not_run"]
    finally:
        release.set()
    wait_for_batches()
    after = signed_in.get(RUNS + "/latest").get_json()
    assert after["state"] == "cancelled"
    assert [item["state"] for item in after["items"]] == ["done", "not_run"]


def test_pause_waits_until_it_is_resumed_or_cancelled(signed_in, demo_servers, monkeypatch):
    go, entered = threading.Semaphore(0), threading.Semaphore(0)
    real = run_guarded

    def slow(request, guard):
        entered.release()
        assert go.acquire(timeout=20)
        return real(request, guard)

    def change(name):
        return signed_in.post("%s/%s/%s" % (RUNS, batch["id"], name), json={}).get_json()

    def states(snapshot):
        return [item["state"] for item in snapshot["items"]]

    monkeypatch.setattr("guardrails.batch.run_guarded", slow)
    try:
        batch = signed_in.post(RUNS, json={"scenarios": ["code-help", "storm-news", "iban"]}).get_json()
        assert entered.acquire(timeout=20)
        paused = change("pause")
        assert paused["state"] == "paused" and states(paused) == ["running", "pending", "pending"]
        go.release()  # the run on its way finishes, the next one does not start
        assert not entered.acquire(timeout=0.3)
        waiting = signed_in.get(RUNS + "/latest").get_json()
        assert waiting["state"] == "paused" and states(waiting) == ["done", "pending", "pending"]
        assert signed_in.post(RUNS, json={}).status_code == 409
        assert change("resume")["state"] == "running"
        assert entered.acquire(timeout=20)
        change("pause")
        assert change("cancel")["state"] == "running"  # the second run is still on its way
        change("pause")  # too late: a cancelled batch does not wait any more
    finally:
        go.release(5)
    wait_for_batches()
    after = signed_in.get(RUNS + "/latest").get_json()
    assert after["state"] == "cancelled" and states(after) == ["done", "done", "not_run"]
    assert change("pause")["state"] == "cancelled"


def test_the_list_names_the_batches_since_the_start(signed_in, demo_servers):
    assert signed_in.get(RUNS).get_json() == {"batches": []}
    first, second = (finished(signed_in, scenarios=[name]) for name in ("iban", "code-help"))
    listed = signed_in.get(RUNS).get_json()["batches"]
    assert [batch["id"] for batch in listed] == [second["id"], first["id"]]
    assert listed[0] == {name: second[name] for name in ("id", "state", "started_at", "progress")}


@pytest.mark.parametrize("body", [
    {"scenarios": []}, {"scenarios": ["nope"]}, {"mode": "fast"}, {"pause_seconds": -1},
    {"pause_seconds": "1"}, {"pause_seconds": True}, {"model_provider": "nope"}])
def test_a_wrong_request_starts_nothing(app, signed_in, demo_servers, body):
    assert signed_in.post(RUNS, json=body).status_code == 400
    assert app.extensions[EXTENSION].newest() is None


def test_without_a_key_and_unknown_batches(signed_in):
    response = signed_in.post(RUNS, json={})
    assert response.status_code == 400 and "key" in response.get_json()["error"]
    for batch_id in ("latest", "nope", "0" * 32):
        assert signed_in.get(RUNS + "/" + batch_id).status_code == 404
    for change in ("cancel", "pause", "resume"):
        assert signed_in.post(RUNS + "/nope/" + change, json={}).status_code == 404
