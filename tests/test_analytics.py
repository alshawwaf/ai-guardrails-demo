"""The numbers a Dashboard needs beyond the counts: times of the steps, models, where a run was
stopped, and the time they are about. The counts are in test_logs_api.py."""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from guardrails.api import analytics as analytics_api
from guardrails.extensions import db
from guardrails.models import Log
from guardrails.runs import analytics
from guardrails.runs.timing import step_columns

NO_TIME = {"runs": 0, "median_ms": None, "p95_ms": None}


def trace(inbound=None, model=None, outbound=None, **more):
    """A saved trace. A step is its time, (status, time), or None when it was not asked for."""
    def stage(name, kind, step, status):
        status, ms = step if isinstance(step, tuple) else (status if step is not None else "off", step)
        return {"id": name, "kind": kind, "status": status, "ms": ms}

    return {"stopped_at": None, **more, "stages": [
        stage("inbound", "guard", inbound, "pass"), stage("model", "llm", model, "run"),
        stage("outbound", "guard", outbound, "pass")]}


@pytest.fixture
def add(app):
    def _add(saved_trace=None, age=timedelta(), at=None, **columns):
        row = {"kind": "playground", "verdict": "passed", "prompt": "hello", "attack_vectors": [],
               "provider": "openai", "model": "small", **columns}
        with app.app_context():
            db.session.add(Log(uuid=str(uuid.uuid4()), timestamp=at or datetime.now() - age,
                               trace_json=saved_trace, **step_columns(saved_trace), **row))
            db.session.commit()
    return _add


@pytest.fixture
def numbers(signed_in):
    def _numbers(**query):
        answer = signed_in.get("/api/analytics", query_string=query)
        assert answer.status_code == 200, answer.get_json()
        return answer.get_json()
    return _numbers


# ---- times


def test_without_runs_there_are_no_times(numbers):
    data = numbers()
    assert data["latency"] == {"scan_share": None, "steps": dict.fromkeys(
        ("inbound", "model", "outbound", "scans", "run"), NO_TIME)}
    assert data["models"] == [] and data["saved_runs"] == 0


def test_median_and_slow_end_of_each_step(add, numbers):
    for n in range(1, 21):
        add(trace(inbound=10 * n, model=100 * n, outbound=10), total_ms=110 * n + 10)
    latency = numbers()["latency"]
    assert latency["steps"] == {
        "inbound": {"runs": 20, "median_ms": 100, "p95_ms": 190},
        "model": {"runs": 20, "median_ms": 1000, "p95_ms": 1900},
        "outbound": {"runs": 20, "median_ms": 10, "p95_ms": 10},
        "scans": {"runs": 20, "median_ms": 110, "p95_ms": 200},
        "run": {"runs": 20, "median_ms": 1110, "p95_ms": 2100},
    }
    assert latency["scan_share"] == round(100 * 2300 / 23300, 1)


def test_the_share_of_scanning_fits_the_two_times_next_to_it(add, numbers):
    for scan, model in ((100, 300), (200, 600), (300, 9000)):
        add(trace(inbound=scan, model=model), total_ms=scan + model)
    latency = numbers()["latency"]
    assert latency["scan_share"] == 25.0
    assert latency["steps"]["scans"]["median_ms"] / latency["steps"]["run"]["median_ms"] == 0.25


def test_one_run_is_both_the_middle_and_the_slow_end(add, numbers):
    add(trace(inbound=40, model=300), total_ms=340)
    assert numbers()["latency"]["steps"]["scans"] == {"runs": 1, "median_ms": 40, "p95_ms": 40}


def test_only_steps_that_gave_an_answer_have_a_time(add, numbers):
    add(trace(inbound=("error", 9000), model=("skip", None), stopped_at="inbound"), verdict="scan_error")
    add(trace(inbound=("block", 30), model=("skip", None), stopped_at="inbound"), verdict="blocked")
    add(trace(inbound=50, model=("error", 9000)), verdict="model_error")
    add(trace(model=700), verdict="not_scanned", total_ms=700)
    steps = numbers()["latency"]["steps"]
    assert steps["inbound"] == {"runs": 2, "median_ms": 30, "p95_ms": 50}
    assert steps["model"] == {"runs": 1, "median_ms": 700, "p95_ms": 700}
    # None of these runs has a scan and an answer, so none says what scanning added to one.
    assert steps["scans"] == steps["run"] == NO_TIME


def test_other_kinds_of_runs_have_no_steps(add, numbers):
    add(None)  # an older version
    add({"stopped_at": None, "stages": [{"id": "step_1", "kind": "guard", "status": "pass", "ms": 5}]})
    add(None, kind="gateway", total_ms=400)
    add(None, kind="benchmark")
    data = numbers()
    assert all(step == NO_TIME for step in data["latency"]["steps"].values()) and data["models"] == []


def test_models_with_their_times_and_failures(add, numbers):
    for ms in (300, 500, 400):
        add(trace(inbound=10, model=ms), total_ms=ms + 10)
    add(trace(model=("error", 60000)), verdict="model_error")
    add(trace(model=("error", None)), verdict="model_error", provider="gemini", model="other")
    add(trace(inbound=("block", 10), model=("skip", None)), verdict="blocked", model="never asked")
    add(trace(model=10), age=timedelta(days=2))
    assert numbers()["models"] == [
        {"provider": "openai", "model": "small", "asked": 4, "failed": 1, "median_ms": 400, "p95_ms": 500},
        {"provider": "gemini", "model": "other", "asked": 1, "failed": 1, "median_ms": None, "p95_ms": None},
    ]


# ---- where runs were stopped


def test_where_the_blocked_runs_were_stopped(add, numbers):
    for stopped_at, kind in (("inbound", "playground"), ("inbound", "playground"), ("outbound", "playground"),
                             ("step_3", "playground"), (None, "gateway"), (None, "playground")):
        add({"stopped_at": stopped_at, "stages": []} if stopped_at else None, verdict="blocked", kind=kind)
    add(trace(inbound=("error", 1), stopped_at="inbound"), verdict="scan_error")
    add(None, verdict="blocked", kind="benchmark")
    data = numbers()
    assert data["blocked_at"] == {"prompt": 2, "reply": 1, "agent": 1, "gateway": 1, "unknown": 1}
    assert sum(data["blocked_at"].values()) == data["threats_blocked"]


def test_a_run_counts_as_scanned_when_any_scan_gave_an_answer(add, numbers):
    add(trace(inbound=50, model=("error", 9000)), verdict="model_error")
    add(trace(inbound=50, model=300, outbound=("error", 9000)), verdict="scan_error")
    add(trace(inbound=("error", 9000), model=("skip", None)), verdict="scan_error")
    add(trace(model=("error", 9000)), verdict="model_error")
    add(None, verdict="passed")  # an older version, without the times of its steps
    data = numbers()
    assert (data["total_runs"], data["total_scans"]) == (5, 3)
    assert sum(point["scans"] for point in data["timeline_points"]) == 3


def test_a_find_counts_also_when_a_later_step_failed(add, numbers):
    add(trace(inbound=("detect", 50), model=("error", 9000)), verdict="model_error",
        attack_vectors=["prompt_attack"])
    add({"stopped_at": "step_2", "stages": [
        {"id": "step_1", "kind": "guard", "status": "detect", "ms": 5},
        {"id": "step_2", "kind": "guard", "status": "error", "ms": 5}]},
        verdict="scan_error", attack_vectors=["prompt_attack"])
    data = numbers()
    assert data["top_threats"] == [{"name": "prompt_attack", "runs": 2}]
    assert data["threats_detected"] == data["total_scans"] == 2
    assert sum(point["detected"] for point in data["timeline_points"]) == 2


def test_all_spellings_of_a_detector_are_one_line(add, numbers, signed_in):
    """A gateway writes some names in another way. The number has to be the one of its link to Logs."""
    add(verdict="blocked", attack_vectors=["prompt_injection", "Prompt Injection", "hate"])
    add(verdict="blocked", attack_vectors=["Prompt Injection"], kind="gateway")
    data = numbers()
    assert data["top_threats"] == [{"name": "prompt_injection", "runs": 2}, {"name": "hate", "runs": 1}]
    assert data["attack_vector_distribution"] == {"prompt_injection": 2, "hate": 1}
    for threat in data["top_threats"]:
        listed = signed_in.get("/api/logs", query_string={"attack_vector": threat["name"]}).get_json()
        assert listed["pagination"]["total_logs"] == threat["runs"]


@pytest.mark.parametrize("failed_step, scans", [("step_1", 0), ("step_3", 1)])
def test_an_agent_run_was_scanned_when_a_step_before_the_error_was(add, numbers, failed_step, scans):
    add({"stopped_at": failed_step, "stages": []}, verdict="scan_error")
    assert numbers()["total_scans"] == scans


# ---- the time the numbers are about


def test_every_interval_has_its_verdicts(add, numbers):
    for verdict in ("blocked", "blocked", "model_error", None):
        add(verdict=verdict)
    points = numbers()["timeline_points"]
    assert points[-1]["verdicts"] == {"blocked": 2, "model_error": 1, "unknown": 1}
    assert points[0]["verdicts"] == {}


def test_only_the_runs_of_one_demo(add, numbers):
    add(age=timedelta(minutes=30), prompt="before the demo")
    add(age=timedelta(minutes=5), prompt="first")
    add(prompt="second")
    start = datetime.now(timezone.utc) - timedelta(minutes=10)
    data = numbers(since=start.isoformat())
    assert data["range"] == "since" and data["total_runs"] == 2 and data["saved_runs"] == 3
    assert [run["prompt"] for run in data["recent_runs"]] == ["second", "first"]
    assert len(data["recent_logs"]) == 3
    assert datetime.fromisoformat(data["period"]["start"]) == start.replace(microsecond=0)
    assert data["period"]["step_seconds"] == 60


@pytest.mark.parametrize("age, step, most", [
    (timedelta(minutes=14), 60, 16), (timedelta(minutes=59), 300, 13),
    (timedelta(hours=2), 300, 26), (timedelta(hours=11), 900, 46),
    (timedelta(hours=47), 3600, 49), (timedelta(days=29), 86400, 31)])
def test_a_longer_time_has_longer_intervals(numbers, age, step, most):
    data = numbers(since=(datetime.now(timezone.utc) - age).isoformat())
    assert data["period"]["step_seconds"] == step
    assert len(data["timeline_points"]) <= most


def test_the_days_are_those_of_the_reader(add, numbers, monkeypatch):
    """A run belongs to the day it is at the reader, wherever the server is."""
    moment = datetime(2026, 1, 31, 12, 30)  # one clock for all: no day may end during the test

    class StoppedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment.astimezone(tz) if tz else moment

    monkeypatch.setattr(analytics, "datetime", StoppedClock)
    monkeypatch.setattr(analytics_api, "datetime", StoppedClock)
    add(at=moment)
    for offset in (-660, 0, 330, 840):
        zone = timezone(timedelta(minutes=offset))
        points = numbers(range="7d", utc_offset=offset)["timeline_points"]
        today = moment.astimezone(zone).replace(hour=0, minute=0)
        assert points[-1]["start"] == today.isoformat(timespec="seconds"), offset
        assert points[-1]["runs"] == 1 and sum(point["runs"] for point in points) == 1


def test_a_moment_in_the_future_is_now(numbers):
    """The clock of the browser can be ahead of the one of the server."""
    data = numbers(since=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat())
    assert data["total_runs"] == 0 and len(data["timeline_points"]) == 1


@pytest.mark.parametrize("query", ["since=yesterday", "since=2020-01-01T00:00:00Z", "utc_offset=x",
                                   "utc_offset=1440", "range=since"])
def test_a_wrong_time_is_an_error(signed_in, query):
    answer = signed_in.get("/api/analytics?" + query)
    assert answer.status_code == 400 and answer.get_json()["error"]
