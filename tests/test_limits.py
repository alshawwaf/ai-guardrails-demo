"""Limits: wrong passwords, requests per route, and turns for local models."""

import json
import threading

import pytest
from flask_limiter.util import get_qualified_name

from guardrails import local_models
from guardrails.limits import EXPORTS, MODEL_RUNS, limiter
from guardrails.local_models import ModelIsBusy, Turns
from guardrails.scanners.llm_guard import vendor

PROXY = {"REMOTE_ADDR": "172.18.0.5"}


@pytest.fixture(autouse=True)
def empty_counts(app):
    limiter.reset()
    yield
    limiter.reset()


def attempt(client, password, **headers):
    return client.post("/login", data={"email": "test@example.com", "password": password},
                       headers=headers, environ_base=PROXY)


# -- Wrong passwords -----------------------------------------------------------------


def test_a_known_browser_is_not_locked_out_by_others(app, admin_credentials):
    presenter = app.test_client()
    assert attempt(presenter, admin_credentials["password"]).status_code == 302
    presenter.post("/logout", environ_base=PROXY)
    stranger = app.test_client()
    assert [attempt(stranger, "nope").status_code for _ in range(11)] == [401] * 10 + [429]
    # A browser that never signed in shares the limit of the address.
    assert attempt(app.test_client(), admin_credentials["password"]).status_code == 429
    assert attempt(presenter, admin_credentials["password"]).status_code == 302


def test_the_limit_is_explained_on_the_sign_in_page(app):
    client = app.test_client()
    answer = [client.post("/login", data={"email": "me@example.com", "password": "nope"}) for _ in range(11)][-1]
    page = answer.get_data(as_text=True)
    assert answer.status_code == 429 and 'value="me@example.com"' in page
    assert "Too many sign-in attempts" in page and "the right password is refused too" in page


def test_a_known_browser_has_a_limit_of_its_own(app, admin_credentials):
    presenter = app.test_client()
    attempt(presenter, admin_credentials["password"])
    presenter.post("/logout", environ_base=PROXY)
    assert [attempt(presenter, "nope").status_code for _ in range(11)][-1] == 429


def test_a_made_up_browser_mark_does_not_help(app):
    for number in range(11):
        client = app.test_client()
        client.set_cookie("known_browser", "made-up-%d" % number, path="/login")
        last = attempt(client, "nope").status_code
    assert last == 429


def test_visitors_of_an_unknown_proxy_are_counted_apart(app, caplog):
    client = app.test_client()
    for _ in range(10):
        assert attempt(client, "nope", **{"X-Forwarded-For": "198.51.100.1"}).status_code == 401
    assert attempt(client, "nope", **{"X-Forwarded-For": "198.51.100.1"}).status_code == 429
    assert attempt(client, "nope", **{"X-Forwarded-For": "198.51.100.2"}).status_code == 401
    assert caplog.text.count("TRUSTED_PROXY_HOPS is 0") == 1


def test_false_claims_about_the_address_end_at_the_second_limit(app):
    client = app.test_client()
    answers = [attempt(client, "nope", **{"X-Forwarded-For": "198.51.100.%d" % n}).status_code
               for n in range(101)]
    assert answers == [401] * 100 + [429]


def test_right_passwords_are_not_counted(app, admin_credentials):
    for _ in range(15):
        assert attempt(app.test_client(), admin_credentials["password"]).status_code == 302


@pytest.mark.parametrize("password, warned", [("short-one", True), ("a-much-longer-one", False)])
def test_a_short_password_is_reported(app, monkeypatch, caplog, password, warned):
    from guardrails.security.auth import report_weak_password

    monkeypatch.setenv("DEFAULT_ADMIN_PASSWORD", password)
    report_weak_password()
    assert ("fewer than 12 characters" in caplog.text) is warned
    assert password not in caplog.text


# -- Requests per route --------------------------------------------------------------


def has_its_own_limit(app, path, method):
    endpoint, _ = app.url_map.bind("localhost").match(path, method)
    view = get_qualified_name(app.view_functions[endpoint])
    return bool(limiter.limit_manager.decorated_limits(view))


def test_every_route_that_costs_something_has_a_limit(app):
    for path, method in (
            ("/api/analyze", "POST"), ("/api/analyze/compare", "POST"), ("/api/compare", "POST"),
            ("/api/scan/azure", "POST"), ("/api/scan/guardrails", "POST"),
            ("/api/scan/llmguard", "POST"), ("/api/models/download", "POST"),
            ("/api/benchmark/runs", "POST"), ("/api/scenarios/runs", "POST"),
            ("/api/agent/walkthroughs/x/run", "POST"), ("/api/settings/test", "POST"),
            ("/api/providers/models", "GET"), ("/api/logs", "GET"),
            ("/api/logs/export/json", "GET"), ("/api/logs/export/csv", "GET"),
            ("/settings", "POST"), ("/login", "POST")):
        assert has_its_own_limit(app, path, method), path


def test_a_refused_request_is_a_json_429(signed_in):
    allowed = int(EXPORTS.split()[0])
    answers = [signed_in.get("/api/logs/export/csv").status_code for _ in range(allowed)]
    assert answers == [200] * allowed
    refused = signed_in.get("/api/logs/export/csv")
    assert refused.status_code == 429 and "20 per 1 minute" in refused.get_json()["error"]


def test_signed_in_browsers_do_not_share_a_limit(app, signed_in, admin_credentials):
    for _ in range(int(MODEL_RUNS.split()[0])):
        signed_in.post("/api/analyze", json={})
    assert signed_in.post("/api/analyze", json={}).status_code == 429
    other = app.test_client()
    other.post("/login", data=admin_credentials)
    assert other.post("/api/analyze", json={}).status_code == 400


WITHOUT_REDIS = """
import json, os, sys
sys.path.insert(0, os.path.join(os.getcwd(), "tests"))
import conftest  # removes RATE_LIMIT_STORAGE, so it is set after this
os.environ["RATE_LIMIT_STORAGE"] = "redis://127.0.0.1:9/0"
import app
from guardrails.limits import limiter
client = app.app.test_client()
wrong = {"email": conftest.ADMIN_EMAIL, "password": "nope"}
print("RESULT " + json.dumps({
    "storage": type(limiter._storage).__name__,
    "sign_ins": [client.post("/login", data=wrong).status_code for _ in range(11)],
    "signed_in": app.app.test_client().get("/login").status_code}))
"""


def test_the_app_keeps_counting_without_its_redis():
    pytest.importorskip("redis")
    from test_startup import run_python

    assert run_python(WITHOUT_REDIS) == {
        "storage": "RedisStorage", "sign_ins": [401] * 10 + [429], "signed_in": 200}


# -- Turns for local models ----------------------------------------------------------


@pytest.fixture
def no_patience(monkeypatch):
    monkeypatch.setattr(local_models, "WAIT_SECONDS", 0.01)


def test_turns_are_limited_and_come_back(no_patience):
    turns = Turns(1)
    with turns.take(), pytest.raises(ModelIsBusy), turns.take():
        pass
    with pytest.raises(RuntimeError), turns.take():
        raise RuntimeError("a crash gives the turn back too")
    with turns.take():
        pass


def test_a_waiting_scan_gets_the_next_turn():
    turns, order = Turns(1), []
    with turns.take():
        waiting = threading.Thread(target=lambda: [turns.take().__enter__(), order.append("second")])
        waiting.start()
        order.append("first")
    waiting.join(5)
    assert order == ["first", "second"]


def test_a_busy_ollama_is_a_model_error(app, signed_in, fake_http, no_patience):
    with local_models.OLLAMA.take(), local_models.OLLAMA.take():
        run = signed_in.post("/api/analyze", json={"prompt": "hi", "model_provider": "ollama"})
    assert run.get_json()["llm_error"]["code"] == "busy"
    assert run.get_json()["trace"]["verdict"] == "model_error"
    assert fake_http.calls == []


def test_a_busy_llm_guard_is_a_failed_scan(app, no_patience, monkeypatch):
    monkeypatch.setattr(vendor, "setup_problem", lambda config: None)
    with local_models.LLM_GUARD.take():
        result = vendor.scan([{"role": "user", "content": "hi"}], {"active": ["Toxicity"]})
    assert result["state"] == "failed" and "busy with another scan" in result["error"]


# -- Exports -------------------------------------------------------------------------


def test_a_large_export_is_read_in_parts_and_keeps_its_order(app, signed_in, monkeypatch):
    from datetime import datetime

    from test_logs_api import add_run

    monkeypatch.setattr("guardrails.runs.search.RUNS_IN_A_PART", 2)
    for day in range(1, 8):
        add_run(app, "line one\nrun %d" % day, datetime(2026, 3, day))
    rows = json.loads(signed_in.get("/api/logs/export/json").get_data())
    assert [row["prompt"][-1] for row in rows] == list("7654321")
    assert signed_in.get("/api/logs/export/csv?sort=time").get_data(as_text=True).count("run ") == 7
    assert signed_in.get("/api/logs/export/json?q=nothing").get_json() == []
