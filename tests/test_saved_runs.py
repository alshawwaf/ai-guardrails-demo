"""Runs of older versions: the table gets the new columns, the rows get a verdict."""

import json
import sqlite3
from datetime import datetime

import pytest

from guardrails.benchmark.entry import vendor_row
from guardrails.extensions import db
from guardrails.factory import create_app
from guardrails.models import ADDED_LOG_COLUMNS, Log
from guardrails.runs.store import record_gateway_log
from guardrails.runs.upgrade import upgrade_log_rows
from guardrails.verdicts import VERDICTS, verdict_of_saved

HIT = {"flagged": False, "breakdown": [{"detector_type": "prompt_attack", "detected": True}]}
CLEAN = {"flagged": False, "breakdown": [{"detector_type": "prompt_attack", "detected": False}]}
FLAGGED = {"flagged": True, "breakdown": []}


@pytest.mark.parametrize("result, request_body, error, verdict", [
    # playground
    ({"flagged": True, "inbound_result": FLAGGED}, {}, None, "blocked"),
    ({"flagged": False, "outbound_result": FLAGGED, "openai_response": "leak"}, {}, None, "blocked"),
    ({"inbound_result": HIT}, {}, None, "detected_only"),
    ({"inbound_result": CLEAN, "outbound_result": CLEAN}, {}, None, "passed"),
    ({"openai_response": "hi"}, {}, None, "not_scanned"),
    ({"guardrails_error": {"message": "down"}}, {}, "scan failed", "scan_error"),
    ({"llm_error": {"code": "call_failed"}, "inbound_result": CLEAN}, {}, "no", "model_error"),
    ({"inbound_result": CLEAN}, {"use_guardrails_outbound": True}, None, "scan_error"),
    # An older version only logged a failed scan of the prompt, and asked the model all the same.
    ({"inbound_result": None, "openai_response": "hi"}, {"use_guardrails": True}, None, "scan_error"),
    ({"inbound_result": None, "outbound_result": CLEAN, "openai_response": "hi"},
     {"use_guardrails": True, "use_guardrails_outbound": True}, None, "scan_error"),
    # It also saved the error of a model as its reply.
    ({"inbound_result": CLEAN, "openai_response": "OpenAI API Key not configured."},
     {"use_guardrails": True}, None, "model_error"),
    ({"inbound_result": CLEAN, "openai_response": "Error calling OpenAI: 429 Client Error"},
     {"use_guardrails": True, "use_guardrails_outbound": True}, None, "model_error"),
    ({"openai_response": "Azure OpenAI not configured."}, {}, None, "model_error"),
    ({"inbound_result": CLEAN, "openai_response": "Errors happen."}, {"use_guardrails": True}, None,
     "passed"),
    (FLAGGED, None, None, "blocked"),  # the very first versions stored Guard's answer
    (CLEAN, None, None, "passed"),
    (None, None, None, "not_scanned"),
    (None, None, "something", None),
    # benchmark
    ({"results": [{"flagged": False}, {"flagged": True}], "flagged": True}, {}, None, "detected_only"),
    ({"results": [{"flagged": False}]}, {}, None, "passed"),
    ({"results": [{"flagged": False}, {"error": "down"}]}, {}, None, "scan_error"),
    ({"results": []}, {}, None, "scan_error"),
    ({"results": [{"flagged": False}, {"state": "not_set_up", "error": "no key"}]}, {}, None, "passed"),
    ({"results": [{"state": "not_set_up", "error": "no key"}]}, {}, None, "scan_error"),
    ({"results": [{"flagged": False}, {"error": "Azure Content Safety not configured"}]}, {}, None,
     "passed"),
    ({"results": [{"flagged": False}, {"error": "No scanners initialized"}]}, {}, None, "passed"),
    ({"results": [{"flagged": False, "details": ["⚠️ prompt attack"]}]}, {}, None, "detected_only"),
    # gateway
    ({"source": "gateway", "verdict": "BLOCKED"}, {}, None, "blocked"),
    ({"source": "gateway", "flagged": True}, {}, None, "blocked"),
    ({"source": "gateway", "verdict": "ALLOWED", "inspected": True}, {}, None, "passed"),
    ({"source": "gateway", "verdict": "ALLOWED", "inspected": False}, {}, None, "not_scanned"),
    ({"source": "gateway", "verdict": "ERROR"}, {}, "no route", "model_error"),
    ({"source": "gateway", "verdict": "UNKNOWN"}, {}, None, None),
])
def test_verdict_of_a_row_without_one(result, request_body, error, verdict):
    assert verdict_of_saved(result, request_body, error) == verdict
    assert verdict is None or verdict in VERDICTS


def test_an_old_database_gets_the_new_columns_and_keeps_its_rows(tmp_path, admin_credentials):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as old:
        old.execute("CREATE TABLE logs (id INTEGER PRIMARY KEY, uuid VARCHAR(36) NOT NULL UNIQUE, "
                    "timestamp DATETIME NOT NULL, prompt TEXT NOT NULL, attack_vectors JSON, "
                    "result_json JSON, request_json JSON, error TEXT)")
        old.execute("INSERT INTO logs VALUES (1, 'old-run', '2026-01-31 12:00:00.000000', 'old', "
                    "'[]', '{\"flagged\": true}', NULL, NULL)")
        old.execute("INSERT INTO logs VALUES (2, 'old-bench', '2026-01-30 12:00:00.000000', 'bench', "
                    "'[\"Passed: clean\", \"Hate\"]', ?, NULL, NULL)", (json.dumps(
                        {"results": [{"vendor": "A", "flagged": True,
                                      "details": ["Passed: clean", "⚠️ Hate: 4"]}]}),))
        old.execute("INSERT INTO logs VALUES (3, 'odd-bench', '2026-01-29 12:00:00.000000', 'odd', "
                    "'[\"x\"]', '{\"results\": 7}', NULL, NULL)")
    old.close()
    config = {"GATEWAY_MODE_ENABLED": False, "TESTING": True,
              "SQLALCHEMY_DATABASE_URI": "sqlite:///" + path.as_posix()}
    for _start in range(2):  # the second start finds nothing to add
        app = create_app(config)
        client = app.test_client()
        client.post("/login", data=admin_credentials)
        log, bench, odd = client.get("/api/logs").get_json()["logs"]
        assert (log["id"], log["verdict"], log["kind"]) == ("old-run", "blocked", "playground")
        assert (bench["kind"], bench["verdict"], bench["attack_vectors"]) == (
            "benchmark", "detected_only", ["Hate"])
        assert (odd["kind"], odd["attack_vectors"]) == ("benchmark", ["x"])
        assert client.get("/api/runs/old-run").get_json()["trace"] is None
        with app.app_context():
            names = {c["name"] for c in db.inspect(db.engine).get_columns("logs")}
            assert set(ADDED_LOG_COLUMNS) < names
            indexes = {i["name"] for i in db.inspect(db.engine).get_indexes("logs")}
            assert {"ix_logs_timestamp", "ix_logs_dashboard"} <= indexes
            db.session.remove()
            db.engine.dispose()


def test_one_odd_old_row_does_not_keep_the_others_out_of_the_numbers(app, signed_in):
    with app.app_context():
        for name, result in (("odd", {"inbound_result": {"breakdown": 5}}), ("old", {"flagged": True})):
            db.session.add(Log(uuid=name, timestamp=datetime.now(), prompt=name, result_json=result))
        db.session.commit()
        upgrade_log_rows()
    found = {log["id"]: (log["kind"], log["verdict"]) for log in signed_in.get("/api/logs").get_json()["logs"]}
    assert found["old"] == ("playground", "blocked") and found["odd"][0] == "playground"


@pytest.mark.parametrize("vendor, state", [
    ({"flagged": False, "details": ["⚠️ prompt attack"]}, "detected"),  # a project in Detect mode
    ({"flagged": False, "error": "Azure Content Safety not configured"}, "not_set_up"),
    ({"flagged": False, "error": "No scanners initialized"}, "not_set_up"),
    ({"flagged": False, "error": "HTTP 500"}, "failed"),
    ({"flagged": False, "details": ["✓ No threats detected"]}, "passed"),
])
def test_the_vendor_and_the_verdict_of_an_old_benchmark_agree(vendor, state):
    passed = {"vendor": "LLM Guard", "flagged": False}
    assert vendor_row(vendor)["state"] == state
    assert verdict_of_saved({"results": [passed, vendor]}) == {
        "detected": "detected_only", "failed": "scan_error"}.get(state, "passed")


def test_the_error_of_a_model_is_not_shown_as_its_reply(app, signed_in):
    sentence = "Error calling OpenAI: 429 Client Error"
    with app.app_context():
        db.session.add(Log(uuid="old", timestamp=datetime.now(), prompt="hi", result_json={
            "inbound_result": CLEAN, "openai_response": sentence}, request_json={"use_guardrails": True}))
        db.session.commit()
        upgrade_log_rows()
    run = signed_in.get("/api/runs/old").get_json()
    assert (run["verdict"], run["error"]) == ("model_error", sentence)
    assert run["result"]["openai_response"] is None
    assert run["result"]["llm_error"]["message"] == sentence


def test_a_gateway_run_is_stored_with_its_verdict(app):
    record_gateway_log({"prompt": "x", "verdict": "ALLOWED", "result": {"ms": 12, "inspected": True},
                        "request": {"provider": "openai", "model": "m"}})
    with app.app_context():
        row = Log.query.one()
        assert (row.kind, row.verdict, row.provider, row.model, row.total_ms) == (
            "gateway", "passed", "openai", "m", 12)


def test_deleting_an_unknown_run_is_not_a_success(signed_in):
    assert signed_in.delete("/api/logs/nope").status_code == 404
