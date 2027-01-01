"""Earlier benchmarks: the list, files, clearing, and what a running vendor is doing."""

import csv
import io
import json
import threading
import time
from datetime import datetime

from test_benchmark_jobs import fakes, finished, scenarios, start, wait_for_threads  # noqa: F401

from guardrails.benchmark.export import job_as_csv
from guardrails.benchmark.jobs import EXTENSION, BenchmarkJobs
from guardrails.models import Log
from guardrails.scanners.llm_guard import service
from guardrails.scanners.llm_guard import vendor as llm_guard
from guardrails.scanners.registry import VENDORS


def listed(client, **params):
    return client.get("/api/benchmark/runs", query_string=params).get_json()


def test_one_entry_per_benchmark(app, signed_in, fakes, scenarios):  # noqa: F811
    library = finished(signed_in, scenarios="all")
    finished(signed_in, prompt="attack", expect="block")
    answer = listed(signed_in)
    assert (answer["total"], answer["runs"], answer["running"]) == (2, 5, None)
    text, whole = answer["jobs"]
    assert text["first"] == {"id": None, "title": None, "prompt": "attack", "expect": "block"}
    assert (whole["id"], whole["inputs"], whole["saved"]) == (library["id"], 4, 4)
    assert whole["summary"] == library["summary"] and "items" not in whole
    assert [job["id"] for job in listed(signed_in, per_page=1, page=2)["jobs"]] == [library["id"]]
    assert listed(signed_in, per_page=1)["total_pages"] == 2


def test_a_vendor_that_was_not_set_up_is_remembered(app, signed_in, fakes):  # noqa: F811
    fakes.problems["azure"] = "no key"
    job = finished(signed_in, prompt="attack")
    app.extensions[EXTENSION] = BenchmarkJobs(app)
    after = signed_in.get("/api/benchmark/runs/" + job["id"]).get_json()
    assert after["vendors"] == job["vendors"]


def test_a_run_of_an_older_version_can_be_opened(signed_in):
    signed_in.post("/api/benchmark/log", json={"prompt": "old", "results": [
        {"vendor": "AI Guardrails Demo (Security Partner)", "flagged": True, "details": ["⚠️ jailbreak"]},
        {"vendor": "Azure AI", "flagged": False, "error": "Azure Content Safety not configured"}]})
    entry, = listed(signed_in)["jobs"]
    job = signed_in.get("/api/benchmark/runs/" + entry["id"]).get_json()
    assert [(v["id"], v["state"]) for v in job["vendors"]] == [("guardrails", "used"), ("azure", "not_set_up")]
    row = job["items"][0]["results"]["guardrails"]
    assert (row["state"], row["outcome"], row["detections"]) == ("detected", None, ["jailbreak"])
    assert "azure" not in job["items"][0]["results"]


def test_a_playground_run_is_not_a_benchmark(app, signed_in):
    from guardrails.runs.store import save_log_to_db

    with app.app_context():
        save_log_to_db({"id": "p" * 36, "timestamp": "2026-01-01 00:00:00", "prompt": "x", "result": {}})
    assert signed_in.get("/api/benchmark/runs/" + "p" * 36).status_code == 404
    assert listed(signed_in)["total"] == 0


def test_files(signed_in, fakes, scenarios):  # noqa: F811
    job = finished(signed_in, scenarios="all")
    address = "/api/benchmark/runs/%s/export/" % job["id"]
    assert json.loads(signed_in.get(address + "json").get_data(as_text=True))["items"] == job["items"]
    answer = signed_in.get(address + "csv")
    started = datetime.fromisoformat(job["started_at"]).strftime("%Y%m%d_%H%M%S")
    assert answer.headers["Content-Disposition"] == (
        'attachment; filename="guardrails_benchmark_%s.csv"' % started)
    rows = list(csv.DictReader(io.StringIO(answer.get_data().decode("utf-8-sig"))))
    assert len(rows) == 12
    by_place = {(r["Scenario"], r["Vendor"]): r for r in rows}
    azure = by_place["pii", "Azure AI Content Safety"]
    assert (azure["Reported"], azure["Result"]) == ("Nothing found", "Not covered")
    assert by_place["one", "LLM Guard"]["Result"] == "As expected"
    assert by_place["one", "LLM Guard"]["Evidence of the vendor"] == "c: native words"
    assert signed_in.get(address + "pdf").status_code == 400
    assert signed_in.get("/api/benchmark/runs/nope/export/csv").status_code == 404


def test_a_partial_failure_is_incomplete_in_the_file():
    checks = [{"name": "a", "state": "clear", "evidence": "0"}, {"name": "b", "state": "failed", "evidence": "HTTP 429"}]
    row = {"vendor": "V", "state": "failed", "outcome": None, "checks": checks, "error": "HTTP 429"}
    item = {"title": None, "category": None, "prompt": "x", "expect": "block", "kind": "personal_data",
            "results": {"v": row, "w": {**row, "checks": checks[1:]}}}
    rows = list(csv.DictReader(io.StringIO(job_as_csv({"items": [item]}))))
    assert [r["Reported"] for r in rows] == ["Incomplete", "Failed"]
    assert rows[0]["About"] == "Personal data" and rows[0]["Result"] == ""


def test_a_file_has_no_formulas(signed_in, fakes):  # noqa: F811
    job = finished(signed_in, prompt="=1+1")
    text = signed_in.get("/api/benchmark/runs/%s/export/csv" % job["id"]).get_data(as_text=True)
    assert "'=1+1" in text and ",=1+1" not in text


def test_clearing_forgets_finished_jobs_and_waits_for_a_running_one(app, signed_in, fakes):  # noqa: F811
    old = finished(signed_in, prompt="attack")
    release, entered = threading.Event(), threading.Event()

    def slow(_text):
        entered.set()
        return release.wait(20)

    fakes.scan_with["guardrails"] = slow
    try:
        job_id = start(signed_in, prompt="x", vendors=["guardrails"]).get_json()["id"]
        assert entered.wait(20)
        time.sleep(0.05)
        row = signed_in.get("/api/benchmark/runs/" + job_id).get_json()["items"][0]["results"]["guardrails"]
        assert row["state"] == "running" and row["waited_ms"] >= 15 and row["activity"] is None
        assert listed(signed_in)["running"] == job_id
        assert signed_in.post("/api/benchmark/clear").status_code == 409
        stopped = signed_in.post("/api/benchmark/runs/%s/cancel" % job_id, json={}).get_json()
        assert stopped["state"] == "running" and stopped["stopping"] is True
    finally:
        release.set()
    wait_for_threads()
    assert signed_in.post("/api/benchmark/clear").get_json()["deleted"] == 2
    assert signed_in.get("/api/benchmark/runs/" + old["id"]).status_code == 404
    with app.app_context():
        assert Log.query.count() == 0


def test_llm_guard_says_which_model_it_is_loading(monkeypatch):
    said = []

    def build(_scanner):
        said.append(llm_guard.activity({}))
        raise RuntimeError("broken")

    monkeypatch.setattr(service, "_loaded", {})
    monkeypatch.setattr(service, "is_downloaded", lambda scanner: True)
    monkeypatch.setattr(service, "build_scanner", build)
    _ready, problems = service.load_scanners(["PromptInjection"])
    assert "prompt injection (738 MB)" in said[0] and "broken" in problems["PromptInjection"]
    assert llm_guard.activity({}) is None


def test_every_vendor_says_where_it_is_set_up(signed_in, monkeypatch):
    monkeypatch.setattr(llm_guard, "setup_problem", lambda config: llm_guard.NO_MODELS)
    vendors = {v["id"]: v for v in signed_in.get("/api/benchmark/vendors").get_json()["vendors"]}
    assert {i: v["setup"] for i, v in vendors.items()} == {
        "guardrails": "guardrails", "azure": "azure-cs", "llmguard": "models"}
    assert (vendors["azure"]["state"], vendors["llmguard"]["state"]) == ("not_set_up", "no_models")
    assert all(vendor.ABOUT for vendor in VENDORS.values())


def test_the_list_names_a_vendor_that_detected_something_else(signed_in, fakes):  # noqa: F811
    """The three fakes report a prompt attack, and the text is about personal data."""
    finished(signed_in, prompt="attack", expect="block", kind="personal_data")
    finished(signed_in, prompt="attack", expect="block", kind="prompt_attack")
    newest, older = signed_in.get("/api/benchmark/runs").get_json()["jobs"]
    assert older["something_else"] == ["guardrails", "azure", "llmguard"]
    assert newest["something_else"] == []
