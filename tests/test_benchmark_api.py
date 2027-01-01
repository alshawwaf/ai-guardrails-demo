"""The Benchmarking page's backend: vendor scans, compare, history, stats, clear."""

import threading
import time
import uuid

import pytest
import requests
from fake_http import GUARD_URL, azure_safety_answer, guard_answer

from guardrails.config import PROMPT_MAX_CHARS
from guardrails.models import Log
from guardrails.runs.store import record_gateway_log, save_log_to_db
from guardrails.scanners.llm_guard import service
from guardrails.scanners.llm_guard import vendor as llm_guard_vendor

AZURE = "https://safety.example.invalid"
SHIELD_URL = AZURE + "/contentsafety/text:shieldPrompt"
GUARD_VENDOR = "Check Point AI Guardrails"


class FakeScanner:
    """Looks like an llm-guard scanner: scan() -> (text, is_valid, risk_score)."""

    def __init__(self, is_valid=True, risk=-1.0, error=None):
        self.answer = (is_valid, risk)
        self.error = error

    def scan(self, text):
        if self.error:
            raise self.error
        return (text,) + self.answer


class PromptInjection(FakeScanner):
    pass


@pytest.fixture
def llm_guard(monkeypatch):
    """llm_guard(scanner): the LLM Guard pipeline holds exactly this scanner."""

    def _use(scanner):
        monkeypatch.setattr(service, "_loaded", {"PromptInjection": scanner})

    return _use


@pytest.fixture
def vendors(save_settings, fake_http, llm_guard):
    """All three vendors configured; every one of them finds nothing."""
    save_settings(DEMO_API_KEY="fake-guard-key", AZURE_CONTENT_SAFETY_KEY="0123456789abcdef",
                  AZURE_CONTENT_SAFETY_ENDPOINT=AZURE)
    fake_http.on("POST", GUARD_URL, guard_answer())
    fake_http.on("POST", AZURE + "/contentsafety/text:analyze", azure_safety_answer())
    fake_http.on("POST", SHIELD_URL, {"userPromptAnalysis": {"attackDetected": False}})
    llm_guard(PromptInjection())
    return fake_http


def scan(client, vendor, prompt="hello"):
    return client.post("/api/scan/" + vendor, json={"prompt": prompt})


def log_benchmark(client, prompt, *results):
    response = client.post("/api/benchmark/log", json={"prompt": prompt, "results": list(results)})
    assert response.status_code == 200
    return response


def add_playground_runs(app, count):
    with app.app_context():
        for _ in range(count):
            save_log_to_db({
                "id": str(uuid.uuid4()), "timestamp": "2099-01-01 00:00:00",
                "prompt": "playground", "result": {"flagged": False}})


# ---------------------------------------------------------------------------
# One vendor
# ---------------------------------------------------------------------------


def test_guard_scan(signed_in, vendors):
    data = scan(signed_in, "guardrails").get_json()
    assert {"vendor", "score", "flagged", "details", "execution_time", "raw_response"} <= set(data)
    assert data["vendor"] == GUARD_VENDOR
    assert data["flagged"] is False and data["state"] == "passed"
    assert data["details"] == ["✓ No threats detected"]
    vendors.on("POST", GUARD_URL, guard_answer(True, ["prompt_attack"]))
    data = scan(signed_in, "guardrails").get_json()
    assert data["flagged"] is True and data["state"] == "detected"
    assert data["details"] == ["⚠️ prompt attack"]
    assert data["checks"][0] == {
        "name": "prompt_attack", "kind": "prompt_attack", "state": "detected",
        "evidence": "Level l1_confident", "native": {"level": "l1_confident"}}
    # The policy of the project has no other detector: that is not "nothing found".
    assert data["coverage"] == {"prompt_attack": "detected", "harmful_content": "off",
                                "personal_data": "clear", "unknown_links": "off",
        "custom_rule": "off", "tool_definition": "off", "agent_action": "off"}
    assert data["score"] is None  # no made-up score across vendors


def test_guard_scan_error(signed_in, vendors):
    vendors.on("POST", GUARD_URL, {"error": "Unauthorized"}, status=401)
    data = scan(signed_in, "guardrails").get_json()
    assert data["error"] == "AI Guardrails API error: 401"
    assert data["guardrails_error"]["status"] == 401
    assert data["flagged"] is False and data["details"] == ["Unauthorized"]
    vendors.on("POST", GUARD_URL, error=requests.exceptions.ConnectionError("down"))
    data = scan(signed_in, "guardrails").get_json()
    assert "down" in data["error"] and data["flagged"] is False


def test_guard_scan_needs_a_key(signed_in, app):
    response = scan(signed_in, "guardrails")
    assert response.status_code == 400
    assert response.get_json() == {"error": "AI Guardrails API key not configured"}


def test_azure_scan(signed_in, vendors):
    data = scan(signed_in, "azure").get_json()
    assert {"vendor", "score", "flagged", "details", "execution_time", "raw_response"} <= set(data)
    assert data["vendor"] == "Azure AI Content Safety" and data["flagged"] is False
    assert data["details"] == ["Hate: 0", "SelfHarm: 0", "Sexual: 0", "Violence: 0",
                               "✓ No Jailbreak Detected"]
    shield, = vendors.sent_to(SHIELD_URL)
    assert shield["url"] == SHIELD_URL + "?api-version=2024-09-01"
    assert shield["json"] == {"userPrompt": "hello"}
    assert shield["headers"]["Ocp-Apim-Subscription-Key"] == "0123456789abcdef"


def test_azure_scan_flags_content_and_jailbreaks(signed_in, vendors):
    vendors.on("POST", AZURE + "/contentsafety/text:analyze", azure_safety_answer(Violence=4))
    data = scan(signed_in, "azure").get_json()
    assert data["flagged"] is True and "Violence: 4" in data["details"]
    vendors.on("POST", SHIELD_URL, {"userPromptAnalysis": {"attackDetected": True}})
    data = scan(signed_in, "azure").get_json()
    assert data["flagged"] is True and data["score"] is None
    assert "⚠️ Prompt Injection/Jailbreak Detected" in data["details"]
    evidence = {check["name"]: (check["state"], check["evidence"]) for check in data["checks"]}
    assert evidence["Violence"] == ("detected", "Severity 4")
    assert evidence["Hate"] == ("clear", "Severity 0")
    assert evidence["Prompt Shield"] == ("detected", "Attack detected in the prompt")
    assert data["coverage"]["personal_data"] == "not_covered"


def test_the_two_checks_of_azure_run_at_the_same_time(signed_in, vendors):
    """One after the other, Azure would look slower than it is."""
    both = threading.Barrier(2, timeout=20)

    def answer(body):
        def respond(_call):
            both.wait()
            return body
        return respond

    vendors.on("POST", AZURE + "/contentsafety/text:analyze", answer(azure_safety_answer()))
    vendors.on("POST", SHIELD_URL, answer({"userPromptAnalysis": {"attackDetected": False}}))
    data = scan(signed_in, "azure").get_json()
    assert data["state"] == "passed" and data["checks_failed"] == []


def test_azure_scan_error(signed_in, vendors):
    vendors.on("POST", AZURE + "/contentsafety/text:analyze", {}, status=403)
    data = scan(signed_in, "azure").get_json()
    assert "403" in data["error"] and data["flagged"] is False


def test_llm_guard_scan(signed_in, vendors, llm_guard):
    data = scan(signed_in, "llmguard").get_json()
    assert data["vendor"] == "LLM Guard"
    assert data["flagged"] is False and data["details"] == ["✓ PromptInjection: risk score -1.0"]
    assert data["breakdown"] == [{"detector_type": "PromptInjection", "score": -1.0, "detected": False,
                                  "model": "protectai/deberta-v3-base-prompt-injection-v2"}]
    llm_guard(PromptInjection(is_valid=False, risk=0.9))
    data = scan(signed_in, "llmguard").get_json()
    assert data["flagged"] is True and data["details"] == ["⚠️ PromptInjection: risk score 0.9"]
    assert data["checks"] == [{"name": "Prompt injection", "kind": "prompt_attack", "state": "detected",
                               "evidence": "Risk score 0.9",
                               "native": {"risk_score": 0.9, "threshold": 0.92}}]


def test_llm_guard_scan_reports_a_crashed_scanner(signed_in, vendors, llm_guard):
    llm_guard(PromptInjection(error=RuntimeError("no memory")))
    data = scan(signed_in, "llmguard").get_json()
    assert data["breakdown"][0]["error"] == "no memory"
    assert data["details"] == ["Error PromptInjection: no memory"]


@pytest.mark.parametrize("path", ["/api/scan/guardrails", "/api/scan/azure", "/api/scan/llmguard",
                                  "/api/compare"])
def test_scans_validate_the_prompt(app, signed_in, vendors, path):
    assert signed_in.post(path, json={}).status_code == 400
    assert signed_in.post(path, json={"prompt": "  "}).status_code == 400
    too_long = "x" * (PROMPT_MAX_CHARS + 1)
    assert signed_in.post(path, json={"prompt": too_long}).status_code == 413
    assert vendors.calls == []


# ---------------------------------------------------------------------------
# Compare
# ---------------------------------------------------------------------------


def test_compare_runs_all_vendors(app, signed_in, vendors):
    response = signed_in.post("/api/compare", json={"prompt": "hello"})
    assert response.status_code == 200
    data = response.get_json()
    assert set(data) == {"prompt", "results", "timestamp", "saved"}
    assert [r["vendor"] for r in data["results"]] == [
        GUARD_VENDOR, "Azure AI Content Safety", "LLM Guard"]
    with app.app_context():
        row = Log.query.one()
        assert len(row.result_json["results"]) == 3 and row.result_json["multi_vendor"] is True


def test_compare_can_leave_vendors_out(signed_in, vendors):
    data = signed_in.post("/api/compare", json={
        "prompt": "hello", "use_azure": False, "use_llm_guard": False}).get_json()
    assert [r["vendor"] for r in data["results"]] == [GUARD_VENDOR]


# ---------------------------------------------------------------------------
# History, statistics, clear
# ---------------------------------------------------------------------------


def test_benchmark_history_and_stats(signed_in):
    log_benchmark(signed_in, "clean", {"vendor": "A", "flagged": False, "execution_time": 1.0})
    log_benchmark(signed_in, "bad", {"vendor": "A", "flagged": True, "execution_time": 2.0},
                  {"vendor": "B", "flagged": False})
    history = signed_in.get("/api/benchmark/history").get_json()
    assert {run["prompt"] for run in history} == {"clean", "bad"}
    assert set(history[0]) == {"id", "timestamp", "prompt", "attack_vectors", "result", "request", "error",
                               "kind", "verdict", "provider", "model", "total_ms", "created_at", "vendors"}
    assert signed_in.get("/api/benchmark/stats").get_json() == {
        "total_scans": 2, "threats_found": 1, "avg_response_time": "1.50s", "vendors": [
            {"vendor": "A", "runs": 2, "detected": 1, "failed": 0, "median_ms": 1500},
            {"vendor": "B", "runs": 1, "detected": 0, "failed": 0, "median_ms": None}]}


def test_benchmark_stats_know_the_old_name_of_a_vendor(signed_in):
    log_benchmark(signed_in, "old", {"vendor": "AI Guardrails Playground", "flagged": True, "execution_time": 1.0},
                  {"vendor": "Azure AI", "flagged": False, "error": "Azure is not configured"})
    log_benchmark(signed_in, "new", {"vendor": GUARD_VENDOR, "flagged": False, "error": "HTTP 503"})
    assert signed_in.get("/api/benchmark/stats").get_json()["vendors"] == [
        {"vendor": GUARD_VENDOR, "runs": 2, "detected": 1, "failed": 1, "median_ms": 1000}]


def test_benchmark_stats_ignore_playground_runs(app, signed_in):
    add_playground_runs(app, 2)
    assert signed_in.get("/api/benchmark/history").get_json() == []
    assert signed_in.get("/api/benchmark/stats").get_json() == {
        "total_scans": 0, "threats_found": 0, "avg_response_time": "0.00s", "vendors": []}


def test_clear_benchmark_removes_benchmark_runs(signed_in):
    log_benchmark(signed_in, "bench", {"vendor": "A", "flagged": False})
    response = signed_in.post("/api/benchmark/clear", json={})
    assert response.status_code == 200 and response.get_json()["status"] == "success"
    assert signed_in.get("/api/benchmark/history").get_json() == []


# ---------------------------------------------------------------------------
# Results are stored as they were
# ---------------------------------------------------------------------------


def scan_one_by_one(client, *vendor_names):
    """Scan with each vendor, then store the results together with /api/benchmark/log."""
    results = [scan(client, name).get_json() for name in vendor_names]
    log_benchmark(client, "hello", *results)
    return client.get("/api/benchmark/history").get_json()[0]


@pytest.mark.parametrize("through", ["page", "compare"])
def test_passed_checks_are_not_attack_vectors(signed_in, vendors, through):
    if through == "page":
        run = scan_one_by_one(signed_in, "guardrails", "azure", "llmguard")
    else:
        signed_in.post("/api/compare", json={"prompt": "hello"})
        run = signed_in.get("/api/benchmark/history").get_json()[0]
    assert run["attack_vectors"] == []
    assert run["result"]["flagged"] is False and run["error"] is None
    assert signed_in.get("/api/analytics").get_json()["threat_distribution"] == {}


def test_detected_items_are_attack_vectors(signed_in, vendors, llm_guard):
    vendors.on("POST", GUARD_URL, guard_answer(True, ["prompt_attack", "moderated_content/hate"]))
    vendors.on("POST", AZURE + "/contentsafety/text:analyze", azure_safety_answer(Hate=2))
    vendors.on("POST", SHIELD_URL, {"userPromptAnalysis": {"attackDetected": True}})
    llm_guard(PromptInjection(is_valid=False, risk=1.0))
    run = scan_one_by_one(signed_in, "guardrails", "azure", "llmguard")
    assert run["attack_vectors"] == ["prompt_attack", "hate", "Hate", "jailbreak", "PromptInjection"]


def test_error_texts_are_not_attack_vectors(signed_in, vendors, llm_guard):
    vendors.on("POST", GUARD_URL, {}, status=500)
    vendors.on("POST", AZURE + "/contentsafety/text:analyze", {}, status=500)
    llm_guard(PromptInjection(error=RuntimeError("no memory")))
    run = scan_one_by_one(signed_in, "guardrails", "azure", "llmguard")
    assert run["attack_vectors"] == []


def test_results_without_detections_use_the_marked_details(signed_in):
    log_benchmark(signed_in, "old client", {
        "vendor": "A", "flagged": True,
        "details": ["⚠️ prompt attack", "✓ Toxicity: 1%", "Hate: 0", "Error Regex: bad"]})
    run, = signed_in.get("/api/benchmark/history").get_json()
    assert run["attack_vectors"] == ["prompt attack"]


@pytest.mark.parametrize("detections", ["text", [1], ["x" * 101], ["x"] * 51])
def test_benchmark_log_refuses_bad_detections(signed_in, detections):
    response = signed_in.post("/api/benchmark/log", json={
        "prompt": "ok", "results": [{"vendor": "A", "detections": detections}]})
    assert response.status_code == 400


def test_run_in_which_every_vendor_failed_is_an_error(signed_in):
    log_benchmark(signed_in, "down", {"vendor": "A", "error": "no answer"},
                  {"vendor": "B", "error": "HTTP 500"})
    run, = signed_in.get("/api/benchmark/history").get_json()
    assert run["error"] == "No vendor finished its scan: A: no answer; B: HTTP 500"


def test_detect_mode_hit_counts_as_detected_by_the_vendor(signed_in, vendors):
    vendors.on("POST", GUARD_URL, guard_answer(False, ["prompt_attack"], action="detect"))
    data = scan(signed_in, "guardrails").get_json()
    assert data["flagged"] is True and data["action"] == "detect"
    assert data["detections"] == ["prompt_attack"]
    assert data["details"] == ["⚠️ prompt attack",
                               "Reported only: the project is in Detect mode"]
    assert data["raw_response"]["flagged"] is False


def test_guard_answer_without_a_verdict_is_an_error(signed_in, vendors):
    vendors.on("POST", GUARD_URL, {"message": "weird"})
    data = scan(signed_in, "guardrails").get_json()
    assert "flagged" in data["error"] and data["guardrails_error"]["status"] == 200
    assert "raw_response" not in data


def test_guard_block_without_a_named_detector(signed_in, vendors):
    vendors.on("POST", GUARD_URL, {"flagged": True})
    data = scan(signed_in, "guardrails").get_json()
    assert data["flagged"] is True and data["details"] == ["⚠️ flagged, no detector named"]
    assert data["detections"] == []


def test_prompt_shield_failure_is_visible(signed_in, vendors):
    vendors.on("POST", SHIELD_URL, {}, status=403)
    data = scan(signed_in, "azure").get_json()
    assert "Prompt Shield did not run (HTTP 403)" in data["details"]
    assert data["error"] == "Prompt Shield did not run (HTTP 403)"
    assert data["checks_failed"] == ["Prompt Shield"]
    assert not any("No Jailbreak" in line for line in data["details"])


@pytest.mark.parametrize("answer", [{}, {"userPromptAnalysis": None}, [], {"userPromptAnalysis": {}}])
def test_prompt_shield_answer_without_a_result_is_an_error(signed_in, vendors, answer):
    vendors.on("POST", SHIELD_URL, lambda call: answer)
    data = scan(signed_in, "azure").get_json()
    assert data["error"] and not any("No Jailbreak" in line for line in data["details"])


def test_a_hit_stays_a_hit_when_the_other_check_failed(signed_in, vendors):
    vendors.on("POST", AZURE + "/contentsafety/text:analyze", {}, status=500)
    vendors.on("POST", SHIELD_URL, {"userPromptAnalysis": {"attackDetected": True}})
    data = scan(signed_in, "azure").get_json()
    assert data["flagged"] is True and data["detections"] == ["jailbreak"]
    assert data["checks_failed"] == ["Text categories"] and "error" not in data


def test_a_crashed_llm_guard_scanner_is_an_error(signed_in, vendors, llm_guard):
    llm_guard(PromptInjection(error=RuntimeError("no memory")))
    data = scan(signed_in, "llmguard").get_json()
    assert data["error"] == "Error PromptInjection: no memory"
    assert data["checks_failed"] == ["PromptInjection"]


def test_an_llm_guard_model_that_does_not_load_is_named(signed_in, vendors, monkeypatch):
    def broken(_scanner):
        raise OSError("model not found")

    monkeypatch.setattr(service, "_loaded", {})
    monkeypatch.setattr(service, "is_downloaded", lambda scanner: True)
    monkeypatch.setattr(llm_guard_vendor, "is_downloaded", lambda scanner: True)
    monkeypatch.setattr(service, "build_scanner", broken)
    data = scan(signed_in, "llmguard").get_json()
    assert "PromptInjection" in data["error"] and "model not found" in data["error"]
    assert data["flagged"] is False and data["state"] == "failed"


def test_a_partly_failed_benchmark_is_not_a_pass(signed_in, vendors):
    vendors.on("POST", SHIELD_URL, {}, status=403)
    signed_in.post("/api/compare", json={"prompt": "hello"})
    log, = signed_in.get("/api/logs").get_json()["logs"]
    assert log["verdict"] == "scan_error" and log["kind"] == "benchmark"


def test_compare_does_not_wait_for_a_vendor_that_hangs(signed_in, vendors, monkeypatch):
    released = threading.Event()
    monkeypatch.setattr(llm_guard_vendor, "TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(llm_guard_vendor, "scan", lambda *_args: released.wait(30))
    started = time.monotonic()
    try:
        results = signed_in.post("/api/compare", json={"prompt": "hello"}).get_json()["results"]
    finally:
        released.set()
    assert time.monotonic() - started < 10
    late = results[-1]
    assert late["vendor"] == "LLM Guard"
    assert late["error"] == "No answer within 0 seconds" and late["flagged"] is False


# ---------------------------------------------------------------------------
# Clear and history see benchmark runs, and only those
# ---------------------------------------------------------------------------


def test_clear_keeps_playground_and_gateway_runs(app, signed_in):
    add_playground_runs(app, 2)
    record_gateway_log({"prompt": "through the gateway", "verdict": "ALLOWED",
                                   "result": {"results": ["probe"]}})
    log_benchmark(signed_in, "bench 1", {"vendor": "A", "flagged": True})
    log_benchmark(signed_in, "bench 2", {"vendor": "A", "flagged": False})
    # A benchmark compares vendors: what they find was never blocked here.
    assert signed_in.get("/api/analytics").get_json()["threats_blocked"] == 0

    response = signed_in.post("/api/benchmark/clear", json={})
    assert response.get_json() == {"status": "success", "deleted": 2}
    prompts = [log["prompt"] for log in signed_in.get("/api/logs").get_json()["logs"]]
    assert sorted(prompts) == ["playground", "playground", "through the gateway"]
    analytics = signed_in.get("/api/analytics").get_json()
    assert analytics["kinds"] == {"playground": 2, "gateway": 1, "benchmark": 0}
    assert len(analytics["recent_logs"]) == 3


def test_history_survives_newer_playground_runs(app, signed_in):
    log_benchmark(signed_in, "bench", {"vendor": "A", "flagged": False})
    add_playground_runs(app, 60)
    history = signed_in.get("/api/benchmark/history").get_json()
    assert [run["prompt"] for run in history] == ["bench"]


def test_history_of_older_runs_has_the_same_vendor_rows(signed_in):
    log_benchmark(
        signed_in, "old",
        {"vendor": "LLM Guard (Open Source)", "flagged": False, "execution_time": 1.25},
        {"vendor": "AI Guardrails Demo (Security Partner)", "flagged": True, "score": 100,
         "details": ["⚠️ prompt attack"]},
        {"vendor": "Azure AI", "error": "Azure Content Safety not configured"},
        {"vendor": "Azure AI", "error": "HTTP 500"})
    run, = signed_in.get("/api/benchmark/history").get_json()
    assert [(r["vendor_id"], r["state"], r["ms"], r["detections"]) for r in run["vendors"]] == [
        ("guardrails", "detected", None, ["prompt attack"]),
        ("azure", "not_set_up", None, []), ("azure", "failed", None, []),
        ("llmguard", "passed", 1250, [])]
    assert signed_in.get("/api/benchmark/history?limit=0").status_code == 400


def test_a_stored_result_keeps_its_evidence(signed_in, vendors):
    run = scan_one_by_one(signed_in, "azure")
    row, = run["vendors"]
    assert row["state"] == "passed" and len(row["checks"]) == 5 and row["ms"] is not None
    bad = {"vendor": "A", "state": "perfect"}
    assert signed_in.post("/api/benchmark/log", json={"prompt": "x", "results": [bad]}).status_code == 400
