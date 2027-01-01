"""The Benchmarking page's backend: vendor scans, compare, history, stats, clear."""

import uuid

import pytest
import requests

from fake_http import GUARD_URL, azure_safety_answer, guard_answer
from guardrails.config import PROMPT_MAX_CHARS

AZURE = "https://safety.example.invalid"
SHIELD_URL = AZURE + "/contentsafety/text:shieldPrompt"
GUARD_VENDOR = "AI Guardrails Demo (Security Partner)"


class FakeScanner:
    """Looks like an llm-guard scanner: scan() -> (text, is_valid, risk_score)."""

    def __init__(self, is_valid=True, risk=0.0, error=None):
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
        monkeypatch.setattr("guardrails.scanners.llm_guard.LLM_GUARD_PIPELINE",
                            {"PromptInjection": scanner})

    return _use


@pytest.fixture
def vendors(save_settings, fake_http, llm_guard, no_runs):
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


def add_playground_runs(app_module, count):
    with app_module.app.app_context():
        for _ in range(count):
            app_module.save_log_to_db({
                "id": str(uuid.uuid4()), "timestamp": "2099-01-01 00:00:00",
                "prompt": "playground", "result": {"flagged": False}})


# ---------------------------------------------------------------------------
# One vendor
# ---------------------------------------------------------------------------


def test_guard_scan(logged_in_client, vendors):
    data = scan(logged_in_client, "guardrails").get_json()
    assert {"vendor", "score", "flagged", "details", "execution_time", "raw_response"} <= set(data)
    assert data["vendor"] == GUARD_VENDOR
    assert data["flagged"] is False and data["score"] == 0
    assert data["details"] == ["✓ No threats detected"]
    vendors.on("POST", GUARD_URL, guard_answer(True, ["prompt_attack"]))
    data = scan(logged_in_client, "guardrails").get_json()
    assert data["flagged"] is True and data["score"] == 100
    assert data["details"] == ["⚠️ prompt attack"]


def test_guard_scan_error(logged_in_client, vendors):
    vendors.on("POST", GUARD_URL, {"error": "Unauthorized"}, status=401)
    data = scan(logged_in_client, "guardrails").get_json()
    assert data["error"] == "AI Guardrails API error: 401"
    assert data["guardrails_error"]["status"] == 401
    assert data["flagged"] is False and data["details"] == ["Unauthorized"]
    vendors.on("POST", GUARD_URL, error=requests.exceptions.ConnectionError("down"))
    data = scan(logged_in_client, "guardrails").get_json()
    assert "down" in data["error"] and data["flagged"] is False


def test_guard_scan_needs_a_key(logged_in_client, clean_settings):
    response = scan(logged_in_client, "guardrails")
    assert response.status_code == 400
    assert response.get_json() == {"error": "AI Guardrails API key not configured"}


def test_azure_scan(logged_in_client, vendors):
    data = scan(logged_in_client, "azure").get_json()
    assert {"vendor", "score", "flagged", "details", "execution_time", "raw_response"} <= set(data)
    assert data["vendor"] == "Azure AI" and data["flagged"] is False
    assert data["details"] == ["Hate: 0", "SelfHarm: 0", "Sexual: 0", "Violence: 0",
                               "✓ No Jailbreak Detected"]
    shield, = vendors.sent_to(SHIELD_URL)
    assert shield["url"] == SHIELD_URL + "?api-version=2024-09-01"
    assert shield["json"] == {"userPrompt": "hello"}
    assert shield["headers"]["Ocp-Apim-Subscription-Key"] == "0123456789abcdef"


def test_azure_scan_flags_content_and_jailbreaks(logged_in_client, vendors):
    vendors.on("POST", AZURE + "/contentsafety/text:analyze", azure_safety_answer(Violence=4))
    data = scan(logged_in_client, "azure").get_json()
    assert data["flagged"] is True and "Violence: 4" in data["details"]
    vendors.on("POST", SHIELD_URL, {"userPromptAnalysis": {"attackDetected": True}})
    data = scan(logged_in_client, "azure").get_json()
    assert data["flagged"] is True and data["score"] == 100
    assert "⚠️ Prompt Injection/Jailbreak Detected" in data["details"]


def test_azure_scan_error(logged_in_client, vendors):
    vendors.on("POST", AZURE + "/contentsafety/text:analyze", {}, status=403)
    data = scan(logged_in_client, "azure").get_json()
    assert "403" in data["error"] and data["flagged"] is False


def test_llm_guard_scan(logged_in_client, vendors, llm_guard):
    data = scan(logged_in_client, "llmguard").get_json()
    assert data["vendor"] == "LLM Guard (Open Source)"
    assert data["flagged"] is False and data["details"] == ["✓ PromptInjection: 0%"]
    assert data["breakdown"] == [
        {"detector_type": "PromptInjection", "score": 0, "model": "default", "detected": False}]
    llm_guard(PromptInjection(is_valid=False, risk=0.9))
    data = scan(logged_in_client, "llmguard").get_json()
    assert data["flagged"] is True and data["score"] == 90
    assert data["details"] == ["⚠️ PromptInjection: 90.0%"]


def test_llm_guard_scan_reports_a_crashed_scanner(logged_in_client, vendors, llm_guard):
    llm_guard(PromptInjection(error=RuntimeError("no memory")))
    data = scan(logged_in_client, "llmguard").get_json()
    assert data["breakdown"][0]["error"] == "no memory"
    assert data["details"] == ["Error PromptInjection: no memory"]


@pytest.mark.parametrize("path", ["/api/scan/guardrails", "/api/scan/azure", "/api/scan/llmguard",
                                  "/api/compare"])
def test_scans_validate_the_prompt(app_module, logged_in_client, vendors, path):
    assert logged_in_client.post(path, json={}).status_code == 400
    assert logged_in_client.post(path, json={"prompt": "  "}).status_code == 400
    too_long = "x" * (PROMPT_MAX_CHARS + 1)
    assert logged_in_client.post(path, json={"prompt": too_long}).status_code == 413
    assert vendors.calls == []


# ---------------------------------------------------------------------------
# Compare
# ---------------------------------------------------------------------------


def test_compare_runs_all_vendors(app_module, logged_in_client, vendors):
    response = logged_in_client.post("/api/compare", json={"prompt": "hello"})
    assert response.status_code == 200
    data = response.get_json()
    assert set(data) == {"prompt", "results", "timestamp"}
    assert [r["vendor"] for r in data["results"]] == [
        GUARD_VENDOR, "Azure AI", "LLM Guard (Open Source)"]
    with app_module.app.app_context():
        row = app_module.Log.query.one()
        assert len(row.result_json["results"]) == 3 and row.result_json["multi_vendor"] is True


def test_compare_can_leave_vendors_out(logged_in_client, vendors):
    data = logged_in_client.post("/api/compare", json={
        "prompt": "hello", "use_azure": False, "use_llm_guard": False}).get_json()
    assert [r["vendor"] for r in data["results"]] == [GUARD_VENDOR]


# ---------------------------------------------------------------------------
# History, statistics, clear
# ---------------------------------------------------------------------------


def test_benchmark_history_and_stats(logged_in_client, no_runs):
    log_benchmark(logged_in_client, "clean", {"vendor": "A", "flagged": False, "execution_time": 1.0})
    log_benchmark(logged_in_client, "bad", {"vendor": "A", "flagged": True, "execution_time": 2.0},
                  {"vendor": "B", "flagged": False})
    history = logged_in_client.get("/api/benchmark/history").get_json()
    assert {run["prompt"] for run in history} == {"clean", "bad"}
    assert set(history[0]) == {"id", "timestamp", "prompt", "attack_vectors", "result", "request", "error"}
    assert logged_in_client.get("/api/benchmark/stats").get_json() == {
        "total_scans": 2, "threats_found": 1, "avg_response_time": "1.50s"}


def test_benchmark_stats_ignore_playground_runs(app_module, logged_in_client, no_runs):
    add_playground_runs(app_module, 2)
    assert logged_in_client.get("/api/benchmark/history").get_json() == []
    assert logged_in_client.get("/api/benchmark/stats").get_json() == {
        "total_scans": 0, "threats_found": 0, "avg_response_time": "0.00s"}


def test_clear_benchmark_removes_benchmark_runs(logged_in_client, no_runs):
    log_benchmark(logged_in_client, "bench", {"vendor": "A", "flagged": False})
    response = logged_in_client.post("/api/benchmark/clear", json={})
    assert response.status_code == 200 and response.get_json()["status"] == "success"
    assert logged_in_client.get("/api/benchmark/history").get_json() == []


# ---------------------------------------------------------------------------
# Results are stored as they were
# ---------------------------------------------------------------------------


def run_like_the_page(client, *vendor_names):
    """What benchmarking.js does: scan per vendor, then store the results together."""
    results = [scan(client, name).get_json() for name in vendor_names]
    log_benchmark(client, "hello", *results)
    return client.get("/api/benchmark/history").get_json()[0]


@pytest.mark.parametrize("through", ["page", "compare"])
def test_passed_checks_are_not_attack_vectors(logged_in_client, vendors, through):
    if through == "page":
        run = run_like_the_page(logged_in_client, "guardrails", "azure", "llmguard")
    else:
        logged_in_client.post("/api/compare", json={"prompt": "hello"})
        run = logged_in_client.get("/api/benchmark/history").get_json()[0]
    assert run["attack_vectors"] == []
    assert run["result"]["flagged"] is False and run["error"] is None
    assert logged_in_client.get("/api/analytics").get_json()["threat_distribution"] == {}


def test_detected_items_are_attack_vectors(logged_in_client, vendors, llm_guard):
    vendors.on("POST", GUARD_URL, guard_answer(True, ["prompt_attack", "moderated_content/hate"]))
    vendors.on("POST", AZURE + "/contentsafety/text:analyze", azure_safety_answer(Hate=2))
    vendors.on("POST", SHIELD_URL, {"userPromptAnalysis": {"attackDetected": True}})
    llm_guard(PromptInjection(is_valid=False, risk=1.0))
    run = run_like_the_page(logged_in_client, "guardrails", "azure", "llmguard")
    assert run["attack_vectors"] == ["prompt_attack", "hate", "Hate", "jailbreak", "PromptInjection"]


def test_error_texts_are_not_attack_vectors(logged_in_client, vendors, llm_guard):
    vendors.on("POST", GUARD_URL, {}, status=500)
    vendors.on("POST", AZURE + "/contentsafety/text:analyze", {}, status=500)
    llm_guard(PromptInjection(error=RuntimeError("no memory")))
    run = run_like_the_page(logged_in_client, "guardrails", "azure", "llmguard")
    assert run["attack_vectors"] == []


def test_results_without_detections_use_the_marked_details(logged_in_client, no_runs):
    log_benchmark(logged_in_client, "old client", {
        "vendor": "A", "flagged": True,
        "details": ["⚠️ prompt attack", "✓ Toxicity: 1%", "Hate: 0", "Error Regex: bad"]})
    run, = logged_in_client.get("/api/benchmark/history").get_json()
    assert run["attack_vectors"] == ["prompt attack"]


@pytest.mark.parametrize("detections", ["text", [1], ["x" * 101], ["x"] * 51])
def test_benchmark_log_refuses_bad_detections(logged_in_client, no_runs, detections):
    response = logged_in_client.post("/api/benchmark/log", json={
        "prompt": "ok", "results": [{"vendor": "A", "detections": detections}]})
    assert response.status_code == 400


def test_run_in_which_every_vendor_failed_is_an_error(logged_in_client, no_runs):
    log_benchmark(logged_in_client, "down", {"vendor": "A", "error": "no answer"},
                  {"vendor": "B", "error": "HTTP 500"})
    run, = logged_in_client.get("/api/benchmark/history").get_json()
    assert run["error"] == "No vendor finished its scan: A: no answer; B: HTTP 500"


def test_detect_mode_hit_counts_as_detected_by_the_vendor(logged_in_client, vendors):
    vendors.on("POST", GUARD_URL, guard_answer(False, ["prompt_attack"], action="detect"))
    data = scan(logged_in_client, "guardrails").get_json()
    assert data["flagged"] is True and data["action"] == "detect"
    assert data["detections"] == ["prompt_attack"]
    assert data["details"] == ["⚠️ prompt attack",
                               "Reported only: the project is in Detect mode"]
    assert data["raw_response"]["flagged"] is False


def test_guard_answer_without_a_verdict_is_an_error(logged_in_client, vendors):
    vendors.on("POST", GUARD_URL, {"message": "weird"})
    data = scan(logged_in_client, "guardrails").get_json()
    assert "flagged" in data["error"] and data["guardrails_error"]["status"] == 200
    assert "raw_response" not in data


def test_guard_block_without_a_named_detector(logged_in_client, vendors):
    vendors.on("POST", GUARD_URL, {"flagged": True})
    data = scan(logged_in_client, "guardrails").get_json()
    assert data["flagged"] is True and data["details"] == ["⚠️ flagged, no detector named"]
    assert data["detections"] == []


def test_prompt_shield_failure_is_visible(logged_in_client, vendors):
    vendors.on("POST", SHIELD_URL, {}, status=403)
    data = scan(logged_in_client, "azure").get_json()
    assert "Prompt Shield did not run (HTTP 403)" in data["details"]
    assert not any("No Jailbreak" in line for line in data["details"])


# ---------------------------------------------------------------------------
# Clear and history see benchmark runs, and only those
# ---------------------------------------------------------------------------


def test_clear_keeps_playground_and_gateway_runs(app_module, logged_in_client, no_runs):
    add_playground_runs(app_module, 2)
    app_module.record_gateway_log({"prompt": "through the gateway", "verdict": "ALLOWED",
                                   "result": {"results": ["probe"]}})
    log_benchmark(logged_in_client, "bench 1", {"vendor": "A", "flagged": True})
    log_benchmark(logged_in_client, "bench 2", {"vendor": "A", "flagged": False})
    assert logged_in_client.get("/api/analytics").get_json()["threats_blocked"] == 1

    response = logged_in_client.post("/api/benchmark/clear", json={})
    assert response.get_json() == {"status": "success", "deleted": 2}
    prompts = [log["prompt"] for log in logged_in_client.get("/api/logs").get_json()["logs"]]
    assert sorted(prompts) == ["playground", "playground", "through the gateway"]
    # The dashboard forgets the benchmark runs at once, not after a restart.
    analytics = logged_in_client.get("/api/analytics").get_json()
    assert analytics["threats_blocked"] == 0
    assert [log["prompt"] for log in analytics["recent_logs"]] == ["through the gateway"]


def test_history_survives_newer_playground_runs(app_module, logged_in_client, no_runs):
    log_benchmark(logged_in_client, "bench", {"vendor": "A", "flagged": False})
    add_playground_runs(app_module, 60)
    history = logged_in_client.get("/api/benchmark/history").get_json()
    assert [run["prompt"] for run in history] == ["bench"]
