"""What is missing for a demo, and the test of each connection."""

import pytest
from fake_http import ANTHROPIC_MESSAGES_URL, anthropic_answer

AZURE = "https://safety.example.invalid"


def readiness(client):
    data = client.get("/api/readiness").get_json()
    return data, {check["id"]: check for check in data["checks"]}


def try_service(client, service, **body):
    return client.post("/api/settings/test", json={"service": service, **body}).get_json()


def test_a_first_start_says_what_to_do(signed_in, fake_http, monkeypatch):
    monkeypatch.setattr("guardrails.scanners.llm_guard.service.is_installed", lambda: False)
    data, checks = readiness(signed_in)
    assert {name: check["state"] for name, check in checks.items()} == {
        "guard": "missing", "project_mode": "unknown", "model": "not_tested", "llm_guard": "off"}
    assert data["can_scan"] is False and data["can_ask_model"] is True  # Ollama needs no key
    assert checks["guard"]["action"]["href"] == "/settings#guardrails"
    assert checks["model"]["action"] == {
        "kind": "test", "text": "Test the connection", "href": None, "service": "ollama"}
    assert checks["llm_guard"]["required"] is False
    assert data["providers"]["azure"]["state"] == "missing"
    assert data["providers"]["azure"]["action"]["href"] == "/settings#azure-openai"
    assert fake_http.calls == []


def test_the_guard_test_finds_the_mode_and_the_policy(signed_in, demo_servers, monkeypatch):
    assert readiness(signed_in)[1]["guard"]["state"] == "not_tested"
    result = try_service(signed_in, "guardrails")
    assert result["ok"] is True and result["mode"] == "enforce" and result["ms"] >= 0
    assert "prompt_attack" in result["covers"] and "pii/email" in result["detectors"]
    checks = readiness(signed_in)[1]
    assert checks["guard"]["state"] == "ready" and checks["guard"]["tested_at"]
    assert checks["project_mode"]["state"] == "ready" and checks["project_mode"]["mode"] == "enforce"

    monkeypatch.setenv("DEMO_PROJECT_ID", "project-detect")  # nobody knows this project yet
    checks = readiness(signed_in)[1]
    assert checks["guard"]["state"] == "not_tested" and checks["project_mode"]["mode"] is None
    assert try_service(signed_in, "guardrails")["ok"] is True
    check = readiness(signed_in)[1]["project_mode"]
    assert check["state"] == "attention" and "blocks nothing" in check["message"]
    assert check["action"]["kind"] == "portal"


def test_every_scan_keeps_the_state_up_to_date(signed_in, demo_servers):
    signed_in.post("/api/analyze", json={"prompt": "hi", "use_guardrails": True})
    data, checks = readiness(signed_in)
    assert checks["guard"]["state"] == checks["model"]["state"] == "ready"
    assert checks["model"]["provider"] == "openai" and data["can_ask_model"] is True


@pytest.mark.parametrize("name, value, text, action", [
    ("DEMO_API_KEY", "a-wrong-key", "HTTP 401", "Check the key"),
    ("DEMO_PROJECT_ID", "project-unknown", "project-unknown", "Check the project ID"),
    ("DEMO_PROJECT_ID", "project-down", "HTTP 503", "Try again in a minute"),
])
def test_a_failed_guard_test_names_the_repair(signed_in, demo_servers, monkeypatch, name, value, text, action):
    monkeypatch.setenv(name, value)
    result = try_service(signed_in, "guardrails")
    assert result["ok"] is False and text in result["message"]
    data, checks = readiness(signed_in)
    assert checks["guard"]["state"] == "failed" and checks["guard"]["action"]["text"] == action
    assert checks["guard"]["code"] == result["code"]  # the page gives the same advice after a reload
    assert data["can_scan"] is False


def test_models(signed_in, demo_servers, monkeypatch):
    result = try_service(signed_in, "openai", model="demo-model")
    assert result["ok"] is True and result["model"] == "demo-model"
    monkeypatch.setenv("OPENAI_API_KEY", "a-wrong-key")
    result = try_service(signed_in, "openai")
    assert result["ok"] is False and result["code"] == "unauthorized"
    check = readiness(signed_in)[1]["model"]
    assert check["state"] == "failed" and check["action"]["href"] == "/settings#openai"


def test_ollama_is_asked_for_its_models_only(signed_in, demo_servers):
    result = try_service(signed_in, "ollama")
    assert result["ok"] is True and "demo-model is installed" in result["message"]
    check = readiness(signed_in)[0]["providers"]["ollama"]
    assert check["state"] == "ready" and check["answered"] is False  # nobody asked the model itself
    signed_in.post("/api/analyze", json={"prompt": "hi", "model_provider": "ollama"})
    assert readiness(signed_in)[0]["providers"]["ollama"]["answered"] is True
    result = try_service(signed_in, "ollama", model="other")
    assert result["ok"] is False and "ollama pull other" in result["message"]


def test_an_ollama_server_that_does_not_answer(signed_in):
    result = try_service(signed_in, "ollama")
    assert result["ok"] is False and "could not be reached" in result["message"]
    assert readiness(signed_in)[0]["providers"]["ollama"]["state"] == "failed"


def test_anthropic_and_azure_content_safety(signed_in, save_settings, fake_http):
    save_settings(ANTHROPIC_API_KEY="fake-anthropic-key", AZURE_CONTENT_SAFETY_KEY="fake-azure-key",
                  AZURE_CONTENT_SAFETY_ENDPOINT=AZURE)
    fake_http.on("POST", ANTHROPIC_MESSAGES_URL, anthropic_answer("ready"))
    assert try_service(signed_in, "anthropic")["ok"] is True
    fake_http.on("POST", AZURE + "/contentsafety/text:analyze", {"categoriesAnalysis": []})
    fake_http.on("POST", AZURE + "/contentsafety/text:shieldPrompt",
                 {"userPromptAnalysis": {"attackDetected": False}})
    assert try_service(signed_in, "azure-cs")["ok"] is True
    fake_http.on("POST", AZURE + "/contentsafety/text:shieldPrompt", {"error": "no"}, status=401)
    result = try_service(signed_in, "azure-cs")
    assert result["ok"] is False and "HTTP 401" in result["message"]


@pytest.mark.parametrize("service", ["guardrails", "openai", "azure-openai", "gemini", "anthropic", "azure-cs"])
def test_nothing_to_test(signed_in, fake_http, service):
    result = try_service(signed_in, service)
    assert result["ok"] is False and result["code"] == "not_configured"
    assert fake_http.calls == []


def test_wrong_requests(app, signed_in):
    for body in ({}, {"service": "nope"}, {"service": "openai", "model": 5}):
        assert signed_in.post("/api/settings/test", json=body).status_code == 400
    anonymous = app.test_client()
    assert anonymous.get("/api/readiness").status_code == 401
    assert anonymous.post("/api/settings/test", json={"service": "openai"}).status_code == 401
