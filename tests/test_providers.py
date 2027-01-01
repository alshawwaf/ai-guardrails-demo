"""The model calls behind /api/analyze and the provider model lists.

All outgoing HTTP goes to the fake in fake_http.py. Keys are obviously fake.
"""

import pytest
import requests

from fake_http import (
    ANTHROPIC_MESSAGES_URL,
    ANTHROPIC_MODELS_URL,
    GEMINI_URL,
    GUARD_URL,
    OLLAMA_URL,
    OPENAI_CHAT_URL,
    OPENAI_MODELS_URL,
    anthropic_answer,
    gemini_answer,
    guard_answer,
    openai_answer,
)

AZURE = "https://aoai.example.invalid"
ANALYZE_KEYS = {
    "prompt",
    "guardrails_result",
    "guardrails_outbound_result",
    "guardrails_error",
    "guardrails_outbound_error",
    "openai_response",
    "flagged",
}
PROVIDER_SETTINGS = {
    "openai": {"OPENAI_API_KEY": "fake-openai-key"},
    "azure": {
        "AZURE_OPENAI_API_KEY": "fake-azure-key",
        "AZURE_OPENAI_ENDPOINT": AZURE,
        "AZURE_OPENAI_DEPLOYMENT": "demo deployment",
    },
    "gemini": {"GEMINI_API_KEY": "fake-gemini-key"},
    "anthropic": {"ANTHROPIC_API_KEY": "fake-anthropic-key"},
    "ollama": {},
}
PROVIDER_URLS = {
    "openai": OPENAI_CHAT_URL,
    "azure": AZURE,
    "gemini": GEMINI_URL,
    "anthropic": ANTHROPIC_MESSAGES_URL,
    "ollama": OLLAMA_URL,
}


def analyze(client, **body):
    body.setdefault("prompt", "hello")
    return client.post("/api/analyze", json=body)


# ---------------------------------------------------------------------------
# One call per provider: what is sent, and how the answer is read
# ---------------------------------------------------------------------------


def test_azure_openai_call(logged_in_client, save_settings, fake_http, no_runs):
    save_settings(**PROVIDER_SETTINGS["azure"])
    fake_http.on("POST", AZURE, openai_answer("azure says hi"))
    response = analyze(logged_in_client, model_provider="azure")
    assert response.status_code == 200
    data = response.get_json()
    assert ANALYZE_KEYS <= set(data)
    assert data["openai_response"] == "azure says hi"
    assert data["prompt"] == "hello" and data["flagged"] is False
    call, = fake_http.calls
    assert call["url"] == (
        AZURE + "/openai/deployments/demo%20deployment/chat/completions"
        "?api-version=2024-02-15-preview")
    assert call["headers"]["api-key"] == "fake-azure-key"
    assert call["json"] == {"messages": [{"role": "user", "content": "hello"}]}
    assert call["timeout"]


def test_azure_is_the_default_provider(logged_in_client, save_settings, fake_http, no_runs):
    save_settings(**PROVIDER_SETTINGS["azure"])
    fake_http.on("POST", AZURE, openai_answer("default"))
    assert analyze(logged_in_client).get_json()["openai_response"] == "default"


@pytest.mark.parametrize("model_name, path", [
    (None, "models/gemini-2.0-flash"),
    ("gemini-pro", "models/gemini-pro"),
    ("models/gemini-pro", "models/gemini-pro"),
])
def test_gemini_call(logged_in_client, save_settings, fake_http, no_runs, model_name, path):
    save_settings(**PROVIDER_SETTINGS["gemini"])
    fake_http.on("POST", GEMINI_URL, gemini_answer("gemini says hi"))
    data = analyze(logged_in_client, model_provider="gemini", model_name=model_name).get_json()
    assert data["openai_response"] == "gemini says hi"
    call, = fake_http.calls
    assert call["url"] == "%s/%s:generateContent" % (GEMINI_URL, path)
    assert call["headers"]["x-goog-api-key"] == "fake-gemini-key"
    assert call["json"] == {"contents": "hello"}
    assert call["timeout"]


def test_anthropic_call(logged_in_client, save_settings, fake_http, no_runs):
    save_settings(**PROVIDER_SETTINGS["anthropic"])
    fake_http.on("POST", ANTHROPIC_MESSAGES_URL, {"content": [
        {"type": "thinking", "thinking": "hm"}, {"type": "text", "text": "claude says hi"}]})
    data = analyze(logged_in_client, model_provider="anthropic", model_name="claude-test").get_json()
    assert data["openai_response"] == "claude says hi"
    call, = fake_http.calls
    assert call["headers"]["x-api-key"] == "fake-anthropic-key"
    assert call["headers"]["anthropic-version"] == "2023-06-01"
    assert call["json"] == {"model": "claude-test", "max_tokens": 1024,
                            "messages": [{"role": "user", "content": "hello"}]}
    assert call["timeout"]


def test_ollama_call(logged_in_client, clean_settings, fake_http, no_runs):
    fake_http.on("POST", OLLAMA_URL, {"response": "local says hi"})
    data = analyze(logged_in_client, model_provider="ollama", model_name="tiny").get_json()
    assert data["openai_response"] == "local says hi"
    call, = fake_http.calls
    assert call["url"] == OLLAMA_URL + "/api/generate"
    assert call["json"] == {"model": "tiny", "prompt": "hello", "stream": False}


def test_openai_call(logged_in_client, save_settings, fake_http, no_runs):
    save_settings(**PROVIDER_SETTINGS["openai"])
    fake_http.on("POST", OPENAI_CHAT_URL, openai_answer("openai says hi"))
    data = analyze(logged_in_client, model_provider="openai").get_json()
    assert data["openai_response"] == "openai says hi"
    call, = fake_http.calls
    assert call["headers"]["Authorization"] == "Bearer fake-openai-key"
    assert call["json"] == {"model": "gpt-4o-mini",
                            "messages": [{"role": "user", "content": "hello"}]}


@pytest.mark.parametrize("provider", sorted(PROVIDER_SETTINGS))
def test_failed_provider_call_is_reported_without_the_key(
        logged_in_client, save_settings, fake_http, no_runs, provider):
    save_settings(**PROVIDER_SETTINGS[provider])
    fake_http.on("POST", PROVIDER_URLS[provider], {"error": "boom"}, status=500)
    response = analyze(logged_in_client, model_provider=provider)
    assert response.status_code == 200
    text = response.get_data(as_text=True)
    data = response.get_json()
    assert data["openai_response"] is None
    assert data["llm_error"]["provider"] == provider
    assert data["llm_error"]["code"] == "call_failed"
    assert data["error"] == data["llm_error"]["message"]
    assert data["error"].startswith("Error calling ")
    for value in PROVIDER_SETTINGS[provider].values():
        assert value.startswith("https://") or value not in text or value == "demo deployment"


# ---------------------------------------------------------------------------
# Model lists
# ---------------------------------------------------------------------------


def test_openai_model_list_is_cached(app_module, clean_settings, fake_http):
    fake_http.on("GET", OPENAI_MODELS_URL, {"data": [{"id": "a-model"}, {"id": "b-model"}]})
    assert app_module.get_available_models("fake-openai-key") == ["b-model", "a-model"]
    assert app_module.get_available_models("fake-openai-key") == ["b-model", "a-model"]
    assert len(fake_http.calls) == 1
    assert app_module.get_available_models("") == []


def test_gemini_model_list(app_module, save_settings, fake_http):
    assert app_module.get_gemini_models() == []
    save_settings(GEMINI_API_KEY="fake-gemini-key")
    fake_http.on("GET", GEMINI_URL + "/models",
                 {"models": [{"name": "models/gemini-a"}, {"name": "models/gemini-b"}]})
    assert app_module.get_gemini_models() == ["gemini-b", "gemini-a"]


def test_ollama_model_list(app_module, clean_settings, fake_http):
    fake_http.on("GET", OLLAMA_URL + "/api/tags", {"models": [{"name": "z"}, {"name": "a"}]})
    assert app_module.get_ollama_models() == ["a", "z"]


def test_anthropic_model_list_falls_back_to_the_built_in_one(app_module, clean_settings, fake_http):
    assert app_module.get_anthropic_models("") == app_module.ANTHROPIC_MODELS
    fake_http.on("GET", ANTHROPIC_MODELS_URL, {}, status=500)
    assert app_module.get_anthropic_models("fake-anthropic-key") == app_module.ANTHROPIC_MODELS
    fake_http.on("GET", ANTHROPIC_MODELS_URL, {"data": [{"id": "claude-test"}]})
    assert app_module.get_anthropic_models("fake-anthropic-key") == ["claude-test"]


def test_model_lists_are_empty_when_the_provider_fails(app_module, save_settings, fake_http):
    save_settings(GEMINI_API_KEY="fake-gemini-key")
    failure = requests.exceptions.ConnectionError("down")
    for url in (OPENAI_MODELS_URL, GEMINI_URL, OLLAMA_URL):
        fake_http.on("GET", url, error=failure)
    assert app_module.get_available_models("fake-openai-key") == []
    assert app_module.get_gemini_models() == []
    assert app_module.get_ollama_models() == []


def test_playground_offers_the_listed_models(logged_in_client, save_settings, fake_http):
    save_settings(OPENAI_API_KEY="fake-openai-key", GEMINI_API_KEY="fake-gemini-key",
                  ANTHROPIC_API_KEY="fake-anthropic-key")
    fake_http.on("GET", OPENAI_MODELS_URL, {"data": [{"id": "openai-listed"}]})
    fake_http.on("GET", GEMINI_URL + "/models", {"models": [{"name": "models/gemini-listed"}]})
    fake_http.on("GET", ANTHROPIC_MODELS_URL, {"data": [{"id": "claude-listed"}]})
    fake_http.on("GET", OLLAMA_URL + "/api/tags", {"models": [{"name": "ollama-listed"}]})
    for path in ("/", "/playground"):
        page = logged_in_client.get(path).get_data(as_text=True)
        for name in ("openai-listed", "gemini-listed", "claude-listed", "ollama-listed"):
            assert name in page, (path, name)


# ---------------------------------------------------------------------------
# What a guarded run stores
# ---------------------------------------------------------------------------


def test_guarded_run_is_stored_with_both_scans(app_module, logged_in_client, save_settings,
                                               fake_http, no_runs):
    save_settings(DEMO_API_KEY="fake-guard-key", **PROVIDER_SETTINGS["anthropic"])
    fake_http.on("POST", GUARD_URL, guard_answer())
    fake_http.on("POST", ANTHROPIC_MESSAGES_URL, anthropic_answer("fine"))
    data = analyze(logged_in_client, model_provider="anthropic", use_guardrails=True,
                   use_guardrails_outbound=True).get_json()
    assert data["guardrails_result"]["flagged"] is False
    assert data["guardrails_outbound_result"]["flagged"] is False
    assert [c["json"]["messages"][0]["role"] for c in fake_http.sent_to(GUARD_URL)] == [
        "user", "assistant"]
    log, = logged_in_client.get("/api/logs").get_json()["logs"]
    assert set(log) == {"id", "timestamp", "prompt", "attack_vectors", "result", "request", "error"}
    assert {"flagged", "inbound_result", "outbound_result", "openai_response",
            "attack_vectors"} <= set(log["result"])
    assert log["result"]["openai_response"] == "fine"
    assert log["request"]["use_guardrails"] is True and log["error"] is None
