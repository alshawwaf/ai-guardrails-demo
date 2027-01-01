"""The model calls behind /api/analyze and the provider model lists.

All outgoing HTTP goes to the fake in fake_http.py. Keys are obviously fake.
"""

import threading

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
    ollama_answer,
    openai_answer,
)

from guardrails.providers import anthropic, base, ollama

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


def test_azure_openai_call(signed_in, save_settings, fake_http):
    save_settings(**PROVIDER_SETTINGS["azure"])
    fake_http.on("POST", AZURE, openai_answer("azure says hi"))
    response = analyze(signed_in, model_provider="azure")
    assert response.status_code == 200
    data = response.get_json()
    assert set(data) >= ANALYZE_KEYS
    assert data["openai_response"] == "azure says hi"
    assert data["prompt"] == "hello" and data["flagged"] is False
    call, = fake_http.calls
    assert call["url"] == (
        AZURE + "/openai/deployments/demo%20deployment/chat/completions"
        "?api-version=2024-02-15-preview")
    assert call["headers"]["api-key"] == "fake-azure-key"
    assert call["json"] == {"messages": [{"role": "user", "content": "hello"}]}
    assert call["timeout"]


def test_a_run_that_names_no_model_uses_the_default_of_the_settings(
        signed_in, save_settings, fake_http, monkeypatch):
    fake_http.on("POST", OLLAMA_URL, ollama_answer("local"))
    trace = analyze(signed_in).get_json()["trace"]
    assert (trace["stages"][1]["provider"], fake_http.calls[-1]["json"]["model"]) == (
        "ollama", ollama.DEFAULT_MODEL)
    monkeypatch.setenv("DEFAULT_LLM_PROVIDER", "openai")
    monkeypatch.setenv("DEFAULT_LLM_MODEL", "my-model")
    save_settings(**PROVIDER_SETTINGS["openai"], **PROVIDER_SETTINGS["anthropic"])
    fake_http.on("POST", OPENAI_CHAT_URL, openai_answer("remote"))
    fake_http.on("POST", ANTHROPIC_MESSAGES_URL, anthropic_answer("other"))
    assert analyze(signed_in).get_json()["openai_response"] == "remote"
    assert fake_http.calls[-1]["json"]["model"] == "my-model"
    # The model belongs to the default provider, not to every provider.
    analyze(signed_in, model_provider="anthropic")
    assert fake_http.calls[-1]["json"]["model"] == anthropic.KNOWN_MODELS[0]


@pytest.mark.parametrize("model_name, path", [
    (None, "models/gemini-3.6-flash"),
    ("gemini-pro", "models/gemini-pro"),
    ("models/gemini-pro", "models/gemini-pro"),
])
def test_gemini_call(signed_in, save_settings, fake_http, model_name, path):
    save_settings(**PROVIDER_SETTINGS["gemini"])
    fake_http.on("POST", GEMINI_URL, gemini_answer("gemini says hi"))
    data = analyze(signed_in, model_provider="gemini", model_name=model_name).get_json()
    assert data["openai_response"] == "gemini says hi"
    call, = fake_http.calls
    assert call["url"] == "%s/%s:generateContent" % (GEMINI_URL, path)
    assert call["headers"]["x-goog-api-key"] == "fake-gemini-key"
    assert call["json"] == {"contents": [{"role": "user", "parts": [{"text": "hello"}]}]}
    assert call["timeout"]


def test_anthropic_call(signed_in, save_settings, fake_http):
    save_settings(**PROVIDER_SETTINGS["anthropic"])
    fake_http.on("POST", ANTHROPIC_MESSAGES_URL, {"content": [
        {"type": "thinking", "thinking": "hm"}, {"type": "text", "text": "claude says hi"}]})
    data = analyze(signed_in, model_provider="anthropic", model_name="claude-test").get_json()
    assert data["openai_response"] == "claude says hi"
    call, = fake_http.calls
    assert call["headers"]["x-api-key"] == "fake-anthropic-key"
    assert call["headers"]["anthropic-version"] == "2023-06-01"
    assert call["json"] == {"model": "claude-test", "max_tokens": 16000,
                            "messages": [{"role": "user", "content": "hello"}]}
    assert call["timeout"]


def test_ollama_call(signed_in, app, fake_http):
    fake_http.on("POST", OLLAMA_URL, ollama_answer("local says hi"))
    data = analyze(signed_in, model_provider="ollama", model_name="tiny").get_json()
    assert data["openai_response"] == "local says hi"
    call, = fake_http.calls
    assert call["url"] == OLLAMA_URL + "/api/chat"
    assert call["json"] == {"model": "tiny", "stream": False,
                            "messages": [{"role": "user", "content": "hello"}]}


def test_openai_call(signed_in, save_settings, fake_http):
    save_settings(**PROVIDER_SETTINGS["openai"])
    fake_http.on("POST", OPENAI_CHAT_URL, openai_answer("openai says hi"))
    data = analyze(signed_in, model_provider="openai").get_json()
    assert data["openai_response"] == "openai says hi"
    call, = fake_http.calls
    assert call["headers"]["Authorization"] == "Bearer fake-openai-key"
    assert call["json"] == {"model": "gpt-4o-mini",
                            "messages": [{"role": "user", "content": "hello"}]}


@pytest.mark.parametrize("provider", sorted(PROVIDER_SETTINGS))
def test_failed_provider_call_is_reported_without_the_key(
        signed_in, save_settings, fake_http, provider):
    save_settings(**PROVIDER_SETTINGS[provider])
    fake_http.on("POST", PROVIDER_URLS[provider], {"error": "boom"}, status=500)
    response = analyze(signed_in, model_provider=provider)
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


def lists(client, query=""):
    response = client.get("/api/providers/models" + query)
    assert response.status_code == 200
    return response.get_json()


@pytest.fixture
def all_lists(save_settings, fake_http):
    """Every provider is set up and lists one model."""
    for settings in PROVIDER_SETTINGS.values():
        save_settings(**settings)
    fake_http.on("GET", OPENAI_MODELS_URL, {"data": [{"id": "openai-listed"}]})
    fake_http.on("GET", GEMINI_URL + "/models", {"models": [{"name": "models/gemini-listed"}]})
    fake_http.on("GET", ANTHROPIC_MODELS_URL, {"data": [{"id": "claude-listed"}]})
    fake_http.on("GET", OLLAMA_URL + "/api/tags", {"models": [{"name": "z"}, {"name": "a"}]})
    return fake_http


def test_model_lists_of_all_providers_are_cached(signed_in, all_lists):
    for _ in range(2):
        found = lists(signed_in)
        assert {name: entry["models"] for name, entry in found.items()} == {
            "openai": ["openai-listed"], "azure": ["demo deployment"], "gemini": ["gemini-listed"],
            "anthropic": ["claude-listed"], "ollama": ["a", "z"]}
        assert {(e["state"], e["error"]) for e in found.values()} == {("ready", None)}
    assert len(all_lists.calls) == 4


def test_model_lists_are_read_at_the_same_time(signed_in, all_lists):
    together = threading.Barrier(4, timeout=10)

    def wait_for_the_others(_call):
        together.wait()  # fails when the calls come one after the other
        return {"data": [], "models": []}

    for url in (OPENAI_MODELS_URL, GEMINI_URL, ANTHROPIC_MODELS_URL, OLLAMA_URL):
        all_lists.on("GET", url, wait_for_the_others)
    assert {entry["state"] for entry in lists(signed_in).values()} == {"ready"}


def test_without_keys_no_provider_is_asked(signed_in, fake_http):
    fake_http.on("GET", OLLAMA_URL, error=requests.exceptions.ConnectionError("down"))
    found = lists(signed_in)
    assert {name: entry["state"] for name, entry in found.items()} == {
        "openai": "not_configured", "azure": "not_configured", "gemini": "not_configured",
        "anthropic": "not_configured", "ollama": "failed"}
    assert found["anthropic"]["models"] == list(anthropic.KNOWN_MODELS)
    assert found["ollama"]["error"]["code"] == "call_failed" and "down" in found["ollama"]["error"]["message"]
    assert len(fake_http.calls) == 1


def test_a_failed_list_is_remembered_for_a_short_time(signed_in, all_lists, monkeypatch):
    all_lists.on("GET", ANTHROPIC_MODELS_URL, {}, status=500)
    for _ in range(2):
        entry = lists(signed_in, "?provider=anthropic")["anthropic"]
        assert entry["state"] == "failed" and "HTTP 500" in entry["error"]["message"]
        assert entry["models"] == list(anthropic.KNOWN_MODELS)
    assert len(all_lists.calls) == 1
    all_lists.on("GET", ANTHROPIC_MODELS_URL, {"data": [{"id": "claude-back"}]})
    assert lists(signed_in, "?provider=anthropic&refresh=1")["anthropic"]["models"] == ["claude-back"]
    monkeypatch.setattr(base, "FAILED_LIST_SECONDS", -1)
    all_lists.on("GET", OLLAMA_URL, {}, status=500)
    lists(signed_in, "?provider=ollama")
    all_lists.on("GET", OLLAMA_URL, {"models": []})
    assert lists(signed_in, "?provider=ollama")["ollama"]["state"] == "ready"


def test_a_new_key_reads_a_new_list(signed_in, save_settings, all_lists):
    lists(signed_in)
    all_lists.on("GET", OPENAI_MODELS_URL, {"data": [{"id": "other-account"}]})
    assert lists(signed_in)["openai"]["models"] == ["openai-listed"]
    save_settings(OPENAI_API_KEY="fake-other-key")
    assert lists(signed_in)["openai"]["models"] == ["other-account"]
    assert b"fake-other-key" not in repr(base.MODEL_CACHE).encode()


def test_openai_offers_only_models_that_can_chat(signed_in, save_settings, fake_http):
    save_settings(OPENAI_API_KEY="fake-openai-key")
    names = ["gpt-4o", "gpt-4o-audio-preview", "text-embedding-3-small", "whisper-1", "dall-e-3", "o3"]
    fake_http.on("GET", OPENAI_MODELS_URL, {"data": [{"id": name} for name in names]})
    assert lists(signed_in, "?provider=openai")["openai"]["models"] == ["o3", "gpt-4o"]


def test_an_unknown_provider_has_no_list(signed_in, fake_http):
    assert signed_in.get("/api/providers/models?provider=nope").status_code == 400


def test_pages_and_the_provider_state_ask_no_server(signed_in, save_settings, fake_http, monkeypatch):
    save_settings(OPENAI_API_KEY="fake-openai-key")
    monkeypatch.setenv("DEFAULT_LLM_PROVIDER", "OpenAI")
    for path in ("/", "/playground", "/settings", "/benchmarking"):
        assert signed_in.get(path).status_code == 200
    data = signed_in.get("/api/providers").get_json()
    assert data["default"] == {"provider": "openai", "model": "gpt-4o-mini"}
    assert {p["id"]: p["configured"] for p in data["providers"]} == {
        "openai": True, "azure": False, "gemini": False, "anthropic": False, "ollama": True}
    assert set(data["providers"][0]) == {"id", "name", "configured", "needs_key", "default_model"}
    assert fake_http.calls == []


# ---------------------------------------------------------------------------
# What a guarded run stores
# ---------------------------------------------------------------------------


def test_guarded_run_is_stored_with_both_scans(app, signed_in, save_settings,
                                               fake_http):
    save_settings(DEMO_API_KEY="fake-guard-key", **PROVIDER_SETTINGS["anthropic"])
    fake_http.on("POST", GUARD_URL, guard_answer())
    fake_http.on("POST", ANTHROPIC_MESSAGES_URL, anthropic_answer("fine"))
    data = analyze(signed_in, model_provider="anthropic", use_guardrails=True,
                   use_guardrails_outbound=True).get_json()
    assert data["guardrails_result"]["flagged"] is False
    assert data["guardrails_outbound_result"]["flagged"] is False
    assert [[m["role"] for m in c["json"]["messages"]] for c in fake_http.sent_to(GUARD_URL)] == [
        ["user"], ["user", "assistant"]]
    log, = signed_in.get("/api/logs").get_json()["logs"]
    assert set(log) == {"id", "timestamp", "prompt", "attack_vectors", "result", "request", "error",
                        "kind", "verdict", "provider", "model", "total_ms", "created_at"}
    assert {"flagged", "inbound_result", "outbound_result", "openai_response",
            "attack_vectors"} <= set(log["result"])
    assert log["result"]["openai_response"] == "fine"
    assert log["request"]["use_guardrails"] is True and log["error"] is None
