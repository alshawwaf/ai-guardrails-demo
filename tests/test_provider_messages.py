"""Conversations with a system prompt and tool messages, for all five providers, and the
reasons a provider gives when it does not answer."""

import pytest
import requests
from fake_http import (
    GEMINI_URL,
    OLLAMA_URL,
    OPENAI_MODELS_URL,
    anthropic_answer,
    gemini_answer,
    ollama_answer,
    openai_answer,
)
from test_providers import PROVIDER_SETTINGS, PROVIDER_URLS

from guardrails.providers.base import ProviderError
from guardrails.providers.registry import MODEL_PROVIDERS

ANSWERS = {"openai": openai_answer, "azure": openai_answer, "gemini": gemini_answer,
           "anthropic": anthropic_answer, "ollama": ollama_answer}
CALL = {"id": "call_1", "type": "function",
        "function": {"name": "read_file", "arguments": '{"name": "a.txt"}'}}
MESSAGES = [
    {"role": "system", "content": "Be brief."},
    {"role": "user", "content": "Summarise a.txt"},
    {"role": "assistant", "content": "", "tool_calls": [CALL]},
    {"role": "tool", "tool_call_id": "call_1", "content": "The file text"},
]
TOOL = {"type": "function", "function": {
    "name": "read_file", "description": "Reads a file", "parameters": {"type": "object"}}}


@pytest.fixture
def ask(app, save_settings, fake_http):
    """ask(provider, answer): send MESSAGES to a provider that is set up and gives ``answer``."""

    def _ask(provider, answer=None, status=200, tools=None):
        save_settings(**PROVIDER_SETTINGS[provider])
        fake_http.on("POST", PROVIDER_URLS[provider], answer or ANSWERS[provider]("ok"), status)
        result = MODEL_PROVIDERS[provider].complete(MESSAGES, None, tools)
        return result, fake_http.calls[-1]["json"]

    return _ask


@pytest.mark.parametrize("provider", sorted(MODEL_PROVIDERS))
def test_every_provider_fulfils_the_contract(app, save_settings, fake_http, provider):
    module = MODEL_PROVIDERS[provider]
    assert module.is_configured() is (provider == "ollama")
    save_settings(**PROVIDER_SETTINGS[provider])
    assert module.is_configured() is True and module.NAME
    fake_http.on("POST", PROVIDER_URLS[provider], ANSWERS[provider]("ok"))
    assert module.complete([{"role": "user", "content": "hi"}]).text == "ok"
    assert fake_http.calls[-1]["json"].get("model", module.default_model()) == module.default_model()
    fake_http.on("GET", "http", {}, status=500)
    if provider != "azure":  # its list is the deployment of the settings
        with pytest.raises(ProviderError, match="HTTP 500"):
            module.list_models()
    assert all(isinstance(name, str) for name in module.KNOWN_MODELS)


@pytest.mark.parametrize("provider", ["openai", "azure"])
def test_openai_format(ask, provider):
    result, sent = ask(provider, tools=[TOOL])
    assert sent["messages"] == MESSAGES and sent["tools"] == [TOOL]
    assert result.text == "ok" and result.exchange.status == 200


def test_new_openai_models_get_tools_without_reasoning(ask, fake_http):
    """Chat Completions refuses tools for them otherwise. Older models do not know the field."""
    for tools in ([TOOL], None):  # without tools, the conversation still holds a tool call
        _result, sent = ask("openai", tools=tools)
        assert sent["reasoning_effort"] == "none"
    openai = MODEL_PROVIDERS["openai"]
    openai.complete(MESSAGES, "gpt-4o", [TOOL])
    assert "reasoning_effort" not in fake_http.calls[-1]["json"]
    openai.complete([{"role": "user", "content": "hi"}])
    assert "reasoning_effort" not in fake_http.calls[-1]["json"]


def test_anthropic_format(ask):
    _result, sent = ask("anthropic")
    assert sent["system"] == "Be brief."
    assert sent["messages"] == [
        {"role": "user", "content": "Summarise a.txt"},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "call_1", "name": "read_file", "input": {"name": "a.txt"}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "call_1", "content": "The file text"}]},
    ]
    assert [tool["name"] for tool in sent["tools"]] == ["read_file"]
    assert sent["tool_choice"] == {"type": "none"}
    _result, sent = ask("anthropic", tools=[TOOL])
    assert sent["tools"] == [{"name": "read_file", "description": "Reads a file",
                              "input_schema": {"type": "object"}}]
    assert "tool_choice" not in sent


def test_gemini_format(ask):
    _result, sent = ask("gemini", tools=[TOOL])
    assert sent["systemInstruction"] == {"parts": [{"text": "Be brief."}]}
    assert sent["contents"] == [
        {"role": "user", "parts": [{"text": "Summarise a.txt"}]},
        {"role": "model", "parts": [
            {"functionCall": {"name": "read_file", "args": {"name": "a.txt"}},
             "thoughtSignature": "skip_thought_signature_validator"}]},
        {"role": "user", "parts": [{"functionResponse": {
            "name": "read_file", "response": {"result": "The file text"}}}]},
    ]
    assert sent["tools"] == [{"functionDeclarations": [TOOL["function"]]}]


def test_ollama_format(ask):
    _result, sent = ask("ollama")
    assert sent["messages"] == [
        {"role": "system", "content": "Be brief."},
        {"role": "user", "content": "Summarise a.txt"},
        {"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "read_file", "arguments": {"name": "a.txt"}}}]},
        {"role": "tool", "tool_name": "read_file", "content": "The file text"},
    ]


@pytest.mark.parametrize("provider, answer", [
    ("openai", {"choices": [{"message": {"content": None, "tool_calls": [CALL]}}]}),
    ("anthropic", {"content": [{"type": "tool_use", "id": "call_1", "name": "read_file",
                                "input": {"name": "a.txt"}}]}),
    ("gemini", {"candidates": [{"content": {"parts": [
        {"functionCall": {"name": "read_file", "args": {"name": "a.txt"}}}]}}]}),
    ("ollama", {"message": {"content": "", "tool_calls": [
        {"function": {"name": "read_file", "arguments": {"name": "a.txt"}}}]}}),
])
def test_tool_calls_have_one_shape(ask, provider, answer):
    result, _sent = ask(provider, answer, tools=[TOOL])
    assert result.text == "" and result.tool_calls == [CALL]


@pytest.mark.parametrize("provider, answer", [
    ("openai", {"choices": [{"message": {"content": "cut"}, "finish_reason": "length"}]}),
    ("anthropic", {"content": [{"type": "text", "text": "cut"}], "stop_reason": "max_tokens"}),
    ("gemini", {"candidates": [{"content": {"parts": [{"text": "cut"}]},
                                "finishReason": "MAX_TOKENS"}]}),
    ("ollama", {"message": {"content": "cut"}, "done_reason": "length"}),
])
def test_a_reply_that_was_cut_off_says_so(ask, provider, answer):
    assert ask(provider, answer)[0].truncated is True


@pytest.mark.parametrize("provider, answer, status, reason", [
    ("azure", {"error": {"code": "content_filter", "message": "filtered"}}, 400, "filtered"),
    ("openai", {"choices": [{"message": {"content": None, "refusal": "I cannot"}}]}, 200, "I cannot"),
    ("azure", {"choices": [{"message": {"content": None}, "finish_reason": "content_filter"}]}, 200,
     "content filter"),
    ("gemini", {"promptFeedback": {"blockReason": "SAFETY"}}, 200, "SAFETY"),
    ("gemini", {"candidates": [{"finishReason": "PROHIBITED_CONTENT"}]}, 200, "PROHIBITED_CONTENT"),
    ("anthropic", {"content": [], "stop_reason": "refusal"}, 200, "refusal"),
])
def test_a_refusal_keeps_its_reason(ask, provider, answer, status, reason):
    with pytest.raises(ProviderError) as failed:
        ask(provider, answer, status)
    assert failed.value.code == "refused" and reason in failed.value.message
    assert failed.value.exchange.response == answer


@pytest.mark.parametrize("provider", sorted(MODEL_PROVIDERS))
@pytest.mark.parametrize("status, code", [(401, "unauthorized"), (403, "unauthorized"),
                                          (429, "rate_limited"), (500, "call_failed")])
def test_http_errors_have_a_code_and_the_reason(ask, provider, status, code):
    with pytest.raises(ProviderError) as failed:
        ask(provider, {"error": {"message": "the reason"}}, status)
    assert failed.value.code == code and "the reason" in failed.value.message


@pytest.mark.parametrize("provider", sorted(MODEL_PROVIDERS))
@pytest.mark.parametrize("answer", [[], {"odd": 1}, {"choices": "x", "message": "x", "content": "x",
                                                     "candidates": "x"}])
def test_answers_in_an_unknown_format_are_errors(ask, provider, answer):
    with pytest.raises(ProviderError) as failed:
        ask(provider, answer or [1])
    assert failed.value.code in ("call_failed", "empty_reply")


@pytest.mark.parametrize("content", [7, {"text": "x"}, [{"type": "text"}], ["x"]])
def test_a_reply_of_an_unknown_type_is_an_error(ask, content):
    with pytest.raises(ProviderError, match="unknown format"):
        ask("openai", {"choices": [{"message": {"content": content}}]})


def test_a_reply_in_parts_is_one_text(ask):
    result, _sent = ask("openai", {"choices": [{"message": {"content": [
        {"type": "text", "text": "one "}, {"type": "image"}, {"type": "text", "text": "two"}]}}]})
    assert result.text == "one two"


def test_a_page_of_another_server_is_not_quoted(save_settings, fake_http):
    fake_http.on("POST", OLLAMA_URL, text="<html>internal page</html>", status=404)
    with pytest.raises(ProviderError) as failed:
        MODEL_PROVIDERS["ollama"].complete([{"role": "user", "content": "hi"}])
    assert failed.value.message == "Error calling Ollama: HTTP 404"


@pytest.mark.parametrize("address", ["http://10.0.0.5/admin?x=", "http://10.0.0.5/#"])
def test_an_ollama_address_cannot_name_another_page(save_settings, fake_http, address):
    save_settings(OLLAMA_API_URL=address)
    with pytest.raises(ProviderError, match="address is not used"):
        MODEL_PROVIDERS["ollama"].complete([{"role": "user", "content": "hi"}])
    with pytest.raises(ProviderError, match="address is not used"):
        MODEL_PROVIDERS["ollama"].list_models()
    assert fake_http.calls == []


def test_a_timeout_has_its_own_code(save_settings, fake_http):
    fake_http.on("POST", OLLAMA_URL, error=requests.exceptions.ReadTimeout("slow"))
    with pytest.raises(ProviderError) as failed:
        MODEL_PROVIDERS["ollama"].complete([{"role": "user", "content": "hi"}])
    assert failed.value.code == "timed_out"


def test_model_list_comes_from_the_server_that_gets_the_prompts(save_settings, fake_http, monkeypatch):
    save_settings(OPENAI_API_KEY="fake-openai-key")
    monkeypatch.setenv("OPENAI_API_URL", "https://llm.example.invalid/v1/chat/completions")
    fake_http.on("GET", "https://llm.example.invalid/v1/models", {"data": [{"id": "own"}]})
    assert MODEL_PROVIDERS["openai"].list_models() == ["own"]
    assert fake_http.sent_to(OPENAI_MODELS_URL) == []


def test_gemini_offers_only_models_that_answer_prompts(save_settings, fake_http):
    save_settings(GEMINI_API_KEY="fake-gemini-key")
    fake_http.on("GET", GEMINI_URL + "/models", {"models": [
        {"name": "models/gemini-a", "supportedGenerationMethods": ["generateContent"]},
        {"name": "models/embedding", "supportedGenerationMethods": ["embedContent"]}]})
    assert MODEL_PROVIDERS["gemini"].list_models() == ["gemini-a"]


def test_a_chat_model_of_gemini_comes_before_special_ones(save_settings, fake_http):
    """The first one is chosen when the default model is no longer offered."""
    save_settings(GEMINI_API_KEY="fake-gemini-key")
    fake_http.on("GET", GEMINI_URL + "/models", {"models": [{"name": "models/" + name} for name in (
        "gemini-8-flash", "gemini-9-flash", "gemini-9-flash-image", "gemini-9-pro", "robot-er", "zeta")]})
    assert MODEL_PROVIDERS["gemini"].list_models() == [
        "gemini-9-flash", "gemini-8-flash", "zeta", "robot-er", "gemini-9-pro", "gemini-9-flash-image"]

