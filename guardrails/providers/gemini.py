"""Google Gemini models, through the REST API."""

from urllib.parse import quote

from guardrails.outbound import ApiKey
from guardrails.providers.base import (
    ChatResult,
    ProviderError,
    call_arguments,
    checked_result,
    post_chat,
    read_model_list,
    refused_reply,
    system_text,
    tool_call,
    tool_names,
)
from guardrails.settings.store import setting_value

NAME = "Google Gemini"
API_URL = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_MODEL = "gemini-3.6-flash"
KNOWN_MODELS = ()
# Gemini 3 refuses a function call in the conversation that carries no signature of
# its own. Google documents this value for calls that another source wrote.
UNSIGNED_CALL = "skip_thought_signature_validator"
_BLOCKED_REASONS = frozenset(
    {"SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "LANGUAGE"}
)


def _key():
    value = setting_value("GEMINI_API_KEY")
    if not value:
        raise ProviderError("not_configured", "Gemini API key not configured.")
    return ApiKey("GEMINI_API_KEY", value, "x-goog-api-key")


def is_configured():
    return bool(setting_value("GEMINI_API_KEY"))


def default_model():
    return DEFAULT_MODEL


def list_models():
    return read_model_list("gemini", API_URL + "/models?pageSize=1000", _names, _key())


# Parts of the names of models that answer prompts, but are made for something else.
_SPECIAL = ("audio", "computer", "image", "lite", "live", "robotics", "tts")


def _names(answer):
    """Models that can answer a prompt. The list also has models for embeddings.

    The fast models for chats come first: a page takes the first one when the default
    model is not in the list any more.
    """
    names = {
        item["name"].replace("models/", "")
        for item in answer["models"]
        if "generateContent" in item.get("supportedGenerationMethods", ["generateContent"])
    }
    return sorted(names, key=lambda name: (_is_fast_chat_model(name), name), reverse=True)


def _is_fast_chat_model(name):
    return (name.startswith("gemini-") and "flash" in name
            and not any(part in name for part in _SPECIAL))


def complete(messages, model=None, tools=None):
    """Ask through generateContent of the Gemini API."""
    key = _key()
    model = (model or default_model()).replace("models/", "", 1)
    body = {"contents": _contents(messages)}
    if system_text(messages):
        body["systemInstruction"] = {"parts": [{"text": system_text(messages)}]}
    if tools:
        body["tools"] = [{"functionDeclarations": [_declaration(t["function"]) for t in tools]}]
    url = "%s/models/%s:generateContent" % (API_URL, quote(model, safe=""))
    return _read_answer(post_chat(NAME, url, body, key), model)


def _declaration(function):
    fields = ("name", "description", "parameters")
    return {name: function[name] for name in fields if function.get(name)}


def _contents(messages):
    names, contents = tool_names(messages), []
    for message in messages:
        if message["role"] in ("system", "developer"):
            continue
        role = "model" if message["role"] == "assistant" else "user"
        if not contents or contents[-1]["role"] != role:
            contents.append({"role": role, "parts": []})
        contents[-1]["parts"].extend(_parts(message, names))
    return contents


def _parts(message, names):
    if message["role"] == "tool":
        return [{"functionResponse": {"name": names[message["tool_call_id"]],
                                      "response": {"result": message["content"]}}}]
    parts = [{"text": message["content"]}] if message["content"] else []
    for index, call in enumerate(message.get("tool_calls") or []):
        part = {"functionCall": {"name": call["function"]["name"], "args": call_arguments(call)}}
        if index == 0:
            part["thoughtSignature"] = UNSIGNED_CALL
        parts.append(part)
    return parts


def _read_answer(exchange, model):
    answer = exchange.response
    try:
        candidates = answer.get("candidates") or []
        if not candidates:
            reason = (answer.get("promptFeedback") or {}).get("blockReason")
            if reason:
                raise refused_reply(NAME, "block reason %s" % reason, exchange)
        candidate = candidates[0] if candidates else {}
        parts = (candidate.get("content") or {}).get("parts") or []
        text = "".join(p.get("text") or "" for p in parts if not p.get("thought"))
        calls = [
            tool_call("call_%d" % (i + 1), p["functionCall"]["name"], p["functionCall"].get("args"))
            for i, p in enumerate(parts) if "functionCall" in p
        ]
        finish_reason = candidate.get("finishReason")
    except (AttributeError, KeyError, TypeError):
        raise ProviderError(
            "call_failed", "Error calling Google Gemini: the answer has an unknown format", exchange
        ) from None
    if finish_reason in _BLOCKED_REASONS and not text:
        raise refused_reply(NAME, "finish reason %s" % finish_reason, exchange)
    return checked_result(
        NAME, ChatResult(text, answer.get("modelVersion") or model, calls, finish_reason, exchange))
