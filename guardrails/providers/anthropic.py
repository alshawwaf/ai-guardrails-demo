"""Anthropic Claude models."""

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
from guardrails.settings.store import setting_or_env

NAME = "Anthropic"
API_URL = "https://api.anthropic.com/v1"
VERSION_HEADER = {"anthropic-version": "2023-06-01"}
MAX_TOKENS = 1024
# Offered without a key, or when the live list cannot be read. The most capable
# model comes first, because the first one is selected by default.
ANTHROPIC_MODELS = [
    "claude-opus-4-8",
    "claude-sonnet-5",
    "claude-haiku-4-5",
    "claude-opus-4-7",
    "claude-sonnet-4-6",
]


def _key():
    value = setting_or_env("ANTHROPIC_API_KEY")
    return ApiKey("ANTHROPIC_API_KEY", value, "x-api-key") if value else None


def is_configured():
    return _key() is not None


def list_models():
    """Model ids from the Anthropic Models API, else the built-in ANTHROPIC_MODELS."""
    key = _key()
    if key is None:
        return ANTHROPIC_MODELS
    found = read_model_list("anthropic", API_URL + "/models", _names, key, VERSION_HEADER)
    return found or ANTHROPIC_MODELS


def _names(answer):
    return [item["id"] for item in answer["data"]]


def complete(messages, model=None, tools=None):
    key = _key()
    if key is None:
        raise ProviderError("not_configured", "Anthropic API key not configured.")
    body = {
        "model": model or ANTHROPIC_MODELS[0],
        "max_tokens": MAX_TOKENS,
        "messages": _turns(messages),
    }
    if system_text(messages):
        body["system"] = system_text(messages)
    body.update(_tool_fields(messages, tools))
    exchange = post_chat(NAME, API_URL + "/messages", body, key, VERSION_HEADER)
    return _read_answer(exchange, body["model"])


def _turns(messages):
    """Messages with content blocks. Tool results are user content here, and all
    results of one step have to be in one message, so equal roles are joined."""
    turns = []
    for message in messages:
        if message["role"] in ("system", "developer"):
            continue
        role = "assistant" if message["role"] == "assistant" else "user"
        if not turns or turns[-1]["role"] != role:
            turns.append({"role": role, "content": []})
        turns[-1]["content"].extend(_blocks(message))
    for turn in turns:
        if len(turn["content"]) == 1 and turn["content"][0]["type"] == "text":
            turn["content"] = turn["content"][0]["text"]
    return turns


def _blocks(message):
    if message["role"] == "tool":
        return [{"type": "tool_result", "tool_use_id": message["tool_call_id"],
                 "content": message["content"]}]
    blocks = [{"type": "text", "text": message["content"]}] if message["content"] else []
    for call in message.get("tool_calls") or []:
        blocks.append({"type": "tool_use", "id": call["id"], "name": call["function"]["name"],
                       "input": call_arguments(call)})
    return blocks


def _tool_fields(messages, tools):
    if tools:
        return {"tools": [_definition(tool["function"]) for tool in tools]}
    names = dict.fromkeys(tool_names(messages).values())
    if not names:
        return {}
    # A conversation with tool calls has to define the tools. The caller offers none
    # for the next step, so the model may not call one.
    return {"tools": [_definition({"name": name}) for name in names],
            "tool_choice": {"type": "none"}}


def _definition(function):
    return {
        "name": function["name"],
        "description": function.get("description") or "",
        "input_schema": function.get("parameters") or {"type": "object", "properties": {}},
    }


def _read_answer(exchange, model):
    answer = exchange.response
    try:
        blocks = answer.get("content") or []
        text = "".join(b["text"] for b in blocks if b["type"] == "text")
        calls = [tool_call(b["id"], b["name"], b["input"]) for b in blocks if b["type"] == "tool_use"]
    except (KeyError, TypeError):
        raise ProviderError(
            "call_failed", "Error calling Anthropic: the answer has an unknown format", exchange
        ) from None
    stop_reason = answer.get("stop_reason")
    if stop_reason == "refusal":
        raise refused_reply(NAME, "stop reason refusal", exchange)
    return checked_result(
        NAME, ChatResult(text, answer.get("model") or model, calls, stop_reason, exchange))
