"""Models on an Ollama server, which needs no key."""

import os
import socket
from urllib.parse import urlsplit

from guardrails.outbound import base_url_problem
from guardrails.providers.base import (
    ChatResult,
    ProviderError,
    call_arguments,
    checked_result,
    post_chat,
    read_model_list,
    tool_call,
    tool_names,
)
from guardrails.settings.registry import OLLAMA_DEFAULT_URL, OLLAMA_TIMEOUT_RANGE
from guardrails.settings.store import setting_or_env

NAME = "Ollama"
DEFAULT_MODEL = "richardyoung/mythos-9b-unhinged-abliterated:latest"


def ollama_timeout_seconds():
    """Configured Ollama timeout (Settings, then env), bounded to 1..3600 s."""
    try:
        value = int((setting_or_env("OLLAMA_TIMEOUT") or "120").strip())
    except ValueError:
        value = 120
    low, high = OLLAMA_TIMEOUT_RANGE
    return max(low, min(high, value))


def resolve_ollama_url():
    """Ollama base URL used to actually reach the model server.

    Precedence: settings DB > env > default. Permanent guard for Dokploy: a
    stale OLLAMA_API_URL=http://localhost:11434 keeps getting re-pushed on every
    redeploy, but localhost can't reach Ollama from inside a container. So if the
    configured host is localhost/127.0.0.1 AND the agentic 'ollama-cpu' service
    is resolvable (i.e. we're in the deployed stack), transparently use it.
    Standalone deploys (ollama-cpu doesn't resolve) are left untouched.
    Override the container host via OLLAMA_CONTAINER_HOST.
    """
    url = setting_or_env("OLLAMA_API_URL", OLLAMA_DEFAULT_URL)
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return url  # the call itself then reports the unusable address
    if host not in ("localhost", "127.0.0.1"):
        return url
    container_host = os.getenv("OLLAMA_CONTAINER_HOST", "ollama-cpu")
    try:
        socket.gethostbyname(container_host)
    except (OSError, UnicodeError):
        return url  # no such container: a standalone install
    return f"{parts.scheme or 'http'}://{container_host}:{port or 11434}"


def is_configured():
    """Always: Ollama needs no key and has a default address."""
    return True


def _base_url():
    """Raises ProviderError when the saved address cannot be used."""
    url = resolve_ollama_url().strip().rstrip("/")
    problem = base_url_problem(url, has_key=False)
    if problem:
        raise ProviderError("not_configured", "The Ollama address is not used: %s." % problem)
    return url


def list_models():
    """Names of the installed models, [] when the server does not answer."""
    try:
        url = _base_url()
    except ProviderError:
        return []
    return read_model_list("ollama", url + "/api/tags", _names, timeout=5) or []


def _names(answer):
    return sorted(item["name"] for item in answer["models"])


def complete(messages, model=None, tools=None):
    names = tool_names(messages)
    body = {
        "model": model or os.getenv("OLLAMA_MODEL") or DEFAULT_MODEL,
        "messages": [_message(message, names) for message in messages],
        "stream": False,
    }
    if tools:
        body["tools"] = tools
    exchange = post_chat(NAME, _base_url() + "/api/chat", body, timeout=ollama_timeout_seconds())
    return _read_answer(exchange, body["model"])


def _message(message, names):
    """Ollama has no developer role and no call ids, and takes arguments as an object."""
    if message["role"] == "tool":
        return {"role": "tool", "tool_name": names[message["tool_call_id"]],
                "content": message["content"]}
    role = "system" if message["role"] == "developer" else message["role"]
    translated = {"role": role, "content": message["content"]}
    if message.get("tool_calls"):
        translated["tool_calls"] = [
            {"function": {"name": call["function"]["name"], "arguments": call_arguments(call)}}
            for call in message["tool_calls"]
        ]
    return translated


def _read_answer(exchange, model):
    answer = exchange.response
    try:
        message = answer["message"]
        text = message.get("content") or ""
        calls = [
            tool_call("call_%d" % (i + 1), c["function"]["name"], c["function"].get("arguments"))
            for i, c in enumerate(message.get("tool_calls") or [])
        ]
    except (AttributeError, KeyError, TypeError):
        raise ProviderError(
            "call_failed", "Error calling Ollama: the answer has an unknown format", exchange
        ) from None
    return checked_result(
        NAME, ChatResult(text, answer.get("model") or model, calls, answer.get("done_reason"), exchange))
