"""Models on an Ollama server, which needs no key."""

import os
import socket
import time
from urllib.parse import urlsplit

from guardrails.config import env_text
from guardrails.local_models import OLLAMA, ModelIsBusy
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
from guardrails.settings.registry import BY_KEY, OLLAMA_TIMEOUT_RANGE
from guardrails.settings.store import setting_value

NAME = "Ollama"
KNOWN_MODELS = ()
DEFAULT_MODEL = "richardyoung/mythos-9b-unhinged-abliterated:latest"

HOST_CACHE_SECONDS = 60
HOST_CACHE = {}  # host -> (time of the lookup, whether the name exists)


def ollama_timeout_seconds():
    """Configured Ollama timeout (Settings, then env), bounded to 1..3600 s."""
    try:
        value = int(setting_value("OLLAMA_TIMEOUT"))
    except ValueError:
        value = int(BY_KEY["OLLAMA_TIMEOUT"].default)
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
    url = setting_value("OLLAMA_API_URL")
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return url  # the call itself then reports the unusable address
    if host not in ("localhost", "127.0.0.1"):
        return url
    container_host = env_text("OLLAMA_CONTAINER_HOST", "ollama-cpu")
    if not _host_exists(container_host):
        return url  # no such container: a standalone install
    return f"{parts.scheme or 'http'}://{container_host}:{port or 11434}"


def _host_exists(host):
    """Remembered for a minute: looking up a name that does not exist can take seconds."""
    checked, exists = HOST_CACHE.get(host, (None, False))
    if checked is None or time.monotonic() - checked > HOST_CACHE_SECONDS:
        try:
            socket.gethostbyname(host)
            exists = True
        except (OSError, UnicodeError):
            exists = False
        HOST_CACHE[host] = (time.monotonic(), exists)
    return exists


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


def default_model():
    """OLLAMA_MODEL, else the model named in DEFAULT_MODEL. It has to be installed in Ollama."""
    return os.getenv("OLLAMA_MODEL") or DEFAULT_MODEL


def list_models():
    """Names of the installed models."""
    return read_model_list("ollama", _base_url() + "/api/tags", _names, timeout=5)


def _names(answer):
    return sorted(item["name"] for item in answer["models"])


def complete(messages, model=None, tools=None):
    """Ask through /api/chat, when a turn is free."""
    names = tool_names(messages)
    body = {
        "model": model or default_model(),
        "messages": [_message(message, names) for message in messages],
        "stream": False,
    }
    if tools:
        body["tools"] = tools
    url = _base_url() + "/api/chat"
    try:
        with OLLAMA.take():
            exchange = post_chat(NAME, url, body, timeout=ollama_timeout_seconds())
    except ModelIsBusy:
        raise ProviderError(
            "busy", "Ollama is still answering other prompts. Wait a moment, then try again."
        ) from None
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
