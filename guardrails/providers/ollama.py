"""Models on an Ollama server, which needs no key."""

import logging
import os
import socket
from urllib.parse import urlsplit

import requests

from guardrails.providers.base import ProviderError, cached_models, remember_models
from guardrails.settings.registry import OLLAMA_TIMEOUT_RANGE
from guardrails.settings.store import setting_or_env
from guardrails.textsafe import clean_log_text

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
    url = setting_or_env("OLLAMA_API_URL", "http://ollama-cpu:11434")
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


def list_models():
    """Names of the installed models, [] when the server does not answer."""
    url = resolve_ollama_url()
    cached = cached_models("ollama")
    if cached:
        return cached
    try:
        response = requests.get(f"{url}/api/tags", timeout=5)
        if response.status_code != 200:
            return []
        models = sorted(m["name"] for m in response.json().get("models", []))
    except Exception as exc:
        logging.error("Error fetching Ollama models: %s", clean_log_text(exc))
        return []
    return remember_models("ollama", models)


def complete(prompt, model=None):
    response = requests.post(
        resolve_ollama_url() + "/api/generate",
        json={
            "model": model or os.getenv("OLLAMA_MODEL", DEFAULT_MODEL),
            "prompt": prompt,
            "stream": False,
        },
        timeout=ollama_timeout_seconds(),
    )
    if response.status_code != 200:
        raise ProviderError(
            "call_failed", "Error calling Ollama: %s" % clean_log_text(response.text)
        )
    return response.json().get("response")
