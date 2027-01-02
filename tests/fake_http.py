"""One fake for every outgoing call of the app.

``FakeHTTP`` stands in for ``requests.get`` and ``requests.post``, which only
guardrails/outbound.py calls.

An unregistered URL raises ``requests.ConnectionError`` and is remembered in
``unexpected``; the ``fake_http`` fixture (conftest.py) fails the test for it, because
the app turns most exceptions into an error result and would hide the mistake.
"""

from __future__ import annotations

import io
import json

import requests
from urllib3.response import HTTPResponse

GUARD_URL = "https://api.lakera.ai/v2/guard"
OPENAI_CHAT_URL = "https://api.openai.com/v1/chat/completions"
OPENAI_MODELS_URL = "https://api.openai.com/v1/models"
ANTHROPIC_MESSAGES_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_MODELS_URL = "https://api.anthropic.com/v1/models"
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta"
OLLAMA_URL = "http://127.0.0.1:9"


def make_response(status=200, payload=None, text=None, url=""):
    """A real ``requests.Response`` with the given JSON payload or raw text."""
    response = requests.Response()
    response.status_code = status
    response.url = url
    body = text if text is not None else json.dumps(payload if payload is not None else {})
    response.raw = HTTPResponse(io.BytesIO(body.encode("utf-8")), status=status, preload_content=False)
    response.encoding = "utf-8"
    response.headers["Content-Type"] = "application/json" if text is None else "text/plain"
    return response


class FakeHTTP:
    def __init__(self):
        self.calls = []
        self.unexpected = []
        self._routes = []

    def on(self, method, url, payload=None, status=200, text=None, error=None):
        """Answer ``method`` requests whose URL starts with ``url``.

        ``payload`` may be a function of the recorded call. ``error`` is raised
        instead of answering. A later registration wins over an earlier one.
        """
        self._routes.insert(0, (method, url, payload, status, text, error))
        return self

    def request(self, method, url, headers=None, body=None, timeout=None):
        call = {"method": method, "url": url, "headers": dict(headers or {}),
                "json": body, "timeout": timeout}
        self.calls.append(call)
        for route_method, prefix, payload, status, text, error in self._routes:
            if route_method == method and url.startswith(prefix):
                if error is not None:
                    raise error
                answer = payload(call) if callable(payload) else payload
                return make_response(status, answer, text, url)
        self.unexpected.append("%s %s" % (method, url))
        raise requests.exceptions.ConnectionError("no fake route for %s %s" % (method, url))

    def get(self, url, **kwargs):
        return self._recorded("GET", url, kwargs)

    def post(self, url, **kwargs):
        return self._recorded("POST", url, kwargs)

    def _recorded(self, method, url, kwargs):
        assert kwargs["allow_redirects"] is False and kwargs["stream"] is True
        return self.request(method, url, kwargs.get("headers"), kwargs.get("json"),
                            kwargs["timeout"])

    def sent_to(self, url):
        return [call for call in self.calls if call["url"].startswith(url)]

# -- Ready-made answers -----------------------------------------------------


def guard_answer(flagged=False, detected=(), action="enforce", message_id=None, payload=()):
    """A Lakera Guard v2 answer: two detectors ran, those in ``detected`` fired."""
    types = ["prompt_attack", "pii/email"]
    types += [name for name in detected if name not in types]
    return {
        "flagged": flagged,
        "action": action,
        "breakdown": [
            {"detector_type": name, "detected": name in detected,
             "result": "l1_confident" if name in detected else "l5_unlikely",
             **({} if message_id is None else {"message_id": message_id})}
            for name in types
        ],
        "payload": list(payload),
        "metadata": {"request_uuid": "00000000-0000-4000-8000-000000000000"},
    }


def located(kind, text, content, message_id=None):
    """A payload entry of Guard: where ``text`` stands in ``content``."""
    start = content.index(text)
    entry = {"start": start, "end": start + len(text), "text": text, "detector_type": kind,
             "labels": []}
    return entry if message_id is None else {**entry, "message_id": message_id}


def openai_answer(text):
    return {"choices": [{"message": {"role": "assistant", "content": text}}]}


def anthropic_answer(text):
    return {"content": [{"type": "text", "text": text}]}


def ollama_answer(text):
    return {"model": "tiny", "message": {"role": "assistant", "content": text},
            "done_reason": "stop"}


def gemini_answer(text):
    return {"candidates": [{"content": {"parts": [{"text": text}]}}]}


def azure_safety_answer(**severities):
    return {"categoriesAnalysis": [
        {"category": name, "severity": severities.get(name, 0)}
        for name in ("Hate", "SelfHarm", "Sexual", "Violence")]}
