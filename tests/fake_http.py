"""One fake for every outgoing call of the app.

``FakeHTTP`` stands in for ``requests.get`` / ``requests.post`` and for the two
SDK clients the app uses (google-genai and Azure Content Safety). The SDK stand-ins
translate each call into the REST request the real SDK sends, so a test registers
routes by URL and does not care which client the app uses.

An unregistered URL raises ``requests.ConnectionError`` and is remembered in
``unexpected``; the ``fake_http`` fixture (conftest.py) fails the test for it, because
the app turns most exceptions into an error result and would hide the mistake.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import requests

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
    response._content = body.encode("utf-8")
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
        return self.request("GET", url, kwargs.get("headers"), None, kwargs.get("timeout"))

    def post(self, url, **kwargs):
        return self.request("POST", url, kwargs.get("headers"), kwargs.get("json"),
                            kwargs.get("timeout"))

    def sent_to(self, url):
        return [call for call in self.calls if call["url"].startswith(url)]

    # -- SDK stand-ins ------------------------------------------------------

    def gemini_client(self, api_key=None, http_options=None):
        headers = {"x-goog-api-key": api_key}
        timeout = (http_options or {}).get("timeout")

        def list_models():
            answer = self.request("GET", GEMINI_URL + "/models", headers, None, timeout)
            answer.raise_for_status()
            return [SimpleNamespace(name=m["name"]) for m in answer.json()["models"]]

        def generate_content(model, contents, **_options):
            answer = self.request("POST", "%s/%s:generateContent" % (GEMINI_URL, model),
                                  headers, {"contents": contents}, timeout)
            answer.raise_for_status()
            candidates = answer.json().get("candidates") or []
            parts = candidates[0]["content"]["parts"] if candidates else []
            return SimpleNamespace(text=parts[0]["text"] if parts else None)

        return SimpleNamespace(
            models=SimpleNamespace(list=list_models, generate_content=generate_content))

    def content_safety_client(self, endpoint, credential, **_options):
        def analyze_text(options):
            answer = self.request("POST", endpoint + "/contentsafety/text:analyze",
                                  {"Ocp-Apim-Subscription-Key": credential.key},
                                  {"text": options.text})
            answer.raise_for_status()
            return SimpleNamespace(categories_analysis=[
                SimpleNamespace(**item) for item in answer.json()["categoriesAnalysis"]])

        return SimpleNamespace(analyze_text=analyze_text)


# -- Ready-made answers -----------------------------------------------------


def guard_answer(flagged=False, detected=(), action="enforce"):
    """A Lakera Guard v2 answer: two detectors ran, those in ``detected`` fired."""
    types = ["prompt_attack", "pii/email"]
    types += [name for name in detected if name not in types]
    return {
        "flagged": flagged,
        "action": action,
        "breakdown": [
            {"detector_type": name, "detected": name in detected,
             "result": "l1_confident" if name in detected else "l5_unlikely"}
            for name in types
        ],
        "metadata": {"request_uuid": "00000000-0000-4000-8000-000000000000"},
    }


def openai_answer(text):
    return {"choices": [{"message": {"role": "assistant", "content": text}}]}


def anthropic_answer(text):
    return {"content": [{"type": "text", "text": text}]}


def gemini_answer(text):
    return {"candidates": [{"content": {"parts": [{"text": text}]}}]}


def azure_safety_answer(**severities):
    return {"categoriesAnalysis": [
        {"category": name, "severity": severities.get(name, 0)}
        for name in ("Hate", "SelfHarm", "Sexual", "Violence")]}
