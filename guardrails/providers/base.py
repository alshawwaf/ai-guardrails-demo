"""What all model providers share: the contract, the errors and the lists of models.

A provider is a module in this package with

    NAME                                     the name people read
    is_configured()                          True when a prompt can be sent
    list_models()                            model names, [] when there are none to show
    complete(messages, model=None, tools=None)   a ChatResult, or ProviderError

``messages`` and ``tools`` have the shape of the OpenAI chat API, which AI Guardrails
uses too. Each provider translates them into its own format.
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, List, Optional
from urllib.parse import urlsplit

from guardrails import outbound
from guardrails.config import LLM_TIMEOUT
from guardrails.settings.store import setting_or_env

_INSECURE_ENDPOINT_WARNED = set()
# Words for "the reply was cut off at the length limit", in lower case.
_CUT_OFF = frozenset({"length", "max_tokens", "model_length"})


@dataclass
class ChatResult:
    """A model's answer: text, tool calls, or both."""

    text: str
    model: Optional[str] = None
    tool_calls: List[dict] = field(default_factory=list)
    finish_reason: Optional[str] = None
    exchange: Optional[outbound.Exchange] = None

    @property
    def truncated(self):
        return str(self.finish_reason or "").lower() in _CUT_OFF

    def as_message(self):
        """The answer as an assistant message for the next call."""
        message: dict[str, Any] = {"role": "assistant", "content": self.text}
        if self.tool_calls:
            message["tool_calls"] = self.tool_calls
        return message


class ProviderError(Exception):
    """A model call that gave no usable reply.

    ``code`` is not_configured, unauthorized, rate_limited, refused, timed_out,
    call_failed or empty_reply. The error travels separately from reply text, so
    nothing has to guess from the wording whether a model answered.
    """

    def __init__(self, code, message, exchange=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exchange = exchange


def https_endpoint(value):
    """The address without a trailing '/' when a key may be sent to it, else ''."""
    value = (value or "").strip().rstrip("/")
    if not value or outbound.base_url_problem(value, has_key=True):
        return ""
    return value if urlsplit(value).scheme == "https" else ""


def keyed_endpoint(setting_key):
    """Saved (or env) endpoint for a keyed Azure service; '' unless it is https://.

    Enforced where the key is used, so values saved by older versions or set in
    the environment are refused too (the Settings form refuses http:// as well).
    """
    raw = setting_or_env(setting_key)
    url = https_endpoint(raw)
    if raw.strip() and not url and setting_key not in _INSECURE_ENDPOINT_WARNED:
        _INSECURE_ENDPOINT_WARNED.add(setting_key)
        logging.warning(
            "%s is not a plain https:// URL and is not used: its API key is only sent over "
            "TLS. Change it on the Settings page.",
            setting_key,
        )
    return url


def post_chat(name, url, body, key=None, headers=None, timeout=LLM_TIMEOUT):
    """Send a chat request. Returns the Exchange of a successful answer (a JSON object)."""
    try:
        exchange = outbound.send("POST", url, body=body, key=key, headers=headers, timeout=timeout)
    except outbound.OutboundError as exc:
        code = "timed_out" if exc.code == "timed_out" else "call_failed"
        raise ProviderError(
            code, "Error calling %s: %s" % (name, exc.message), exc.exchange
        ) from exc
    if exchange.status != 200:
        raise _http_error(name, exchange)
    if not isinstance(exchange.response, dict):
        raise ProviderError(
            "call_failed", "Error calling %s: the answer is not a JSON object" % name, exchange
        )
    return exchange


def _http_error(name, exchange):
    status, reason = exchange.status, outbound.error_text(exchange)
    detail = "HTTP %d%s" % (status, ": " + reason if reason else "")
    if status in (401, 403):
        return ProviderError(
            "unauthorized",
            "%s refused the API key or its permissions (%s). Check the key in Settings."
            % (name, detail),
            exchange,
        )
    if status == 429:
        return ProviderError(
            "rate_limited",
            "Error calling %s: too many requests (%s). The rate limit is reached, or the "
            "account needs more credits." % (name, detail),
            exchange,
        )
    if _is_content_filter(exchange.response):
        return ProviderError(
            "refused", "The content filter of %s refused the prompt (%s)." % (name, detail), exchange
        )
    return ProviderError("call_failed", "Error calling %s: %s" % (name, detail), exchange)


def _is_content_filter(answer):
    error = answer.get("error") if isinstance(answer, dict) else None
    return isinstance(error, dict) and error.get("code") == "content_filter"


def refused_reply(name, reason, exchange):
    return ProviderError("refused", "%s refused to answer (%s)." % (name, reason), exchange)


def checked_result(name, result):
    """The result when there is something in it, else an error that says why not."""
    if result.text.strip() or result.tool_calls:
        return result
    message = "%s returned no text." % name
    if str(result.finish_reason or "stop").lower() not in ("stop", "end_turn"):
        message += " It stopped with the reason %s." % result.finish_reason
    raise ProviderError("empty_reply", message, result.exchange)


def system_text(messages):
    """The instructions of all system and developer messages, for APIs with one field."""
    return "\n\n".join(m["content"] for m in messages if m["role"] in ("system", "developer"))


def call_arguments(call):
    """The arguments of a tool call as an object."""
    try:
        arguments = json.loads(call["function"]["arguments"])
    except ValueError:
        return {}
    return arguments if isinstance(arguments, dict) else {}


def tool_call(call_id, name, arguments):
    """A tool call in the OpenAI shape. ``arguments`` is an object."""
    return {
        "id": str(call_id),
        "type": "function",
        "function": {"name": str(name), "arguments": json.dumps(arguments or {})},
    }


def tool_names(messages):
    """Tool call id -> function name, for APIs that want the name with the result."""
    return {
        call["id"]: call["function"]["name"]
        for message in messages
        for call in message.get("tool_calls") or []
    }


# provider -> (model names, time they were read). Pages ask for the lists on every load.
MODEL_CACHE = {}
MODEL_LIST_LIFETIME = timedelta(hours=1)


def read_model_list(provider, url, names_of, key=None, headers=None, timeout=3):
    """The names that names_of(answer) finds at ``url``, read once an hour.

    None when the list cannot be read.
    """
    models, read_at = MODEL_CACHE.get(provider, (None, None))
    if models and datetime.now() - read_at < MODEL_LIST_LIFETIME:
        return models
    try:
        exchange = outbound.send("GET", url, key=key, headers=headers, timeout=timeout)
        if exchange.status != 200:
            logging.warning("Model list of %s: HTTP %s", provider, exchange.status)
            return None
        models = names_of(exchange.response)
    except outbound.OutboundError as exc:
        logging.warning("Model list of %s could not be read: %s", provider, exc.message)
        return None
    except (AttributeError, KeyError, TypeError):
        logging.warning("Model list of %s has an unknown format", provider)
        return None
    MODEL_CACHE[provider] = (models, datetime.now())
    return models


def forget_models():
    """Read the lists again next time, because a key or an address changed."""
    MODEL_CACHE.clear()
