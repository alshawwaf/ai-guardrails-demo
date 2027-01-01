"""OpenAI chat models."""

import os

from guardrails.outbound import ApiKey
from guardrails.providers.base import ProviderError, post_chat, read_model_list
from guardrails.providers.chat_completions import read_answer
from guardrails.settings.store import setting_or_env

NAME = "OpenAI"
DEFAULT_MODEL = "gpt-4o-mini"
CHAT_PATH = "/chat/completions"


def _key():
    value = setting_or_env("OPENAI_API_KEY")
    return ApiKey("OPENAI_API_KEY", value, "Authorization", "Bearer ") if value else None


def _chat_url():
    return os.getenv("OPENAI_API_URL") or "https://api.openai.com/v1" + CHAT_PATH


def is_configured():
    return _key() is not None


def list_models():
    """Model ids of the account, [] without a key or when the list cannot be read."""
    key, chat_url = _key(), _chat_url()
    # The list is read from the server that gets the prompts, and from no other.
    if key is None or not chat_url.endswith(CHAT_PATH):
        return []
    url = chat_url[: -len(CHAT_PATH)] + "/models"
    return read_model_list("openai", url, _names, key) or []


def _names(answer):
    return sorted((item["id"] for item in answer["data"]), reverse=True)


def complete(messages, model=None, tools=None):
    key = _key()
    if key is None:
        raise ProviderError("not_configured", "OpenAI API key not configured.")
    body = {"model": model or DEFAULT_MODEL, "messages": messages}
    if tools:
        body["tools"] = tools
    return read_answer(NAME, post_chat(NAME, _chat_url(), body, key), body["model"])
