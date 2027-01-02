"""OpenAI chat models."""

import os

from guardrails.outbound import ApiKey
from guardrails.providers.base import ProviderError, post_chat, read_model_list, tool_names
from guardrails.providers.chat_completions import read_answer
from guardrails.settings.store import setting_value

NAME = "OpenAI"
DEFAULT_MODEL = "gpt-6-luna"
KNOWN_MODELS = ()
CHAT_PATH = "/chat/completions"
# The account's list also has models that cannot answer a chat request. It does not say
# which ones, so they are recognised by a part of their name.
_NOT_FOR_CHAT = ("audio", "babbage", "dall-e", "davinci", "embedding", "image", "instruct",
                 "moderation", "realtime", "sora", "transcribe", "tts", "whisper")
# This interface lets these models call tools only when they do not reason first. Older models and
# other services refuse the field, so it goes to no other model.
_TOOLS_WITHOUT_REASONING = ("gpt-5.6-", "gpt-6-luna", "gpt-6-sol")


def _key():
    value = setting_value("OPENAI_API_KEY")
    if not value:
        raise ProviderError("not_configured", "OpenAI API key not configured.")
    return ApiKey("OPENAI_API_KEY", value, "Authorization", "Bearer ")


def _chat_url():
    return os.getenv("OPENAI_API_URL") or "https://api.openai.com/v1" + CHAT_PATH


def is_configured():
    return bool(setting_value("OPENAI_API_KEY"))


def default_model():
    return DEFAULT_MODEL


def list_models():
    """The chat models of the account."""
    chat_url = _chat_url()
    # The list is read from the server that gets the prompts, and from no other.
    if not chat_url.endswith(CHAT_PATH):
        raise ProviderError("call_failed", "OPENAI_API_URL does not end with %s, so there is no "
                            "address to read the list of models from." % CHAT_PATH)
    url = chat_url[: -len(CHAT_PATH)] + "/models"
    return read_model_list("openai", url, _names, _key())


def _names(answer):
    names = (item["id"] for item in answer["data"])
    return sorted((n for n in names if not any(part in n for part in _NOT_FOR_CHAT)), reverse=True)


def complete(messages, model=None, tools=None):
    """Ask through the chat completions API."""
    key = _key()
    body = {"model": model or default_model(), "messages": messages}
    if tools:
        body["tools"] = tools
    if (tools or tool_names(messages)) and body["model"].startswith(_TOOLS_WITHOUT_REASONING):
        body["reasoning_effort"] = "none"
    return read_answer(NAME, post_chat(NAME, _chat_url(), body, key), body["model"])
