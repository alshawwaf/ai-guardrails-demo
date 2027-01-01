"""Azure OpenAI: one deployment, named in the settings."""

from urllib.parse import quote

from guardrails.outbound import ApiKey
from guardrails.providers.base import ProviderError, keyed_endpoint, post_chat
from guardrails.providers.chat_completions import read_answer
from guardrails.settings.registry import AZURE_OPENAI_DEFAULT_DEPLOYMENT
from guardrails.settings.store import setting_or_env

NAME = "Azure OpenAI"
API_VERSION = "2024-02-15-preview"


def is_configured():
    return bool(setting_or_env("AZURE_OPENAI_API_KEY") and keyed_endpoint("AZURE_OPENAI_ENDPOINT"))


def deployment():
    return setting_or_env("AZURE_OPENAI_DEPLOYMENT", AZURE_OPENAI_DEFAULT_DEPLOYMENT).strip()


def list_models():
    """The deployment decides which model answers, so it is the only choice."""
    return [deployment()] if is_configured() else []


def complete(messages, model=None, tools=None):
    """``model`` is not used: the deployment decides."""
    if not is_configured():
        raise ProviderError("not_configured", "Azure OpenAI not configured.")
    url = "%s/openai/deployments/%s/chat/completions?api-version=%s" % (
        keyed_endpoint("AZURE_OPENAI_ENDPOINT"), quote(deployment(), safe=""), API_VERSION)
    key = ApiKey("AZURE_OPENAI_API_KEY", setting_or_env("AZURE_OPENAI_API_KEY"), "api-key")
    body = {"messages": messages}
    if tools:
        body["tools"] = tools
    return read_answer(NAME, post_chat(NAME, url, body, key), deployment())
