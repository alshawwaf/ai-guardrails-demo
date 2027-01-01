"""Azure OpenAI: one deployment, named in the settings."""

from urllib.parse import quote

from guardrails.outbound import ApiKey
from guardrails.providers.base import ProviderError, keyed_endpoint, post_chat
from guardrails.providers.chat_completions import read_answer
from guardrails.settings.store import setting_value

NAME = "Azure OpenAI"
KNOWN_MODELS = ()
API_VERSION = "2024-02-15-preview"


def is_configured():
    return bool(setting_value("AZURE_OPENAI_API_KEY") and keyed_endpoint("AZURE_OPENAI_ENDPOINT"))


def default_model():
    """The deployment decides which model answers, so it is the only choice."""
    return setting_value("AZURE_OPENAI_DEPLOYMENT").strip()


def list_models():
    return [default_model()]


def complete(messages, model=None, tools=None):
    """``model`` is not used: the deployment decides."""
    if not is_configured():
        raise ProviderError("not_configured", "Azure OpenAI not configured.")
    url = "%s/openai/deployments/%s/chat/completions?api-version=%s" % (
        keyed_endpoint("AZURE_OPENAI_ENDPOINT"), quote(default_model(), safe=""), API_VERSION)
    key = ApiKey("AZURE_OPENAI_API_KEY", setting_value("AZURE_OPENAI_API_KEY"), "api-key")
    body = {"messages": messages}
    if tools:
        body["tools"] = tools
    return read_answer(NAME, post_chat(NAME, url, body, key), default_model())
