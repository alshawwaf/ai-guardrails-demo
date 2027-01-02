"""The answer format that OpenAI and Azure OpenAI share."""

from guardrails.providers.base import ChatResult, ProviderError, checked_result, refused_reply


def _text_of(content):
    """The text of a message. Some compatible servers send it as a list of parts.
    Raises TypeError for anything else."""
    if isinstance(content, list):
        return "".join(part["text"] for part in content if part["type"] == "text")
    if content is not None and not isinstance(content, str):
        raise TypeError("unknown content")
    return content or ""


def read_answer(name, exchange, model=None):
    """ChatResult from a chat completion. Raises ProviderError when it holds no reply."""
    answer = exchange.response
    try:
        choice = answer["choices"][0]
        message = choice["message"]
        text = _text_of(message.get("content"))
        finish_reason = choice.get("finish_reason")
        refusal = message.get("refusal")
        tool_calls = message.get("tool_calls") or []
    except (AttributeError, IndexError, KeyError, TypeError):
        raise ProviderError(
            "call_failed", "Error calling %s: the answer has an unknown format" % name, exchange
        ) from None
    if refusal:
        raise refused_reply(name, refusal, exchange)
    if finish_reason == "content_filter" and not text:
        raise refused_reply(name, "content filter", exchange)
    return checked_result(
        name,
        ChatResult(
            text=text,
            model=answer.get("model") or model,
            tool_calls=tool_calls,
            finish_reason=finish_reason,
            exchange=exchange,
        ),
    )
