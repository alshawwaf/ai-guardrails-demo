"""The answer format that OpenAI and Azure OpenAI share."""

from guardrails.providers.base import ChatResult, ProviderError, checked_result, refused_reply


def read_answer(name, exchange, model=None):
    """ChatResult from a chat completion. Raises ProviderError when it holds no reply."""
    answer = exchange.response
    try:
        choice = answer["choices"][0]
        message = choice["message"]
        text = message.get("content") or ""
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
