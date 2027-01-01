"""The parts of a conversation that a vendor scans. System messages are not scanned:
they come from the operator, and AI Guardrails treats them as context too."""


def _texts(messages, roles):
    return [m["content"] for m in messages if m["role"] in roles and m.get("content")]


def user_text(messages):
    return "\n\n".join(_texts(messages, ("user",)))


def tool_results(messages):
    return _texts(messages, ("tool",))


def whole_text(messages):
    return "\n\n".join(_texts(messages, ("user", "assistant", "tool")))
