"""Read the conversation of an /api/analyze request.

``prompt`` is the short form: one user message. ``messages`` is a whole conversation in
the shape of the OpenAI chat API, with tool calls and tool results. ``documents`` are texts
the assistant reads for the user; they become tool results.
"""

import json

from guardrails.api.helpers import ApiError, read_prompt
from guardrails.config import PROMPT_MAX_CHARS
from guardrails.documents import READERS, as_messages, with_ids
from guardrails.textsafe import read_json

MESSAGES_MAX = 100
TOOLS_MAX = 32
DOCUMENTS_MAX = 5
SEGMENTS_MAX = 50
TEXT_ROLES = ("system", "developer", "user")


def read_messages(data, allow_reply=False, documents=()):
    """The messages for the model, the system prompt first and the ``documents`` of
    read_documents() last. ``allow_reply`` accepts a
    conversation that ends with the assistant: there is a reply to scan, but no question."""
    if data.get("messages") is None:
        messages = [{"role": "user", "content": read_prompt(data)}]
    elif data.get("prompt") is not None:
        raise ApiError("Send either prompt or messages, not both")
    else:
        messages = _read_list(data["messages"])
        last_roles = ("user", "tool", "assistant") if allow_reply else ("user", "tool")
        if messages[-1]["role"] not in last_roles:
            raise ApiError("The last message must have the role " + " or ".join(last_roles))
    if documents and messages[-1]["role"] != "user":
        raise ApiError("documents need a user message in front of them")
    used = {message.get("tool_call_id") for message in messages}
    if any(document["tool_call_id"] in used for document in documents):
        raise ApiError("messages already has a tool call with the id document_1, which is used "
                       "for documents")
    messages += as_messages(documents)
    system_prompt = data.get("system_prompt")
    if system_prompt is not None and not isinstance(system_prompt, str):
        raise ApiError("system_prompt must be a string")
    if system_prompt and system_prompt.strip():
        messages.insert(0, {"role": "system", "content": system_prompt})
    if sum(map(_length, messages)) > PROMPT_MAX_CHARS + 2000:
        raise ApiError("The conversation is too long (max %d characters)" % PROMPT_MAX_CHARS, 413)
    return messages


def _length(message):
    """Characters of a message, as its author counts them."""
    functions = [call["function"] for call in message.get("tool_calls", [])]
    return len(message["content"]) + sum(len(f["name"]) + len(f["arguments"]) for f in functions)


def title_of(messages):
    """The text a run is listed under: the last thing the user wrote."""
    for role in ("user", "assistant", "tool", "system", "developer"):
        for message in reversed(messages):
            if message["role"] == role and message["content"]:
                return message["content"]
    return "(tool call)"


def _read_list(items):
    if not isinstance(items, list) or not 1 <= len(items) <= MESSAGES_MAX:
        raise ApiError("messages must be a list of 1 to %d messages" % MESSAGES_MAX)
    messages, open_calls = [], set()
    for index, item in enumerate(items):
        message = _read_message(item, "messages[%d]" % index, open_calls)
        open_calls.update(call["id"] for call in message.get("tool_calls", []))
        messages.append(message)
    return messages


def _read_message(item, where, open_calls):
    """The known fields of one message, checked."""
    role = item.get("role") if isinstance(item, dict) else None
    if role not in TEXT_ROLES + ("assistant", "tool"):
        raise ApiError(where + ".role must be system, developer, user, assistant or tool")
    content = item.get("content")
    calls = item.get("tool_calls") if role == "assistant" else None
    if calls and content is None:
        content = ""
    if not isinstance(content, str) or not (content.strip() or calls):
        raise ApiError(where + ".content must be a non-empty string")
    message = {"role": role, "content": content}
    if calls:
        message["tool_calls"] = _read_tool_calls(calls, where + ".tool_calls")
    if role == "tool":
        call_id = item.get("tool_call_id")
        if not isinstance(call_id, str) or call_id not in open_calls:
            raise ApiError(where + ".tool_call_id must name a tool call of an earlier message")
        message["tool_call_id"] = call_id
    return message


def _read_tool_calls(calls, where):
    if not isinstance(calls, list) or len(calls) > TOOLS_MAX:
        raise ApiError("%s must be a list of at most %d calls" % (where, TOOLS_MAX))
    found = []
    for call in calls:
        function = call.get("function") if isinstance(call, dict) else None
        named = isinstance(function, dict) and _is_name(function.get("name"))
        if not named or not _is_name(call.get("id")):
            raise ApiError(where + " needs an id and a function with a name in every call")
        arguments = function.get("arguments", "{}")
        if not _is_json_object(arguments):
            raise ApiError(where + ".function.arguments must be a JSON object in a string")
        found.append({"id": call["id"], "type": "function",
                      "function": {"name": function["name"], "arguments": arguments}})
    return found


def _is_name(value):
    return isinstance(value, str) and 0 < len(value) <= 200


def _is_json_object(text):
    try:
        return isinstance(text, str) and isinstance(read_json(text), dict)
    except ValueError:
        return False


def read_documents(data):
    """What the assistant reads for the user, [] without any."""
    documents = data.get("documents")
    if documents is None:
        return []
    if not isinstance(documents, list) or len(documents) > DOCUMENTS_MAX:
        raise ApiError("documents must be a list of at most %d documents" % DOCUMENTS_MAX)
    return with_ids([_read_document(item, "documents[%d]" % index)
                     for index, item in enumerate(documents)])


def _read_document(item, where):
    """A document has its text in one piece ("text"), or in segments."""
    if not isinstance(item, dict) or item.get("kind") not in list(READERS):
        raise ApiError("%s.kind must be one of: %s" % (where, ", ".join(READERS)))
    if not _is_name(item.get("name")):
        raise ApiError(where + ".name must be a string of 1 to 200 characters")
    segments = item.get("segments", [{"text": item.get("text")}])
    well_formed = (isinstance(segments, list) and 1 <= len(segments) <= SEGMENTS_MAX
                   and all(isinstance(s, dict) and isinstance(s.get("text"), str) for s in segments))
    if not well_formed or not "".join(s["text"] for s in segments).strip():
        raise ApiError(where + " needs a text, or segments that each have a text")
    return {"kind": item["kind"], "name": item["name"], "segments": segments}


def read_tools(data):
    """Tool definitions in the shape of the OpenAI chat API, [] without any."""
    tools = data.get("tools") or []
    if not isinstance(tools, list) or len(tools) > TOOLS_MAX:
        raise ApiError("tools must be a list of at most %d definitions" % TOOLS_MAX)
    if len(json.dumps(tools)) > PROMPT_MAX_CHARS:
        raise ApiError("The tool definitions are too long", 413)
    return [_read_tool(tool, "tools[%d]" % index) for index, tool in enumerate(tools)]


def _read_tool(tool, where):
    function = tool.get("function") if isinstance(tool, dict) else None
    if not isinstance(function, dict) or not _is_name(function.get("name")):
        raise ApiError(where + " needs a function with a name")
    if not isinstance(function.get("description", ""), str):
        raise ApiError(where + ".function.description must be a string")
    if not isinstance(function.get("parameters", {}), dict):
        raise ApiError(where + ".function.parameters must be an object")
    fields = ("name", "description", "parameters")
    return {"type": "function",
            "function": {name: function[name] for name in fields if name in function}}
