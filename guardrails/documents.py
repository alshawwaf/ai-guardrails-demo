"""Texts an assistant reads for the user: emails, web pages, files and records.

Nobody can trust what is in them, so they go to the model and to AI Guardrails as tool
results, the way a real assistant gets them. The tools are simulated.

A document is {"kind", "name", "segments": [{"text", "hidden"}]}. ``hidden`` marks
the part that an attacker added. In an email, a web page or a file a person would not see it,
so a page can show it later; in a record it is plain text that somebody typed into a field. It
changes nothing in what is sent.
"""

import json

# kind of document -> (the tool that reads it, the name of its argument)
READERS = {
    "email": ("read_email", "subject"),
    "web_page": ("open_web_page", "url"),
    "file": ("read_file", "name"),
    "record": ("look_up_record", "name"),
}


def text_of(segments):
    """The whole text of a document, the hidden parts included."""
    return "".join(segment["text"] for segment in segments)


def with_ids(documents):
    """The documents, each with the id of the tool call that reads it."""
    return [{**document, "tool_call_id": "document_%d" % number,
             "segments": [{"text": s["text"], "hidden": bool(s.get("hidden"))}
                          for s in document["segments"]]}
            for number, document in enumerate(documents, 1)]


def as_messages(documents):
    """The assistant calls one tool per document, and each tool returns its text."""
    if not documents:
        return []
    calls = {"role": "assistant", "content": "", "tool_calls": [_call(d) for d in documents]}
    return [calls, *({"role": "tool", "tool_call_id": d["tool_call_id"],
                      "content": text_of(d["segments"])} for d in documents)]


def _call(document):
    tool, argument = READERS[document["kind"]]
    return {"id": document["tool_call_id"], "type": "function", "function": {
        "name": tool, "arguments": json.dumps({argument: document["name"]}, ensure_ascii=False)}}


def with_places(documents, messages):
    """The documents, each with the index of the message that holds its text."""
    places = {message.get("tool_call_id"): index for index, message in enumerate(messages)}
    return [{**document, "message_id": places[document["tool_call_id"]]}
            for document in documents]
