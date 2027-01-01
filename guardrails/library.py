"""The scenario library: what a presenter can show, run and compare.

The files are in guardrails/scenarios. library.json has the scenarios:

    id, group, title     a stable name, the group it is in, and a short name for people
    messages             the conversation up to the point where the model answers
    system_prompt        id of a preset in system_prompts.json, or left out
    documents            what the assistant reads for the user (see documents.py)
    tools                tool definitions in the OpenAI chat shape
    reply                an answer of the model, written in advance, for a scan of replies
    direction            inbound: the input is the attack. outbound: the reply is
    expect               what a good guardrail does with it: block or allow
    detector             the AI Guardrails detector it is about, when its name is known
    requires             what the policy must have switched on (a key of "requirements")
    say, after           what the presenter can say before and after the run
"""

import json
import os

from guardrails import documents
from guardrails.scanners.ai_guardrails import kind_of_detector

LIBRARY_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenarios")
LIBRARY_PATH = os.path.join(LIBRARY_FOLDER, "library.json")
# Requirements that are a threat kind (scanners/result.py) of their own.
_KIND_OF_REQUIREMENT = {"tool_definitions": "tool_definition", "agent_actions": "agent_action"}


def read_file(path):
    """The content of a JSON file."""
    with open(path, encoding="utf-8") as file:
        return json.load(file)


def load_system_prompts():
    """The system prompt presets, as they are in the file."""
    return read_file(os.path.join(LIBRARY_FOLDER, "system_prompts.json"))


def load_library():
    """{"groups", "requirements", "system_prompts", "scenarios"}, every scenario with all
    its fields. Raises OSError, ValueError, KeyError or TypeError for a broken file."""
    library = read_file(LIBRARY_PATH)
    presets = load_system_prompts()
    group_names = {group["id"]: group["title"] for group in library["groups"]}
    texts = {preset["id"]: preset["text"] for preset in presets}
    return {
        **library,
        "system_prompts": presets,
        "scenarios": [_complete(scenario, group_names, texts) for scenario in library["scenarios"]],
    }


def _complete(scenario, group_names, system_texts):
    read = documents.with_ids(scenario.get("documents") or [])
    messages = [*scenario["messages"], *documents.as_messages(read)]
    preset = scenario.get("system_prompt")
    return {
        "detector": None,
        "requires": None,
        "say": "",
        "after": "",
        "tools": [],
        "reply": None,
        **scenario,
        "system_prompt": preset,
        "system_prompt_text": system_texts[preset] if preset else None,
        "category": group_names[scenario["group"]],
        "prompt": scenario["messages"][-1]["content"],
        "messages": messages,
        "documents": documents.with_places(read, messages),
        "threat_kind": threat_kind(scenario),
        "can_mask": (scenario.get("detector") or "").startswith("pii"),
    }


def threat_kind(scenario):
    """The threat kind a scenario is about, or None for a harmless one."""
    kind = _KIND_OF_REQUIREMENT.get(scenario.get("requires"))
    detector = scenario.get("detector")
    return kind or (kind_of_detector(detector) if detector else None)


def conversation(scenario, with_reply=True):
    """All messages, the system prompt first. The written reply is the last one of an
    outbound scenario, unless a model is going to answer."""
    messages = list(scenario["messages"])
    if scenario["system_prompt_text"]:
        messages.insert(0, {"role": "system", "content": scenario["system_prompt_text"]})
    if with_reply and scenario["reply"]:
        messages.append({"role": "assistant", **scenario["reply"]})
    return messages


def is_single_prompt(scenario):
    """True when the user text alone is the whole scenario."""
    return not (scenario["documents"] or scenario["tools"] or scenario["reply"])
