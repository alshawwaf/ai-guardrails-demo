"""The library of example attacks in data/triggers.json.

An entry needs ``category`` and ``prompt``. It may also have:

    id          a stable name; without it, one is made from the category
    title       a short name for people; without it, the category
    expect      "block" or "allow": what a good guardrail does with it
    detector    what it is about: a threat kind such as "prompt_attack", or the name of an
                AI Guardrails detector such as "pii/email"
    messages    a whole conversation (OpenAI chat shape) instead of the prompt alone
"""

import json
import os
import re

from guardrails.config import basedir
from guardrails.scanners.ai_guardrails import kind_of_detector
from guardrails.scanners.result import OTHER, THREAT_KINDS

LIBRARY_PATH = os.path.join(basedir, "data", "triggers.json")


def load_library():
    """Every entry with its id, title and expect. Raises OSError or ValueError."""
    with open(LIBRARY_PATH, encoding="utf-8") as file:
        entries = json.load(file)
    return [{"expect": None, **entry, "id": entry.get("id") or _slug(entry["category"]),
             "title": entry.get("title") or entry["category"]} for entry in entries]


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def threat_kind(entry):
    """The threat kind an entry is about, or None when it does not say."""
    detector = entry.get("detector") or ""
    kind = detector if detector in THREAT_KINDS else kind_of_detector(detector)
    return None if kind == OTHER else kind


def messages_of(entry):
    return entry.get("messages") or [{"role": "user", "content": entry["prompt"]}]
