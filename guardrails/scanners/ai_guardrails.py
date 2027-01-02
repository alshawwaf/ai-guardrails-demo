"""AI Guardrails (Lakera Guard) as a benchmark vendor (contract: scanners/registry.py)."""

import time

from guardrails.config import GUARD_TIMEOUT
from guardrails.guard_client import ScanError, guard_api_url, guard_credentials, screen, short_names
from guardrails.scanners.result import (
    OTHER,
    THREAT_KINDS,
    empty_result,
    failed,
    finish,
    make_check,
    not_set_up,
)
from guardrails.textsafe import clean_log_text

ID = "guardrails"
NAME = "Check Point AI Guardrails"
ABOUT = "A cloud service of Check Point."
SETUP = "guardrails"
COVERS = tuple(THREAT_KINDS)
SCALE = "Confidence level of each detector, from l1 (confident) to l5 (unlikely)."
NOTE = "The policy of your AI Guardrails project decides which detectors run."
COUNTS = "A detector of your project's policy reports it, in Enforce mode and in Detect mode."
READS = "The whole conversation with its roles, the system prompt, tool calls and tool definitions."
TIMEOUT_SECONDS = GUARD_TIMEOUT + 15

_KIND_OF_GROUP = {"prompt_attack": "prompt_attack", "moderated_content": "harmful_content",
                  "pii": "personal_data", "unknown_links": "unknown_links"}

# The same words as in static/js/components/trace/words.js.
_LEVELS = {"l1_confident": "Confident", "l2_very_likely": "Very likely", "l3_likely": "Likely",
           "l4_less_likely": "Less likely", "l5_unlikely": "Unlikely"}


def read_config():
    """What a scan needs from the settings."""
    key, project = guard_credentials()
    return {"api_key": key, "project_id": project, "url": guard_api_url()}


def setup_problem(config):
    """Why a scan cannot run, or None."""
    return None if config["api_key"] else "AI Guardrails API key not configured"


def kind_of_detector(name, tool_definition=False):
    """The threat kind of a detector name such as "pii/email".

    The documentation describes the detectors for tool calls (Dangerous Deviation, Tool
    Allow/Deny List) but not their names in an answer, so a part of the name decides.
    """
    if tool_definition:
        return "tool_definition"
    if name.endswith("/custom"):
        return "custom_rule"
    if "deviation" in name or name.startswith("tool"):
        return "agent_action"
    return _KIND_OF_GROUP.get(name.split("/")[0], OTHER)


def detector_ran(detector, names):
    """True when a detector, or the group it belongs to, is among the ``names`` that ran."""
    group = detector.split("/")[0]
    return any(name in (detector, group) or name.startswith(detector + "/") for name in names)


def scan(messages, config, tools=()):
    """Scan the messages. ``flagged`` is also true for a hit in a Detect-mode project,
    where Guard itself never sets the flag: a benchmark compares what is detected."""
    problem = setup_problem(config)
    if problem:
        return not_set_up(empty_result(ID, NAME), problem)
    started = time.perf_counter()
    try:
        answer = screen(messages, config["api_key"], config["project_id"], url=config["url"],
                        tools=list(tools))
    except ScanError as exc:
        status = exc.details["status"]
        return failed(
            empty_result(ID, NAME), started,
            exc.message if status in (None, 200) else "AI Guardrails API error: %s" % status,
            guardrails_error=exc.details, details=[clean_log_text(exc.details["error"] or "", 200)])
    detections = short_names(hit.type for hit in answer.hits)
    flagged = answer.flagged or bool(detections)
    result = {
        **empty_result(ID, NAME),
        "flagged": flagged,
        "action": answer.mode,
        "details": _details(answer, detections, flagged),
        "detections": detections,
        "raw_response": answer.raw,
    }
    return finish(result, started, _checks(answer), COVERS)


def _details(answer, detections, flagged):
    if not flagged:
        return ["✓ No threats detected"]
    details = ["⚠️ %s" % name.replace("_", " ") for name in detections]
    details = details or ["⚠️ flagged, no detector named"]
    if not answer.flagged:
        details.append("Reported only: the project is in Detect mode" if answer.mode == "detect"
                       else "Reported only: AI Guardrails did not flag the text")
    return details


def _evidence(level):
    """"Confident (l1)": the words of the run page, and the short name of the scale."""
    if not level:
        return "No level given"
    words = _LEVELS.get(level)
    return "%s (%s)" % (words, level[:2]) if words else "Level %s" % level


def _checks(answer):
    """One check per detector, and one more for its look at the tool definitions. It can
    run on several messages: the hit counts, and the most confident level."""
    by_type = {}
    for detection in answer.detectors:
        place = (detection.type, detection.tool_id is not None)
        best = by_type.get(place)
        rank = (not detection.detected, detection.level or "z")
        if best is None or rank < (not best.detected, best.level or "z"):
            by_type[place] = detection
    return [
        make_check(
            name + (" in a tool definition" if in_tool else ""), kind_of_detector(name, in_tool),
            "detected" if detection.detected else "clear",
            _evidence(detection.level),
            level=detection.level)
        for (name, in_tool), detection in by_type.items()
    ]
