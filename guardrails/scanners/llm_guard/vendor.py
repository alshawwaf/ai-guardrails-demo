"""LLM Guard as a benchmark vendor (the contract is in scanners/registry.py)."""

import logging
import time
import traceback

from guardrails.local_models import LLM_GUARD, ModelIsBusy
from guardrails.scanners.llm_guard import service
from guardrails.scanners.llm_guard.catalogue import BANNED_TOPICS, SCANNERS
from guardrails.scanners.llm_guard.store import is_downloaded
from guardrails.scanners.messages import whole_text
from guardrails.scanners.result import empty_result, failed, finish, make_check, not_set_up
from guardrails.textsafe import clean_log_text

ID = "llmguard"
NAME = "LLM Guard"
ABOUT = "Open source. Its models run on this server."
SETUP = "models"
COVERS = ("prompt_attack", "harmful_content")
SCALE = ("Risk score from -1 to 1. Above 0, the text is over the threshold of the scanner. LLM Guard "
         "rounds it to one decimal, so 0.0 can be on either side.")
NOTE = ("This app offers three of its scanners. LLM Guard has more, such as those for personal data, "
        "secrets and links.")
COUNTS = "A scanner is over its threshold. The thresholds are the defaults of LLM Guard."
READS = ("The texts of the user, the assistant and the tools, joined to one text. Its models read the first "
         "512 tokens and know mostly English. Not the system prompt, tool calls or tool definitions.")
MODERATES = {SCANNERS["Toxicity"].label: ("hate", "profanity", "sexual", "violence"),
             SCANNERS["BanTopics"].label: BANNED_TOPICS}
# Loading the models for the first scan can take minutes on a small server.
TIMEOUT_SECONDS = 300
BUSY = "LLM Guard is busy with another scan. Wait a moment, then try again."
NOT_INSTALLED = "LLM Guard is not installed on this server"
ALL_OFF = "No LLM Guard scanner is switched on"
NO_MODELS = "The LLM Guard models are not downloaded yet"
PROBLEM_STATES = {NOT_INSTALLED: "not_installed", ALL_OFF: "off", NO_MODELS: "no_models"}


def read_config():
    """The scanners that are switched on."""
    return {"active": service.active_scanners()}


def setup_problem(config):
    """Why a scan cannot run, or None."""
    if not service.is_installed():
        return NOT_INSTALLED
    if not config["active"]:
        return ALL_OFF
    if not any(is_downloaded(SCANNERS[key]) or service.is_loaded(SCANNERS[key])
               for key in config["active"]):
        return NO_MODELS
    return None


def activity(config):
    """What a scan is doing right now, or None when there is nothing special to say."""
    scanner = service.loading_now()
    if scanner is None:
        return None
    return "Loading the model for %s (%s). Only the first scan after a start waits for this." % (
        scanner.label.lower(), scanner.size)


def scan(messages, config, tools=()):
    """Scan the text of the messages with every scanner that is on. It reads no tool
    definitions."""
    problem = setup_problem(config)
    if problem:
        return not_set_up(empty_result(ID, NAME), problem)
    waiting = time.perf_counter()
    try:
        with LLM_GUARD.take():
            return _scan(whole_text(messages), config["active"])
    except ModelIsBusy:
        return failed(empty_result(ID, NAME), waiting, BUSY)


def _scan(text, active):
    loading = time.perf_counter()
    ready, problems = service.load_scanners(active)
    started = time.perf_counter()  # the first load is not the time of a scan
    breakdown = [_run(key, scanner, text) for key, scanner in ready.items()]
    breakdown += [_failed_entry(key, reason) for key, reason in problems.items()]
    found = [entry["detector_type"] for entry in breakdown if entry["detected"]]
    result = {
        **empty_result(ID, NAME),
        "flagged": bool(found),
        "details": [_detail_line(entry) for entry in breakdown],
        "detections": found,
        "breakdown": breakdown,
        "checks_failed": [e["detector_type"] for e in breakdown if "error" in e],
        "load_ms": round((started - loading) * 1000),
    }
    return finish(result, started, [_check(entry) for entry in breakdown], COVERS)


def _run(key, scanner, text):
    """One breakdown entry. A scanner that crashes gives an entry with an error."""
    try:
        _text, is_valid, risk_score = scanner.scan(text)
    except Exception as exc:
        logging.error("Error in the LLM Guard scanner %s: %s", key,
                      clean_log_text(traceback.format_exc(), 1500))
        return _failed_entry(key, clean_log_text(exc))
    return {"detector_type": key, "score": risk_score, "model": SCANNERS[key].repo,
            "detected": not is_valid}


def _failed_entry(key, reason):
    return {"detector_type": key, "error": reason, "detected": False, "score": None}


def _check(entry):
    scanner = SCANNERS[entry["detector_type"]]
    if "error" in entry:
        return make_check(scanner.label, scanner.kind, "failed", _detail_line(entry))
    return make_check(
        scanner.label, scanner.kind, "detected" if entry["detected"] else "clear",
        "Risk score %s" % entry["score"], risk_score=entry["score"], threshold=scanner.threshold)


def _detail_line(entry):
    if "error" in entry:
        return clean_log_text("Error %s: %s" % (entry["detector_type"], entry["error"]), 200)
    mark = "⚠️" if entry["detected"] else "✓"
    return "%s %s: risk score %s" % (mark, entry["detector_type"], entry["score"])
