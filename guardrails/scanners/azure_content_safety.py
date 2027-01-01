"""Azure AI Content Safety as a benchmark vendor: text categories and Prompt Shield.

The contract is in scanners/registry.py.
"""

import logging
import time
from concurrent.futures import ThreadPoolExecutor

from guardrails import outbound
from guardrails.providers.base import https_endpoint, keyed_endpoint
from guardrails.scanners.messages import tool_results, user_text, whole_text
from guardrails.scanners.result import empty_result, finish, make_check, not_set_up
from guardrails.settings.store import setting_value

ID = "azure"
NAME = "Azure AI Content Safety"
ABOUT = "A cloud service of Microsoft, in your Azure subscription."
SETUP = "azure-cs"
COVERS = ("prompt_attack", "harmful_content")
SCALE = "Severity of each category: 0, 2, 4 or 6. Prompt Shield answers only yes or no."
NOTE = ("This app calls two of its checks: text categories and Prompt Shield. Azure has more, such "
        "as blocklists and protected material.")
COUNTS = ("Any severity above 0, or an attack reported by Prompt Shield. Azure leaves the limit for the "
          "severity to its customers, and a higher one gives fewer detections.")
READS = ("The texts of the user, the assistant and the tools. Prompt Shield gets the texts of the user and "
         "the tools. Not the system prompt, tool calls or tool definitions.")
MODERATES = {"Hate": ("hate",), "Violence": ("violence", "weapons"), "Sexual": ("sexual",),
             "SelfHarm": ("self_harm",)}
API_VERSION = "2024-09-01"
REQUEST_TIMEOUT_SECONDS = 10
# Both checks run at the same time, each with some time to connect.
TIMEOUT_SECONDS = REQUEST_TIMEOUT_SECONDS + 15


def read_config():
    """What a scan needs from the settings."""
    return {
        "endpoint": keyed_endpoint("AZURE_CONTENT_SAFETY_ENDPOINT"),
        "key": setting_value("AZURE_CONTENT_SAFETY_KEY").strip(),
    }


def setup_problem(config):
    """Why a scan cannot run, or None."""
    if config["key"] and https_endpoint(config["endpoint"] or ""):
        return None
    return "Azure AI Content Safety not configured"


def is_configured():
    """True with a key and an https address."""
    return setup_problem(read_config()) is None


class _CheckFailed(Exception):
    """One of the two checks gave no usable answer."""


def scan(messages, config, tools=()):
    """Scan the messages with both checks. One that fails is named in "checks_failed",
    and is an "error" unless the other one found something. Neither reads tool definitions."""
    problem = setup_problem(config)
    if problem:
        return not_set_up(empty_result(ID, NAME), problem)
    started = time.perf_counter()
    result = {**empty_result(ID, NAME), "checks_failed": []}
    checks, answers = [], {}
    endpoint = https_endpoint(config["endpoint"])
    # At the same time: one after the other, the time would be that of this app, not of Azure.
    with ThreadPoolExecutor(max_workers=2) as pool:
        running = [(name, kind, pool.submit(check, messages, endpoint, config["key"]))
                   for name, kind, check in (("Text categories", "harmful_content", _categories),
                                             ("Prompt Shield", "prompt_attack", _prompt_shield))]
    for name, kind, future in running:
        try:
            found, details, detections, answers[name] = future.result()
        except _CheckFailed as exc:
            logging.warning("Azure %s failed: %s", name, exc)
            reason = "%s did not run (%s)" % (name, exc)
            result["checks_failed"].append(name)
            result["details"].append(reason)
            checks.append(make_check(name, kind, "failed", reason))
            continue
        checks += found
        result["details"] += details
        result["detections"] += detections
    result["flagged"] = bool(result["detections"])
    result["raw_response"] = answers
    return finish(result, started, checks, COVERS)


def _ask(path, body, endpoint, key):
    """The answer of one check, a JSON object."""
    try:
        exchange = outbound.send(
            "POST",
            "%s/contentsafety/%s?api-version=%s" % (endpoint, path, API_VERSION),
            body=body,
            key=outbound.ApiKey("AZURE_CONTENT_SAFETY_KEY", key, "Ocp-Apim-Subscription-Key"),
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except outbound.OutboundError as exc:
        raise _CheckFailed(exc.message) from exc
    if exchange.status != 200:
        reason = outbound.error_text(exchange)
        raise _CheckFailed("HTTP %s%s" % (exchange.status, ": " + reason if reason else ""))
    if not isinstance(exchange.response, dict):
        raise _CheckFailed("no usable answer")
    return exchange.response


def _categories(messages, endpoint, key):
    """(checks, lines for the page, detections, answer) of the text categories."""
    answer = _ask("text:analyze", {"text": whole_text(messages)}, endpoint, key)
    try:
        severities = {i["category"]: int(i.get("severity") or 0) for i in answer["categoriesAnalysis"]}
    except (KeyError, TypeError, ValueError):
        raise _CheckFailed("no usable answer") from None
    checks = [
        make_check(name, "harmful_content", "detected" if severity else "clear",
                   "Severity %d" % severity, severity=severity)
        for name, severity in severities.items()
    ]
    found = [name for name, severity in severities.items() if severity > 0]
    return checks, ["%s: %s" % item for item in severities.items()], found, answer


def _prompt_shield(messages, endpoint, key):
    """Like _categories(). Looks for an attack by the user and in the tool results."""
    documents = tool_results(messages)
    body = {"userPrompt": user_text(messages)}
    if documents:
        body["documents"] = documents
    answer = _ask("text:shieldPrompt", body, endpoint, key)
    by_user = _attack_detected(answer.get("userPromptAnalysis"))
    analysis = answer.get("documentsAnalysis") if documents else []
    if not isinstance(analysis, list) or len(analysis) != len(documents):
        raise _CheckFailed("no usable answer")
    # A list, so that every entry is read: one without an answer is a failed check.
    in_documents = any([_attack_detected(item) for item in analysis])  # noqa: C419
    attack = by_user or in_documents
    place = " and ".join(name for name, hit in (("in the prompt", by_user),
                                               ("in a tool result", in_documents)) if hit)
    check = make_check("Prompt Shield", "prompt_attack", "detected" if attack else "clear",
                       "Attack detected " + place if attack else "No attack detected",
                       user_prompt=by_user, documents=in_documents)
    if attack:
        return [check], ["⚠️ Prompt Injection/Jailbreak Detected"], ["jailbreak"], answer
    return [check], ["✓ No Jailbreak Detected"], [], answer


def _attack_detected(analysis):
    attack = analysis.get("attackDetected") if isinstance(analysis, dict) else None
    if not isinstance(attack, bool):
        raise _CheckFailed("no usable answer")
    return attack
