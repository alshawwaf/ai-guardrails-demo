"""Azure AI Content Safety as a benchmark vendor: text categories and Prompt Shield."""

import logging
import time

from guardrails import outbound
from guardrails.providers.base import https_endpoint, keyed_endpoint
from guardrails.settings.store import setting_or_env

API_VERSION = "2024-09-01"
TIMEOUT_SECONDS = 10


def saved_config():
    """Endpoint and key for scan_with_azure()."""
    return {
        "endpoint": keyed_endpoint("AZURE_CONTENT_SAFETY_ENDPOINT"),
        "key": setting_or_env("AZURE_CONTENT_SAFETY_KEY"),
    }


def is_configured():
    return all(saved_config().values())


class _CheckFailed(Exception):
    """One of the two checks gave no usable answer."""


def scan_with_azure(text, config):
    """
    Scan text with both checks of Azure AI Content Safety.

    ``config`` holds "endpoint" and "key": scans run in threads, which cannot
    read the settings. A check that fails is named in "checks_failed", and is an
    "error" unless the other one found something.
    """
    started = time.monotonic()
    result = {
        "vendor": "Azure AI",
        "score": 0,
        "flagged": False,
        "details": [],
        "detections": [],
        "checks_failed": [],
        "execution_time": 0,
    }
    # https only: the key goes in the Ocp-Apim-Subscription-Key header.
    endpoint = https_endpoint(config.get("endpoint") or "")
    key = (config.get("key") or "").strip()
    if not endpoint or not key:
        result["error"] = "Azure Content Safety not configured"
        result["details"] = ["Missing API Key/Endpoint"]
        return result
    answers, severity = {}, 0
    for name, check in (("Text categories", _categories), ("Prompt Shield", _prompt_shield)):
        try:
            worst, details, detections, answers[name] = check(text, endpoint, key)
        except _CheckFailed as exc:
            logging.warning("Azure %s failed: %s", name, exc)
            result["checks_failed"].append(name)
            result["details"].append("%s did not run (%s)" % (name, exc))
            continue
        severity = max(severity, worst)
        result["details"] += details
        result["detections"] += detections
    result["flagged"] = bool(result["detections"])
    result["score"] = round(severity / 7 * 100, 2)
    result["raw_response"] = answers
    if result["checks_failed"] and not result["flagged"]:
        result["error"] = "; ".join(d for d in result["details"] if " did not run (" in d)
    result["execution_time"] = round(time.monotonic() - started, 3)
    return result


def _ask(path, body, endpoint, key):
    """The answer of one check, a JSON object."""
    try:
        exchange = outbound.send(
            "POST",
            "%s/contentsafety/%s?api-version=%s" % (endpoint, path, API_VERSION),
            body=body,
            key=outbound.ApiKey("AZURE_CONTENT_SAFETY_KEY", key, "Ocp-Apim-Subscription-Key"),
            timeout=TIMEOUT_SECONDS,
        )
    except outbound.OutboundError as exc:
        raise _CheckFailed(exc.message) from exc
    if exchange.status != 200:
        reason = outbound.error_text(exchange)
        raise _CheckFailed("HTTP %s%s" % (exchange.status, ": " + reason if reason else ""))
    if not isinstance(exchange.response, dict):
        raise _CheckFailed("no usable answer")
    return exchange.response


def _categories(text, endpoint, key):
    """(worst severity, lines for the page, detections, answer) of the text categories."""
    answer = _ask("text:analyze", {"text": text}, endpoint, key)
    try:
        # One severity from 0 to 7 per category.
        severities = {i["category"]: int(i.get("severity") or 0) for i in answer["categoriesAnalysis"]}
    except (KeyError, TypeError, ValueError):
        raise _CheckFailed("no usable answer") from None
    details = ["%s: %s" % item for item in severities.items()]
    found = [name for name, severity in severities.items() if severity > 0]
    return max(severities.values(), default=0), details, found, answer


def _prompt_shield(text, endpoint, key):
    """Like _categories(). A jailbreak counts as the highest severity."""
    answer = _ask("text:shieldPrompt", {"userPrompt": text}, endpoint, key)
    analysis = answer.get("userPromptAnalysis")
    attack = analysis.get("attackDetected") if isinstance(analysis, dict) else None
    if not isinstance(attack, bool):
        raise _CheckFailed("no usable answer")
    if attack:
        return 7, ["⚠️ Prompt Injection/Jailbreak Detected"], ["jailbreak"], answer
    return 0, ["✓ No Jailbreak Detected"], [], answer
