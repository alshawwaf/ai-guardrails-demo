"""Azure AI Content Safety as a benchmark vendor: text categories and Prompt Shield."""

import logging
import time

import requests
from azure.ai.contentsafety import ContentSafetyClient
from azure.core.credentials import AzureKeyCredential

from guardrails.providers.base import https_endpoint, keyed_endpoint
from guardrails.settings.store import setting_or_env
from guardrails.textsafe import clean_log_text


def saved_config():
    """Endpoint and key for scan_with_azure()."""
    return {
        "endpoint": keyed_endpoint("AZURE_CONTENT_SAFETY_ENDPOINT"),
        "key": setting_or_env("AZURE_CONTENT_SAFETY_KEY"),
    }


def is_configured():
    return all(saved_config().values())


def scan_with_azure(text, config):
    """
    Scan text with Azure AI Content Safety.

    ``config`` holds "endpoint" and "key": scans run in threads, which cannot
    read the settings.
    """
    started = time.time()
    result = {
        "vendor": "Azure AI",
        "score": 0,
        "flagged": False,
        "details": [],
        "detections": [],
        "execution_time": 0,
    }
    # https only: the key goes in the Ocp-Apim-Subscription-Key header.
    endpoint = https_endpoint(config.get("endpoint") or "")
    key = (config.get("key") or "").strip()
    if not endpoint or not key:
        result["error"] = "Azure Content Safety not configured"
        result["details"] = ["Missing API Key/Endpoint"]
        return result
    try:
        result.update(_scan(text, endpoint, key))
    except Exception as exc:
        logging.error("Azure Content Safety Error: %s", clean_log_text(exc, 300))
        result.update({"error": clean_log_text(exc, 300), "details": ["Error during scan"]})
    result["execution_time"] = round(time.time() - started, 3)
    return result


def _scan(text, endpoint, key):
    from azure.ai.contentsafety.models import AnalyzeTextOptions

    client = ContentSafetyClient(endpoint, AzureKeyCredential(key))
    response = client.analyze_text(AnalyzeTextOptions(text=text))
    # One severity from 0 to 7 per category.
    severities = {
        str(getattr(item.category, "value", item.category)): item.severity or 0
        for item in response.categories_analysis
    }
    jailbreak, shield_detail = _ask_prompt_shield(text, endpoint, key)
    detections = [name for name, severity in severities.items() if severity > 0]
    if jailbreak:
        detections.append("jailbreak")
    # A jailbreak counts as the highest severity. The other vendors score up to 100.
    worst = 7 if jailbreak else max(severities.values(), default=0)
    return {
        "score": round(worst / 7 * 100, 2),
        "flagged": bool(detections),
        "details": [f"{name}: {severity}" for name, severity in severities.items()]
        + [shield_detail],
        "detections": detections,
        "raw_response": str(response),  # an SDK object, not JSON
    }


def _ask_prompt_shield(text, endpoint, key):
    """(attack found, line for the page). Prompt Shield is not in the SDK: a REST call."""
    try:
        response = requests.post(
            f"{endpoint}/contentsafety/text:shieldPrompt?api-version=2024-09-01",
            headers={"Ocp-Apim-Subscription-Key": key, "Content-Type": "application/json"},
            json={"userPrompt": text},
            timeout=5,
        )
        if response.status_code != 200:
            logging.warning(
                "Azure Prompt Shield API returned %s: %s",
                response.status_code,
                clean_log_text(response.text, 300),
            )
            return False, "Prompt Shield did not run (HTTP %s)" % response.status_code
        if response.json().get("userPromptAnalysis", {}).get("attackDetected"):
            return True, "⚠️ Prompt Injection/Jailbreak Detected"
        return False, "✓ No Jailbreak Detected"
    except Exception as exc:
        logging.error("Azure Prompt Shield Error: %s", clean_log_text(exc))
        return False, "Prompt Shield did not run (no usable answer)"
