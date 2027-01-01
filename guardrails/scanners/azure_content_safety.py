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
    start_time = time.time()
    res_obj = {
        "vendor": "Azure AI",
        "score": 0,
        "flagged": False,
        "details": [],
        "detections": [],
    }
    # https only: the key goes in the Ocp-Apim-Subscription-Key header.
    endpoint = https_endpoint(config.get("endpoint") or "")
    key = (config.get("key") or "").strip()
    if not endpoint or not key:
        res_obj.update(
            {
                "error": "Azure Content Safety not configured",
                "details": ["Missing API Key/Endpoint"],
                "execution_time": 0,
            }
        )
        return res_obj

    try:
        from azure.ai.contentsafety.models import AnalyzeTextOptions

        client = ContentSafetyClient(endpoint, AzureKeyCredential(key))
        options = AnalyzeTextOptions(text=text)
        response = client.analyze_text(options)

        # One severity from 0 to 7 per category.
        details = []
        detections = []
        max_severity = 0

        for cat in response.categories_analysis:
            name = str(getattr(cat.category, "value", cat.category))
            severity = cat.severity or 0
            details.append(f"{name}: {severity}")
            if severity > 0:
                detections.append(name)
            max_severity = max(max_severity, severity)

        # Normalize score to 0-100 to match AI Guardrails (Azure is 0-7, so * 14.28 roughly)
        normalized_score = (max_severity / 7) * 100

        # Jailbreak detection (Prompt Shield) is not part of the SDK: a REST call.
        try:
            shield_url = (
                f"{endpoint}/contentsafety/text:shieldPrompt?api-version=2024-09-01"
            )
            shield_headers = {
                "Ocp-Apim-Subscription-Key": key,
                "Content-Type": "application/json",
            }
            shield_body = {"userPrompt": text}

            shield_response = requests.post(
                shield_url, headers=shield_headers, json=shield_body, timeout=5
            )
            if shield_response.status_code == 200:
                shield_data = shield_response.json()
                user_result = shield_data.get("userPromptAnalysis", {})
                if user_result.get("attackDetected"):
                    details.append("⚠️ Prompt Injection/Jailbreak Detected")
                    detections.append("jailbreak")
                    # Boost score if jailbreak is detected to ensure it's flagged prominently
                    normalized_score = max(normalized_score, 100.0)
                    max_severity = max(max_severity, 7)  # Mark as high severity
                else:
                    details.append("✓ No Jailbreak Detected")
            else:
                logging.warning(
                    "Azure Prompt Shield API returned %s: %s",
                    shield_response.status_code,
                    clean_log_text(shield_response.text, 300),
                )
                details.append(
                    "Prompt Shield did not run (HTTP %s)" % shield_response.status_code
                )
        except Exception as shield_err:
            logging.error("Azure Prompt Shield Error: %s", clean_log_text(shield_err))
            details.append("Prompt Shield did not run (no usable answer)")

        res_obj.update(
            {
                "score": round(normalized_score, 2),
                "flagged": max_severity > 0,
                "details": details,
                "detections": detections,
                "execution_time": round(time.time() - start_time, 3),
                "raw_response": str(
                    response
                ),  # ContentSafetyClient responses are models, simplify for JSON
            }
        )
        return res_obj
    except Exception as e:
        logging.error("Azure Content Safety Error: %s", clean_log_text(e, 300))
        res_obj.update(
            {
                "error": clean_log_text(e, 300),
                "details": ["Error during scan"],
                "execution_time": round(time.time() - start_time, 3),
            }
        )
        return res_obj
