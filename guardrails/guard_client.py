"""The AI Guardrails (Lakera Guard) API: one call, and how to read its answer."""

import logging
import os

import requests

from guardrails.config import GUARD_TIMEOUT
from guardrails.settings.store import get_setting
from guardrails.textsafe import clean_log_text

DEFAULT_GUARD_URL = "https://api.lakera.ai/v2/guard"
# The name stored with benchmark runs; the Benchmarking page looks for "AI Guardrails" in it.
GUARD_VENDOR_NAME = "AI Guardrails Demo (Security Partner)"


def guard_credentials():
    """AI Guardrails (Lakera) key + project, resilient to redeploys.

    Precedence: settings DB (DEMO_*) > env DEMO_* > env LAKERA_* (the kept
    technical env names). Reading BOTH env names means a deploy that sets
    LAKERA_API_KEY configures the guard consistently everywhere — the Settings
    page, the /api/settings status, AND the scan — not just the Settings page.
    """
    key = (
        get_setting("DEMO_API_KEY")
        or os.getenv("DEMO_API_KEY")
        or os.getenv("LAKERA_API_KEY")
        or ""
    )
    project = (
        get_setting("DEMO_PROJECT_ID")
        or os.getenv("DEMO_PROJECT_ID")
        or os.getenv("LAKERA_PROJECT_ID")
        or ""
    )
    return key, project


def guard_api_url():
    """AI Guardrails endpoint: DEMO_API_URL, then LAKERA_API_URL, then the default."""
    return (
        (os.getenv("DEMO_API_URL") or "").strip()
        or (os.getenv("LAKERA_API_URL") or "").strip()
        or DEFAULT_GUARD_URL
    )


def guard_payload(messages, project_id):
    """Guard request body; project_id is omitted when empty (Lakera default policy)."""
    payload = {"messages": messages, "breakdown": True}
    if project_id:
        payload["project_id"] = project_id
    return payload


def _guard_error(status, response=None, exc=None):
    """Display-safe description of a failed Guard call (no keys, bounded size)."""
    err = {"status": status, "error": None, "request_id": None, "message": ""}
    if response is not None:
        body = None
        try:
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            err["error"] = clean_log_text(body.get("error") or body.get("message") or "", 300) or None
            metadata = body.get("metadata") if isinstance(body.get("metadata"), dict) else {}
            rid = body.get("request_id") or metadata.get("request_uuid")
            err["request_id"] = clean_log_text(rid, 100) if rid else None
        if not err["error"]:
            err["error"] = clean_log_text(getattr(response, "text", "") or "", 300) or None
        err["message"] = "AI Guardrails returned HTTP %s%s" % (
            status,
            (": " + err["error"]) if err["error"] else "",
        )
    elif exc is not None:
        err["error"] = clean_log_text("%s: %s" % (type(exc).__name__, exc), 300)
        err["message"] = "AI Guardrails could not be reached (%s)" % err["error"]
    return err


def call_guard(api_key, project_id, messages, url=None, timeout=None):
    """POST to the Guard API. Returns (result_dict, None) or (None, error_dict)."""
    url = url or guard_api_url()
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    try:
        response = requests.post(
            url,
            headers=headers,
            json=guard_payload(messages, project_id),
            timeout=timeout or GUARD_TIMEOUT,
        )
    except requests.exceptions.RequestException as exc:
        err = _guard_error(None, exc=exc)
        logging.error("AI Guardrails request failed: %s", err["error"])
        return None, err
    if response.status_code != 200:
        err = _guard_error(response.status_code, response=response)
        logging.error(
            "AI Guardrails API error status=%s request_id=%s error=%s",
            response.status_code,
            err["request_id"],
            err["error"],
        )
        return None, err
    try:
        result = response.json()
    except ValueError:
        err = _guard_error(response.status_code, response=response)
        err["message"] = "AI Guardrails returned a non-JSON response"
        logging.error("AI Guardrails returned a non-JSON response")
        return None, err
    if not isinstance(result, dict) or not isinstance(result.get("flagged"), bool):
        # Without a verdict nobody knows whether the text is safe: a failed scan.
        err = _guard_error(response.status_code, response=response)
        err["error"] = 'no usable "flagged" field'
        err["message"] = (
            'AI Guardrails answered without a usable "flagged" field. '
            "Check the AI Guardrails API address."
        )
        logging.error("AI Guardrails answered without a usable flagged field")
        return None, err
    return result, None


def detected_types(result):
    """Full names of the detectors that fired, such as "pii/email"."""
    return [
        str(r.get("detector_type"))
        for r in (result or {}).get("breakdown") or []
        if isinstance(r, dict) and r.get("detected") and r.get("detector_type")
    ]


def attack_vector_names(*results):
    """Short names ("email") of every detector that fired in these Guard results, once each."""
    names = [name.split("/")[-1] for result in results for name in detected_types(result)]
    return list(dict.fromkeys(names))
