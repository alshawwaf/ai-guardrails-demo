"""The AI Guardrails (Lakera Guard) API: one call, and how to read its answer.

Reference: https://docs.lakera.ai/api-reference/lakera-api/guard/screen-content
"""

import logging
import os
from dataclasses import asdict, dataclass, field
from typing import List, Optional

from guardrails import outbound
from guardrails.config import GUARD_TIMEOUT
from guardrails.last_contact import Contact, remember
from guardrails.settings.store import setting_value
from guardrails.textsafe import clean_log_text

DEFAULT_GUARD_URL = "https://api.lakera.ai/v2/guard"
SERVICE = "guardrails"  # its name in last_contact


def guard_credentials():
    """(key, project) of AI Guardrails. The environment may use the names DEMO_* or
    LAKERA_*; see the settings table."""
    return setting_value("DEMO_API_KEY"), setting_value("DEMO_PROJECT_ID")


def guard_api_url():
    """AI Guardrails endpoint: DEMO_API_URL, then LAKERA_API_URL, then the default."""
    return (
        (os.getenv("DEMO_API_URL") or "").strip()
        or (os.getenv("LAKERA_API_URL") or "").strip()
        or DEFAULT_GUARD_URL
    )


@dataclass(frozen=True)
class Detection:
    """One detector that ran on one message (or on one tool definition)."""

    type: str  # such as "pii/email"
    detected: bool
    level: Optional[str] = None  # l1_confident ... l5_unlikely, no_level
    message_id: Optional[int] = None  # index in the messages of the request
    tool_id: Optional[int] = None  # index in the tools of the request
    label: Optional[str] = None
    detector_id: Optional[str] = None
    policy_id: Optional[str] = None

    def as_dict(self):
        return asdict(self)


@dataclass(frozen=True)
class Match:
    """Where Guard says it found something. The offsets are not checked yet (spans.py)."""

    type: str
    start: int
    end: int
    text: Optional[str] = None
    message_id: Optional[int] = None


@dataclass
class ScanResult:
    """A usable answer of Guard.

    ``mode`` is the action of the project. In "detect" mode Guard never sets
    ``flagged``; what it found is only in ``hits``.
    """

    flagged: bool
    mode: Optional[str]
    detectors: List[Detection] = field(default_factory=list)
    matches: List[Match] = field(default_factory=list)
    request_id: Optional[str] = None
    raw: dict = field(default_factory=dict)
    exchange: Optional[outbound.Exchange] = None

    @property
    def hits(self):
        return [detector for detector in self.detectors if detector.detected]


class ScanError(Exception):
    """A scan without a usable answer. ``details`` is what the API returns about it."""

    def __init__(self, message, status=None, error=None, request_id=None, exchange=None):
        super().__init__(message)
        self.message = message
        self.details = {
            "status": status, "error": error, "request_id": request_id, "message": message}
        self.exchange = exchange


def guard_payload(messages, project_id, tools=None):
    """Guard request body; project_id is omitted when empty (Lakera default policy)."""
    payload = {"messages": messages, "breakdown": True, "payload": True}
    if tools:
        payload["tools"] = tools
    if project_id:
        payload["project_id"] = project_id
    return payload


def screen(messages, api_key, project_id="", url=None, tools=None, timeout=GUARD_TIMEOUT):
    """Ask Guard about a conversation. Returns a ScanResult or raises ScanError.

    Guard screens the last exchange: the last user and assistant messages, and tool
    results. Earlier messages and system messages are context.
    """
    url = url or guard_api_url()
    try:
        result = _screen(messages, api_key, project_id, url, tools, timeout)
    except ScanError as exc:
        remember(SERVICE, (api_key, project_id, url), Contact(
            False, exc.message, exc.details["status"], exc.exchange.ms if exc.exchange else None))
        raise
    remember(SERVICE, (api_key, project_id, url), Contact(
        True, "AI Guardrails answered.", ms=result.exchange.ms,
        details={"mode": result.mode, "detectors": [d.type for d in result.detectors]}))
    return result


def _screen(messages, api_key, project_id, url, tools, timeout):
    key = outbound.ApiKey("LAKERA_API_KEY", api_key, "Authorization", "Bearer ")
    body = guard_payload(messages, project_id, tools)
    try:
        exchange = outbound.send("POST", url, body=body, key=key, timeout=timeout)
    except outbound.OutboundError as exc:
        logging.error("AI Guardrails request failed: %s", exc.message)
        raise ScanError("AI Guardrails could not be reached (%s)" % exc.message,
                        error=exc.message, exchange=exc.exchange) from exc
    try:
        return _read_answer(exchange)
    except ScanError as exc:
        logging.error(
            "AI Guardrails scan failed status=%s request_id=%s: %s",
            exchange.status, exc.details["request_id"], exc.message)
        raise


def _read_answer(exchange):
    answer = exchange.response
    request_id = _request_id(answer)
    if exchange.status != 200:
        reason = outbound.error_text(exchange) or None
        raise ScanError(
            "AI Guardrails returned HTTP %s%s" % (exchange.status, ": " + reason if reason else ""),
            exchange.status, reason, request_id, exchange)
    if not isinstance(answer, (dict, list)):
        raise ScanError("AI Guardrails returned a non-JSON response",
                        exchange.status, None, request_id, exchange)
    if not isinstance(answer, dict) or not isinstance(answer.get("flagged"), bool):
        # Without a verdict nobody knows whether the text is safe: a failed scan.
        raise ScanError(
            'AI Guardrails answered without a usable "flagged" field. '
            "Check the AI Guardrails API address.",
            exchange.status, 'no usable "flagged" field', request_id, exchange)
    tools = answer.get("tools") if isinstance(answer.get("tools"), dict) else {}
    return ScanResult(
        flagged=answer["flagged"] or tools.get("flagged") is True,
        mode=answer["action"] if answer.get("action") in ("enforce", "detect") else None,
        detectors=_detections(answer.get("breakdown")) + _detections(tools.get("breakdown")),
        matches=_matches(answer.get("payload")),
        request_id=request_id,
        raw=answer,
        exchange=exchange,
    )


def _request_id(answer):
    if not isinstance(answer, dict):
        return None
    metadata = answer.get("metadata") if isinstance(answer.get("metadata"), dict) else {}
    found = metadata.get("request_uuid") or answer.get("request_id")
    return clean_log_text(found, 100) if found else None


def _typed(item, name, kind):
    """A field of an answer when it has the documented type, else None."""
    value = item.get(name)
    return value if isinstance(value, kind) and not isinstance(value, bool) else None


def _detections(breakdown):
    """Entries that name no detector are left out; they stay in the raw answer."""
    return [
        Detection(
            type=item["detector_type"],
            detected=item.get("detected") is True,
            level=_typed(item, "result", str),
            message_id=_typed(item, "message_id", int),
            tool_id=_typed(item, "tool_id", int),
            label=_typed(item, "label", str),
            detector_id=_typed(item, "detector_id", str),
            policy_id=_typed(item, "policy_id", str),
        )
        for item in (breakdown if isinstance(breakdown, list) else [])
        if isinstance(item, dict) and item.get("detector_type") and _typed(item, "detector_type", str)
    ]


def _matches(payload):
    return [
        Match(
            type=item["detector_type"],
            start=item["start"],
            end=item["end"],
            text=_typed(item, "text", str),
            message_id=_typed(item, "message_id", int),
        )
        for item in (payload if isinstance(payload, list) else [])
        if isinstance(item, dict)
        and _typed(item, "detector_type", str)
        and _typed(item, "start", int) is not None
        and _typed(item, "end", int) is not None
    ]


def detected_types(result):
    """Full names of the detectors that fired in a stored Guard answer."""
    if not isinstance(result, dict):
        return []
    return [detection.type for detection in _detections(result.get("breakdown")) if detection.detected]


def short_names(types):
    """Detector names without their group ("email" for "pii/email"), once each."""
    return list(dict.fromkeys(name.split("/")[-1] for name in types))


def attack_vector_names(*results):
    """Short names of every detector that fired in these stored Guard answers."""
    return short_names([name for result in results for name in detected_types(result)])
