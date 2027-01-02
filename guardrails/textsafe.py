"""Make text safe to log, to show or to save: no credentials, no line breaks, no broken characters."""

import hashlib
import json
import re

# Real requests and answers need a few levels. Python itself fails at about a thousand.
JSON_DEPTH_MAX = 100
_LONE_SURROGATES = re.compile("[\ud800-\udfff]")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_REDACT_PATTERNS = [
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{6,}"), r"\1****"),
    (
        re.compile(
            r"(?i)((?:authorization|x-api-key|api[-_]?key|ocp-apim-subscription-key|"
            r"access[-_]?token|token|secret|password|passwd)[\"']?\s*[:=]\s*[\"']?)"
            r"[^\"'\s,&}]{4,}"
        ),
        r"\1****",
    ),
    (re.compile(r"(?i)([?&](?:key|api[-_]?key|token|sig|code)=)[^&\s\"']+"), r"\1****"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{8,}"), "sk-ant-****"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}"), "sk-****"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AKIA****"),
    (re.compile(r"\b(?:lk|ghp|xoxb|xoxp)[-_][A-Za-z0-9_-]{8,}"), "****"),
    (re.compile(r"\b[0-9a-fA-F]{40,}\b"), "****"),
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.S,
        ),
        "[private key]",
    ),
]


class NestedTooDeeply(ValueError):
    """JSON with more than JSON_DEPTH_MAX levels."""


def read_json(text):
    """json.loads() for text from outside, with every text in it fit to be saved.

    Half of a cut emoji (a lone surrogate) becomes a replacement mark: no database and no
    other server can take it. Raises ValueError, NestedTooDeeply for too many levels.
    """
    try:
        value = json.loads(text)
    except RecursionError:
        raise NestedTooDeeply("The JSON is nested too deeply") from None
    return _well_formed(value, JSON_DEPTH_MAX)


def _well_formed(value, levels):
    if isinstance(value, str):
        return _LONE_SURROGATES.sub("\ufffd", value)
    if not isinstance(value, (dict, list)):
        return value
    if not levels:
        raise NestedTooDeeply("The JSON is nested too deeply")
    if isinstance(value, list):
        return [_well_formed(item, levels - 1) for item in value]
    return {_well_formed(name, 0): _well_formed(item, levels - 1) for name, item in value.items()}


def clean_log_text(text, limit=300):
    """Redact credentials, drop tabs/newlines, truncate. For log lines and error text."""
    if text is None:
        return ""
    text = str(text)
    for pattern, replacement in _REDACT_PATTERNS:
        text = pattern.sub(replacement, text)
    text = re.sub(r"[\t\r\n\x00-\x08\x0b\x0c\x0e-\x1f]+", " ", text)
    if len(text) > limit:
        text = text[: max(0, limit - 3)] + "..."
    return text


def prompt_fingerprint(prompt):
    """Describe a prompt in a log line without any of its text: length and a short hash.

    The hash tells whether two lines are about the same prompt.
    """
    prompt = prompt if isinstance(prompt, str) else str(prompt or "")
    digest = hashlib.sha256(prompt.encode("utf-8", "replace")).hexdigest()[:12]
    return "len=%d sha256=%s" % (len(prompt), digest)
