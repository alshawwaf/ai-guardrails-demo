"""Make text safe to log or to show: no credentials, no line breaks, bounded length."""

import hashlib
import re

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
    """Log-safe description of a prompt: length, short hash, redacted first 60 chars."""
    prompt = prompt if isinstance(prompt, str) else str(prompt or "")
    digest = hashlib.sha256(prompt.encode("utf-8", "replace")).hexdigest()[:12]
    head = clean_log_text(prompt[:60], 80)
    return 'len=%d sha256=%s head="%s"' % (len(prompt), digest, head.replace('"', "'"))
