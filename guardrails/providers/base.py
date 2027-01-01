"""What all model and scan providers share."""

from urllib.parse import urlsplit

from guardrails.textsafe import CONTROL_CHARS


def https_endpoint(value):
    """The URL without a trailing '/' when it is https:// with a host name, else ''."""
    value = (value or "").strip()
    if not value or CONTROL_CHARS.search(value):
        return ""
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        return ""
    if parts.scheme.lower() != "https" or not parts.hostname:
        return ""
    return value.rstrip("/")
