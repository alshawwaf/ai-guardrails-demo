"""Checks for values that end up in a network call: keys, addresses and URLs.

Every function returns the cleaned value or raises :class:`ValueError`. The message completes
a sentence about the value ("has an invalid port: use 1 to 65535") and never quotes it, so a
caller can put the value's label in front: ``"The base URL %s" % exc``. Callers turn it into
their own :class:`~aiguard.errors.AiguardError` before anything is sent. Without these checks
``http.client`` and the DNS codec raise errors a user cannot read, after the connection was
already made.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Optional, Tuple
from urllib.parse import urlsplit

__all__ = ["ADDRESS_RE", "header_key", "hostname", "port_number", "host_port", "split_url",
           "https_url"]

# The characters an address field accepts (host, host:port, [IPv6]:port); host_port() checks
# the structure.
ADDRESS_RE = re.compile(r"^[A-Za-z0-9._:\-\[\]%]+$")

_NOT_IN_HOST_RE = re.compile(r"[\x00-\x20\x7f/\\?#@\[\]:<>\"'%,;]")
_BLANK_OR_CONTROL_RE = re.compile(r"[\x00-\x20\x7f]")


def header_key(value: Any) -> str:
    """An API key that can be sent in an HTTP header (printable ASCII, no spaces)."""
    key = str(value or "").strip()
    if not key:
        raise ValueError("is empty")
    if _BLANK_OR_CONTROL_RE.search(key):
        raise ValueError("contains spaces, line breaks or control characters")
    if not all(ord(ch) < 0x7F for ch in key):
        raise ValueError("contains a character that keys never have (for example a curly quote "
                         "from a word processor)")
    return key


def hostname(value: Any) -> str:
    """A DNS name or an IP address, without a port (``[...]`` around IPv6 is removed)."""
    host = str(value or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host:
        raise ValueError("has no host name")
    if ":" in host:
        try:
            ipaddress.IPv6Address(host.split("%", 1)[0])
        except ValueError:
            raise ValueError("is not a valid host name or IP address") from None
        return host
    try:
        host.encode("idna")     # the codec the socket module uses: empty or too long labels
    except UnicodeError:
        raise ValueError("is not a valid host name or IP address") from None
    if _NOT_IN_HOST_RE.search(host):
        raise ValueError("is not a valid host name or IP address")
    return host


def port_number(value: Any) -> int:
    """A TCP port from 1 to 65535 (text or number)."""
    text = str(value).strip()
    if not re.match(r"^[0-9]{1,5}$", text) or not 0 < int(text) < 65536:
        raise ValueError("has an invalid port: use 1 to 65535")
    return int(text)


def host_port(value: Any) -> Tuple[str, Optional[int]]:
    """``(host, port or None)`` from ``host``, ``host:port``, ``[v6]:port`` or a bare IPv6
    address."""
    text = str(value or "").strip()
    if text.startswith("["):
        host, bracket, rest = text.partition("]")
        if not bracket or (rest and not rest.startswith(":")):
            raise ValueError("is not a valid host name or IP address")
        host, port = host + bracket, rest[1:]
    elif text.count(":") == 1:
        host, port = text.split(":")
    else:
        host, port = text, ""
    return hostname(host), (port_number(port) if port else None)


def split_url(value: Any) -> Tuple[str, str, Optional[int], str]:
    """``(scheme, host, port or None, path)``; the path has no trailing slash."""
    text = str(value or "").strip()
    if _BLANK_OR_CONTROL_RE.search(text):
        raise ValueError("contains spaces, line breaks or control characters")
    try:
        parts = urlsplit(text)
    except ValueError:
        raise ValueError("is not a valid URL") from None
    if "@" in parts.netloc:
        raise ValueError("must not contain credentials")
    if parts.query or parts.fragment:
        raise ValueError("must not have a query string or fragment")
    host, port = host_port(parts.netloc)
    if not all(ord(ch) < 0x7F for ch in parts.path):
        raise ValueError("has a path with characters that must be percent-encoded")
    return parts.scheme.lower(), host, port, parts.path.rstrip("/")


def https_url(value: Any) -> Tuple[str, int, str]:
    """``(host, port, path)`` of an ``https://host[:port][/path]`` URL."""
    if not str(value or "").strip().lower().startswith("https://"):
        raise ValueError("must start with https://")
    _scheme, host, port, path = split_url(value)
    return host, port or 443, path
