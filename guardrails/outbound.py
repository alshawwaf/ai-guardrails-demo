"""Every request this app sends to another server goes through send().

The rules: a key only travels over https, no redirect is followed, every request has
a connect and a read timeout, the answer has a size limit, and the address of a cloud
metadata service is never called. Errors and recorded requests never hold the key.
"""

import ipaddress
import json
import shlex
import socket
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import requests
from urllib3.exceptions import HTTPError, ReadTimeoutError

from guardrails.textsafe import CONTROL_CHARS, clean_log_text, read_json

CONNECT_TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
# Metadata and platform services of cloud providers that are not link-local addresses.
_METADATA_ADDRESSES = frozenset(
    ipaddress.ip_address(text) for text in ("fd00:ec2::254", "100.100.100.200", "168.63.129.16")
)
# IPv6 networks whose last 32 bits are an IPv4 address: NAT64, and the old "compatible" form.
_IPV4_IN_IPV6 = tuple(ipaddress.ip_network(text) for text in ("64:ff9b::/96", "::/96"))


@dataclass(frozen=True)
class ApiKey:
    """A key sent in one header. ``name`` stands in for it wherever the request is shown."""

    name: str
    value: str
    header: str
    prefix: str = ""


@dataclass
class Exchange:
    """One request and its answer, as they may be shown: without the key."""

    method: str
    url: str
    headers: dict
    body: Any = None
    status: int | None = None
    response: Any = None
    ms: int = 0

    def request_view(self):
        return {
            "method": self.method,
            "url": self.url,
            "headers": self.headers,
            "body": self.body,
        }

    def response_view(self):
        """None when no answer arrived."""
        if self.status is None:
            return None
        return {"status": self.status, "body": self.response}


class OutboundError(Exception):
    """No usable answer.

    ``code`` is refused_address, timed_out, unreachable, redirected or too_large.
    """

    def __init__(self, code, message, exchange=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exchange = exchange


def url_problem(url, has_key):
    """Why this address may not be called, or None. Looks at the text only."""
    if not isinstance(url, str) or not url.strip() or CONTROL_CHARS.search(url):
        return "the address is empty or has control characters"
    try:
        parts = urlsplit(url)
        host = parts.hostname
        _ = parts.port
    except ValueError:
        return "the address is not a valid URL"
    if parts.scheme not in ("http", "https") or not host:
        return "the address must start with http:// or https://"
    if parts.username is not None or parts.password is not None:
        return "the address must not contain a user name or password"
    if parts.fragment:
        return "the address must not contain a # part"
    if has_key and parts.scheme != "https" and not _is_loopback(host):
        return "an API key is only sent to an https:// address"
    literal = _as_address(host)
    if literal is not None and _is_forbidden(literal):
        return "this address is reserved for the cloud platform"
    return None


def base_url_problem(url, has_key):
    """Like url_problem(), for an address that gets a path added to it.

    Behind a "?" or "#" the added path would not count, and the address could name any
    page of the server.
    """
    if any(mark in str(url or "") for mark in "?#"):
        return "the address must not contain a ? or # part"
    return url_problem(url, has_key)


def _as_address(host):
    try:
        address = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def _is_loopback(host):
    """A key sent to this computer does not cross a network, so http is accepted there."""
    address = _as_address(host)
    return host == "localhost" if address is None else address.is_loopback


def _ipv4_inside(address):
    """The IPv4 address that an IPv6 address leads to, or the address itself."""
    if address.version == 4:
        return address
    if any(address in network for network in _IPV4_IN_IPV6):
        return ipaddress.ip_address(int(address) & 0xFFFFFFFF)
    return address.sixtofour or address


def _is_forbidden(address):
    address = _ipv4_inside(address)
    return address.is_link_local or address.is_multicast or address in _METADATA_ADDRESSES


def _resolves_to_forbidden(host):
    """True when a host name leads to a metadata service. Unknown names fail later."""
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return False
    addresses = (_as_address(item[4][0]) for item in found)
    return any(address is not None and _is_forbidden(address) for address in addresses)


def send(method, url, *, body=None, key=None, headers=None, timeout=30,
         max_bytes=MAX_RESPONSE_BYTES):
    """Send one JSON request. Returns the Exchange, whatever its HTTP status.

    Raises OutboundError when there is no answer to read.
    """
    headers = {"Accept": "application/json", **(headers or {})}
    shown = dict(headers)
    if key:
        headers[key.header] = key.prefix + key.value
        shown[key.header] = "%s$%s" % (key.prefix, key.name)
    if body is not None:
        shown["Content-Type"] = headers["Content-Type"] = "application/json"
    exchange = Exchange(method, url, shown, body)

    problem = url_problem(url, has_key=key is not None)
    # Without a key the address is free text from the Settings page, so the name is
    # looked up too. TLS already ties the address of a keyed service to its name.
    if problem is None and key is None and _resolves_to_forbidden(urlsplit(url).hostname):
        problem = "this address is reserved for the cloud platform"
    if problem:
        raise OutboundError("refused_address", "The request was not sent: %s." % problem, exchange)

    call = {"GET": requests.get, "POST": requests.post}[method]
    # Not time.monotonic(): on Windows it moves in steps of 15 ms, so a fast scan took "0 ms".
    started = time.perf_counter()
    try:
        response = call(
            url,
            headers=headers,
            json=body,
            timeout=(min(CONNECT_TIMEOUT_SECONDS, timeout), timeout),
            allow_redirects=False,
            stream=True,
        )
        try:
            _read_answer(exchange, response, key, started + timeout, max_bytes)
        finally:
            response.close()
    except (requests.exceptions.Timeout, ReadTimeoutError) as exc:
        raise OutboundError(
            "timed_out", "no answer within %s seconds (%s)" % (timeout, type(exc).__name__), exchange
        ) from exc
    except (requests.exceptions.RequestException, HTTPError, ValueError) as exc:
        text = "%s: %s" % (type(exc).__name__, _without_key(str(exc), key))
        raise OutboundError("unreachable", clean_log_text(text), exchange) from exc
    finally:
        exchange.ms = round((time.perf_counter() - started) * 1000)
    return exchange


def _read_answer(exchange, response, key, deadline, max_bytes):
    if 300 <= response.status_code < 400:
        exchange.status = response.status_code
        raise OutboundError(
            "redirected",
            "the server answered with a redirect (HTTP %d), which is not followed"
            % response.status_code,
            exchange,
        )
    chunks, size = [], 0
    # read1() returns what has arrived. iter_content() waits for a full part, and a server
    # that sends a byte now and then would never reach the check of the deadline.
    while chunk := response.raw.read1(64 * 1024, decode_content=True):
        size += len(chunk)
        if size > max_bytes:
            raise OutboundError("too_large", "the answer is larger than %d MB"
                                % (max_bytes // (1024 * 1024)), exchange)
        if time.perf_counter() > deadline:
            # The read timeout only limits the pause between two parts.
            raise requests.exceptions.ReadTimeout("the answer arrived too slowly")
        chunks.append(chunk)
    text = _without_key(b"".join(chunks).decode("utf-8", "replace"), key)
    exchange.status = response.status_code
    try:
        exchange.response = read_json(text)
    except ValueError:
        exchange.response = text


def _without_key(text, key):
    return text.replace(key.value, "****") if key and key.value else text


def error_text(exchange):
    """The reason in an error answer, for people. '' when it is not in a known JSON field.

    Text that is not JSON is never quoted: it may come from any page on the network.
    """
    answer = exchange.response
    if not isinstance(answer, dict):
        return ""
    reason = answer.get("error") or answer.get("message")
    if isinstance(reason, dict):
        reason = reason.get("message") or reason.get("code")
    return clean_log_text(reason) if isinstance(reason, str) else ""


def log_reason(exchange, message):
    """Why a call failed, for the log. The words of a server that answered are left out,
    because they may quote the prompt. The saved run has them."""
    answered = exchange is not None and exchange.status is not None
    return "HTTP %d" % exchange.status if answered else message


def as_curl(request):
    """The request of request_view() as a command for a Unix shell.

    The key is the shell variable that stands in the recorded header.
    """
    lines = ["curl -X %s %s" % (request["method"], shlex.quote(request["url"]))]
    for name, value in request["headers"].items():
        quoted = '"%s: %s"' % (name, value) if "$" in value else shlex.quote("%s: %s" % (name, value))
        lines.append("  -H " + quoted)
    if request["body"] is not None:
        body = json.dumps(request["body"], ensure_ascii=False)
        lines.append("  --data-raw " + shlex.quote(body))
    return " \\\n".join(lines)
