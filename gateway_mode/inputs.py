"""Checked fields of a request body."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Optional, Sequence

from flask import g

from . import store as _store
from .errors import BadInput

ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_CTRL_MULTILINE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def request_body() -> Dict[str, Any]:
    return getattr(g, "gw_body", None) or {}


def ip_field(data: Dict[str, Any], name: str, *, label: str) -> Optional[str]:
    value = text_field(data, name, label=label, max_len=45)
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise BadInput("%s must be an IP address such as 192.0.2.20" % label, field=name) from None


def text_field(data: Dict[str, Any], name: str, *, label: str, required: bool = False,
               max_len: int = 200, default: Optional[str] = None,
               pattern: Optional["re.Pattern[str]"] = None, multiline: bool = False
               ) -> Optional[str]:
    value = data.get(name)
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise BadInput("%s is required" % label, field=name)
        return default
    if not isinstance(value, str):
        raise BadInput("%s must be text" % label, field=name)
    value = value if multiline else value.strip()
    if len(value) > max_len:
        raise BadInput("%s is too long (at most %d characters)" % (label, max_len), field=name)
    bad = _CTRL_MULTILINE_RE if multiline else CTRL_RE
    if bad.search(value):
        raise BadInput("%s contains control characters" % label, field=name)
    if pattern is not None and not pattern.match(value):
        raise BadInput("%s is not valid" % label, field=name)
    return value


def secret_field(data: Dict[str, Any], name: str, *, label: str, required: bool = True,
                 max_len: int = 1024) -> Optional[str]:
    """A secret field. Error messages never contain the value."""
    value = data.get(name)
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise BadInput("%s is required" % label, field=name)
        return None
    if not isinstance(value, str):
        raise BadInput("%s must be text" % label, field=name)
    value = value.strip()
    if len(value) > max_len:
        raise BadInput("%s is too long" % label, field=name)
    if CTRL_RE.search(value):
        raise BadInput("%s contains line breaks or control characters" % label, field=name,
                       fix=["Copy it again without spaces or line breaks"])
    return value


def choice_field(data: Dict[str, Any], name: str, choices: Sequence[str], *, label: str,
                 default: str) -> str:
    value = data.get(name)
    if value is None or value == "":
        return default
    if not isinstance(value, str):
        raise BadInput("%s must be one of: %s" % (label, ", ".join(choices)), field=name)
    for c in choices:
        if value.strip().lower() == c.lower():
            return c
    raise BadInput("%s must be one of: %s" % (label, ", ".join(choices)), field=name)


def bool_field(data: Dict[str, Any], name: str, *, default: bool = False) -> bool:
    value = data.get(name, default)
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    raise BadInput("%s must be true or false" % name, field=name)


def int_field(data: Dict[str, Any], name: str, *, label: str, default: int, lo: int,
              hi: int) -> int:
    value = data.get(name, default)
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise BadInput("%s must be a number" % label, field=name)
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise BadInput("%s must be a number" % label, field=name) from None
    if not lo <= number <= hi:
        raise BadInput("%s must be between %d and %d" % (label, lo, hi), field=name)
    return number


def pem_field(data: Dict[str, Any], name: str = "ca_pem") -> Optional[str]:
    value = data.get(name)
    if value is None or value == "":
        return None
    try:
        return _store.normalize_ca_pem(value)
    except _store.CaPemError as exc:
        raise BadInput(str(exc), field=name,
                       fix=["Export the certificate as PEM (Base-64) and paste it, or pick the "
                            ".pem / .crt file again"]) from None
