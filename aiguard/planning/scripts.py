"""Gateway scripts that set confp parameters (content moderation)."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, Optional

from ..errors import AiguardError
from .common import _call_and_wait
from .model import PlanStep

_CONFP_SET_RE = re.compile(r"confp_cli set -p (\S+) -v (\S+)")


def _read_first_payload(payload: dict) -> Optional[dict]:
    """For a script made of ``confp_cli set`` commands: the payload of a script that only
    prints the present values, one ``aiguard <parameter>=<value>`` line each. Else None."""
    params = [p for p, _value in _CONFP_SET_RE.findall(str(payload.get("script") or ""))]
    if not params:
        return None
    lines = ["echo \"aiguard %s=$(confp_cli get -p %s 2>/dev/null | tr -d '[:space:]')\"" % (p, p)
             for p in params]
    return dict(payload, **{"script-name": "AI Guard Demo Kit: read the present setting",
                            "script": "; ".join(lines)})


def _parse_settings(payload: dict, texts: Iterable[str]) -> Dict[str, str]:
    """``{parameter: "true" | "false"}`` from the output of :func:`_read_first_payload`.
    Empty unless every parameter was read and all cluster members agree."""
    out: Dict[str, str] = {}
    text = "\n".join(str(t) for t in texts)
    for param, _value in _CONFP_SET_RE.findall(str(payload.get("script") or "")):
        seen = set()
        for reply in re.findall(r"aiguard %s=([^\r\n]*)" % re.escape(param), text):
            m = re.search(r"(true|false)\W*$", reply.strip(), re.I)
            seen.add(m.group(1).lower() if m else None)
        if len(seen) != 1 or None in seen:
            return {}
        out[param] = seen.pop()
    return out


def _script_values(step: PlanStep) -> Dict[str, str]:
    """What the script sets: ``{parameter: value}``."""
    return dict(_CONFP_SET_RE.findall(str(step.payload.get("script") or "")))


def _with_settings(text: str, values: Dict[str, str]) -> str:
    return _CONFP_SET_RE.sub(lambda m: "confp_cli set -p %s -v %s" % (
        m.group(1), values.get(m.group(1), m.group(2))), text)


def _switches_text(values: Dict[str, str]) -> str:
    """"off", or "ipv4 on, ipv6 off" when the two differ."""
    words = {param: "on" if value == "true" else "off" for param, value in values.items()}
    if len(set(words.values())) == 1:
        return next(iter(words.values()))
    return ", ".join("%s %s" % (p.split(".")[1] if p.count(".") > 1 else p, w)
                     for p, w in sorted(words.items()))


def _read_settings(client: Any, step: PlanStep, log: Any) -> Dict[str, str]:
    """The present values of what the script ``step`` sets, or {} when they cannot be read."""
    if not step.read_first:
        return {}
    try:
        _resp, task = _call_and_wait(client, str(step.command), step.read_first,
                                     what="reading the present setting")
    except AiguardError as exc:
        log.info("plan", "could not read the present setting of step %s" % step.id, error=exc.what)
        return {}
    values = _parse_settings(step.payload, (task or {}).get("messages") or [])
    log.info("plan", "present setting of step %s" % step.id, values=values or "not readable")
    return values


def _set_script_undo(entry: dict, before: Dict[str, str], setting: str) -> None:
    """Make a script's undo entry write back ``before``. When that is not known ({}), the
    values in the template stay. ``setting``: what the script sets, for the text."""
    payload = entry["rollback"]["payload"]
    payload["script"] = _with_settings(str(payload.get("script") or ""), before)
    entry["manual_steps"] = [_with_settings(m, before) for m in entry["manual_steps"]]
    entry["describe"] = "Set %s to %s" % (
        setting or "the gateway setting",
        _switches_text(dict(_CONFP_SET_RE.findall(payload["script"]))))
    entry["before"] = before or None
