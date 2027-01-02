"""Web console wording for engine text.

The engine serves the command line and the web console. A fix step that differs between the
two is an :class:`aiguard.steps.Step`: it carries the console's words and the button that
does it. Every JSON response of the console passes through :func:`webify`:

* ``fix`` lists show the console's words of each step (:func:`web_fix`);
* every five-field error dict gets ``actions``: machine-readable buttons the page renders
  (:func:`web_actions`), from the engine's ``details.action`` and the actions of its steps;
* the other user-facing texts (``why``, ``state``, ``message``, ``detail``, ``warnings``,
  ...) are sentences the engine puts together while it works. They are not steps, so a few
  rules reword what differs in them (:func:`web_text`).

``server_said``, prompts, payloads and log records are never rewritten.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Pattern, Sequence, Tuple, Union

from aiguard.steps import Step, web_form

__all__ = ["web_text", "web_fix", "web_actions", "webify", "person_text", "action_id", "check_action",
           "TEXT_KEYS"]

# Keys whose string (or list of strings) values are rewritten wherever they appear.
TEXT_KEYS = frozenset({
    "why", "fix", "state", "message", "detail", "diagnosis", "reasons", "warnings", "note",
    "after", "manual_steps", "what", "describe",
})
_ROLLBACK_ID = r"[0-9a-fA-F]{4,32}"   # state.add_rollback ids: 6 hex characters

Replacement = Union[str, Callable[["re.Match[str]"], str]]

# tests/test_gateway_web.py checks every sentence of the engine against these rules. A new
# command or option in a fix step belongs in its Step, not here.
_RULE_SOURCE: Sequence[Tuple[str, Replacement]] = (
    # "Undo: aiguard rollback 1a2b3c" at the end of what was changed
    (r"\b([Rr])un aiguard rollback (%s)\b again" % _ROLLBACK_ID,
     lambda m: '%sress "Roll back %s" on Approve and install again'
     % ("P" if m.group(1) == "R" else "p", m.group(2))),
    (r"aiguard rollback (%s)\b" % _ROLLBACK_ID,
     r'the "Roll back \1" button on Approve and install'),
    # why a CA file was refused
    (r"--ca-file must point to a PEM file with the certificate\(s\) to trust\.",
     "The CA must be a PEM file with the certificate(s) to trust."),
    (r"--ca-file takes one PEM file, not a directory\.", "The CA must be one PEM file."),
    (r"even with --ca-file", "even with the right CA"),
    # where the demo traffic starts: the browser's computer is another one
    (r"\b([Tt])his computer\b", r"\1his server"),
    # the program name (a quoted one is an object's or a user's name)
    (r"(?<![\w./\\~'\"-])aiguard(?![\w/\\'\"-])(?!\.\w)", "AI Guard"),
)
_RULES: List[Tuple[Pattern[str], Replacement]] = [(re.compile(p), r) for p, r in _RULE_SOURCE]


def web_text(text: Any) -> Any:
    """A sentence of the engine in the web console's words (non-strings unchanged)."""
    if not isinstance(text, str) or not text:
        return text
    out = web_form(text)
    for pattern, repl in _RULES:
        out = pattern.sub(repl, out)
    return out


def web_fix(items: Any) -> Any:
    """A fix list for the web. Steps are shown as the engine worded them, without those that
    only make sense on the command line; a plain string goes through :func:`web_text`."""
    if not isinstance(items, list):
        return web_text(items)
    return [x.web if isinstance(x, Step) else web_text(x) for x in items if web_form(x) != ""]


def person_text(who: Dict[str, Any]) -> str:
    """Who works in this console, for someone else who meets their change. ``approver`` is the
    name typed on the approval page."""
    name = who.get("approver")
    return "%s in the web console" % name if name else "the web console"


# --------------------------------------------------------------------------- actions

_ACTION_ALIASES = {
    "rollback": "rollback", "roll-back": "rollback", "undo": "rollback",
    "https-inspection": "https_fix", "fix-https-inspection": "https_fix", "fix-https": "https_fix",
    "https-fix": "https_fix", "enable-https-inspection": "https_fix", "https-rule": "https_rule",
    "add-https-rule": "https_rule",
    "trust-ca": "outbound_ca", "outbound-ca": "outbound_ca", "export-outbound-ca": "outbound_ca",
    "fetch-outbound-ca": "outbound_ca", "outbound-ca-from-management": "outbound_ca",
    "discard": "discard", "discard-session": "discard",
    "moderation": "configure", "setup-moderation": "configure", "enable-moderation": "configure",
    "configure": "configure", "plan": "configure", "rebuild-plan": "configure",
    "connect": "connect", "reconnect": "connect",
}
_LABELS = {
    "https_fix": "Turn on for me",
    "https_rule": "Add the Inspect rule for me",
    "outbound_ca": "Export outbound CA",
    "discard": "Discard unpublished changes",
    "configure": "Open Configure",
    "connect": "Open Connect",
}
_RID_RE = re.compile(r"^%s$" % _ROLLBACK_ID)
_RID_IN_STATE = re.compile(r"aiguard rollback (%s)\b" % _ROLLBACK_ID)


def action_id(name: Any) -> Optional[str]:
    """The console's id for an engine action name (``"fix-https-inspection"`` ->
    ``"https_fix"``), or None when the console has no button for it."""
    if not isinstance(name, str):
        return None
    key = name.strip().lower().replace("_", "-").replace(" ", "-")
    return _ACTION_ALIASES.get(key)


def check_action(check: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The button for a preflight check: from ``CheckResult.action`` (``{"id", "label",
    "cli", "options"}``) or ``fixable``; None when the console has none."""
    if not isinstance(check, dict) or check.get("status") not in ("fail", "warn"):
        return None
    raw = check.get("action")
    name = raw.get("id") if isinstance(raw, dict) else raw
    aid = action_id(name) or action_id(check.get("fixable"))
    if aid is None or aid == "rollback":
        return None
    return _action(aid)


def _action(aid: str, rollback_id: Optional[str] = None) -> Dict[str, Any]:
    if aid == "rollback":
        return {"id": "rollback", "label": "Roll back %s" % rollback_id,
                "rollback_id": rollback_id}
    return {"id": aid, "label": _LABELS.get(aid, aid)}


def _core_actions(raw: Any, details: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    items = raw if isinstance(raw, list) else [raw]
    for item in items:
        if isinstance(item, dict):
            name = (item.get("action") or item.get("type") or item.get("kind")
                    or item.get("name") or item.get("id"))
            rid = item.get("rollback_id") or item.get("rollback-id")
            if rid is None and action_id(name) == "rollback":
                rid = item.get("id") if item.get("id") != name else None
        else:
            name, rid = item, None
        aid = action_id(name)
        if aid is None:
            continue
        if aid == "rollback":
            rid = rid or details.get("rollback_id") or details.get("rollback-id")
            if not (isinstance(rid, str) and _RID_RE.match(rid)):
                continue
            out.append(_action(aid, rid))
        else:
            out.append(_action(aid))
    return out


def web_actions(err: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Buttons for a five-field error dict (before its text is reworded):
    ``[{"id": "rollback" | "https_fix" | "https_rule" | "outbound_ca" | "discard" |
    "configure" | "connect", "label", "rollback_id"?}]``."""
    details = err.get("details") if isinstance(err.get("details"), dict) else {}
    found = _core_actions(details.get("action"), details)
    found += _core_actions(details.get("actions"), details)
    # the state is a sentence, not a step: the id is only in its text
    found += [_action("rollback", rid)
              for rid in _RID_IN_STATE.findall(str(err.get("state") or ""))]
    fix = err.get("fix") if isinstance(err.get("fix"), list) else []
    for step in fix:
        if isinstance(step, Step):
            found += _core_actions(step.action, details)
    out: List[Dict[str, Any]] = []
    for action in found:
        if action not in out:
            out.append(action)
    return out


# --------------------------------------------------------------------------- payloads


def _is_error(d: Dict[str, Any]) -> bool:
    return "what" in d and "fix" in d and ("state" in d or "why" in d)


def _is_check(d: Dict[str, Any]) -> bool:
    return "blocking" in d and "detail" in d and "status" in d and "fix" in d


def webify(obj: Any, _depth: int = 0) -> Any:
    """A copy of ``obj`` (JSON-like) with the web wording applied (see the module doc)."""
    if _depth > 40:
        return obj
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for key, value in obj.items():
            if key == "server_said":
                out[key] = value
            elif key == "fix" and isinstance(value, list):
                out[key] = web_fix(value)
            elif key in TEXT_KEYS and isinstance(value, str):
                out[key] = web_text(value)
            elif key in TEXT_KEYS and isinstance(value, list):
                out[key] = [web_text(v) if isinstance(v, str) else webify(v, _depth + 1)
                            for v in value]
            else:
                out[key] = webify(value, _depth + 1)
        if _is_error(obj) and "actions" not in obj:
            out["actions"] = web_actions(obj)
        elif _is_check(obj) and "web_action" not in obj:
            out["web_action"] = check_action(obj)
        return out
    if isinstance(obj, list):
        return [webify(v, _depth + 1) for v in obj]
    return web_form(obj)
