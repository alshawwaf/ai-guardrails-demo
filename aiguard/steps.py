"""Fix steps that read well in both front ends.

The kit has two: the command line, where a step is a command or an option, and the web
console, where the same step is a button or a field. A :class:`Step` carries both. It *is*
the command line text (a ``str``), so the CLI, the log, the report and JSON files treat it
like any other string; the web console shows :attr:`Step.web` and turns
:attr:`Step.action` into a button."""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, Optional

__all__ = ["Step", "HOST", "HTTPS_ON", "HTTPS_RULE", "OUTBOUND_CA", "rollback_action",
           "web_form", "with_fixes"]

#: Stands for the computer the kit runs on. The CLI user sits at it; a browser user does not.
HOST = "{host}"
CLI_HOST = "this computer"
WEB_HOST = "this server"

# What a front end can offer to do for the user.
HTTPS_ON = {"id": "https-inspection"}
HTTPS_RULE = {"id": "https-rule"}
OUTBOUND_CA = {"id": "outbound-ca"}


def rollback_action(rollback_id: str) -> Dict[str, Any]:
    return {"id": "rollback", "rollback_id": rollback_id,
            "cli": "aiguard rollback %s" % rollback_id}


class Step(str):
    """One fix step. ``text``: for the command line. ``web``: for the web console; the same
    text when left out, and ``""`` when the step makes no sense there. ``{host}`` in either
    is replaced by what that front end calls the computer. ``action``: ``{"id", ...}``, one
    of the actions above, when a front end can do the step for the user."""

    web: str
    action: Optional[Dict[str, Any]]

    def __new__(cls, text: str, *, web: Optional[str] = None,
                action: Optional[Dict[str, Any]] = None) -> "Step":
        step = super().__new__(cls, text.replace(HOST, CLI_HOST))
        step.web = (text if web is None else web).replace(HOST, WEB_HOST)
        step.action = dict(action) if action else None
        return step

    def mapped(self, change: Callable[[str], str]) -> "Step":
        """A copy with ``change`` applied to both texts (for redaction)."""
        return Step(change(str(self)), web=change(self.web), action=self.action)


def web_form(text: str) -> str:
    """What the web console shows for ``text``, a step or a plain string."""
    return text.web if isinstance(text, Step) else text


def with_fixes(text: str, fixes: Iterable[str]) -> Step:
    """``text`` and its fix steps in one line, for a list of warnings."""
    steps: List[str] = list(fixes)
    if not steps:
        return Step(text)
    shown = [web for web in map(web_form, steps) if web]
    return Step("%s Fix: %s" % (text, "; ".join(steps)),
                web="%s Fix: %s" % (text, "; ".join(shown)) if shown else text)
