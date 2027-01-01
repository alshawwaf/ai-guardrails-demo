"""Questions to the user, and secrets from a prompt or an environment variable."""

from __future__ import annotations

import os
import re
from typing import Any, Callable, Optional, Sequence

from .. import redact as _redact
from ..errors import AiguardError
from .helpers import _match_choice
from .output import LABEL_W

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")


class _Prompts(object):
    """Part of ``_Run``: questions and secrets."""

    def _prompt(self, label: str, hint: str = "") -> str:
        return "  %s %s%s" % (self.st("?", "blue"), label.ljust(LABEL_W),
                              (hint + " ") if hint else "")

    def _given(self, label: str, value: Any) -> None:
        self.p("  %s %s%s" % (self.st("?", "blue"), label.ljust(LABEL_W), self.bold(str(value))))

    def ask_text(self, label: str, *, default: Optional[str] = None, given: Any = None,
                 validate: Optional[Callable[[str], Optional[str]]] = None,
                 hint: str = "") -> str:
        if given is not None and str(given) != "":
            self._given(label, given)
            return str(given)
        shown = (hint + "  " if hint else "") + ("[%s]" % default if default else "")
        prompt = self._prompt(label, shown.strip())
        for _ in range(5):
            try:
                answer = self.c.input(prompt).strip()
            except EOFError:
                if default is not None:
                    self.p()
                    return default
                raise
            if not answer and default is not None:
                answer = default
            if not answer:
                self.p("    %s An answer is needed." % self.st(self.c.g("warn"), "amber"))
                continue
            problem = validate(answer) if validate else None
            if problem:
                self.p("    %s %s" % (self.st(self.c.g("warn"), "amber"), problem))
                continue
            return answer
        raise AiguardError("No valid answer for '%s'" % label, code="cli.no_answer",
                           fix=["Run the command again and answer the question, or pass the "
                                "matching option"], state="Nothing was changed.")

    def ask_choice(self, label: str, options: Sequence[str], *, default: str,
                   given: Any = None) -> str:
        if given is not None and str(given) != "":
            self._given(label, given)
            return _match_choice(str(given), options) or str(given)
        pick = self.c.g("pick")
        hint = "   ".join(("%s %s" % (pick, o)) if o == default else o for o in options)
        prompt = self._prompt(label, hint)
        for _ in range(5):
            try:
                answer = self.c.input(prompt).strip()
            except EOFError:
                self.p()
                return default
            if not answer:
                return default
            hit = _match_choice(answer, options)
            if hit:
                return hit
            self.p("    %s Answer one of: %s (or its number)"
                   % (self.st(self.c.g("warn"), "amber"), ", ".join(options)))
        raise AiguardError("No valid answer for '%s'" % label, code="cli.no_answer",
                           fix=["Answer one of: %s" % ", ".join(options)],
                           state="Nothing was changed.")

    def ask_yes_no(self, label: str, *, default: bool = False, given: Optional[bool] = None) -> bool:
        if given is not None:
            self._given(label, "yes" if given else "no")
            return bool(given)
        text = label.ljust(LABEL_W) if len(label) < LABEL_W else label + " "
        prompt = "  %s %s%s " % (self.st("?", "blue"), text, self.dim("(Y/n)" if default else "(y/N)"))
        for _ in range(5):
            try:
                answer = self.c.input(prompt).strip().lower()
            except EOFError:
                self.p()
                return default
            if not answer:
                return default
            if answer in ("y", "yes"):
                return True
            if answer in ("n", "no"):
                return False
            self.p("    %s Answer y or n." % self.st(self.c.g("warn"), "amber"))
        return default

    def ask_secret(self, label: str, *, allow_empty: bool = False, note: str = "",
                   keep_tail: bool = True) -> str:
        """A hidden answer; registered for redaction at once. Shown only masked
        (``keep_tail=False`` for passwords: ``****`` without the last characters)."""
        hint = self.dim(note or "input hidden, kept in memory, never written")
        prompt = "  %s %s%s " % (self.st("?", "blue"), label.ljust(LABEL_W), hint)
        for _ in range(3):
            value = (self.c.secret(prompt) or "").strip()
            if value:
                _redact.register_secret(value, keep_tail=keep_tail)
                self.p("    %s  %s" % (self.dim(self.c.g("dots")), self.dim(
                    "the log shows it as %s" % _redact.mask_secret(value, keep_tail=keep_tail))))
                return value
            if allow_empty:
                return ""
            self.p("    %s Nothing was entered." % self.st(self.c.g("warn"), "amber"))
        raise AiguardError("No %s was entered" % label, code="cli.no_secret",
                           fix=["Run the command again and paste it when asked (input is hidden)",
                                "Or put it in an environment variable and pass its name with the "
                                "matching *-env option"],
                           state="Nothing was changed.")

    def env_secret(self, flag: str, name: str, what: str, *, keep_tail: bool = True) -> str:
        """The secret in environment variable ``name`` (named by ``flag``)."""
        if not _ENV_NAME_RE.match(str(name or "")):
            _redact.register_secret(str(name or ""))
            raise AiguardError(
                "%s needs the name of an environment variable" % flag, code="cli.bad_env_name",
                why="It takes a variable name such as AIGUARD_KEY, not the secret itself: secrets "
                    "are never taken from the command line.",
                fix=["Put the value in an environment variable (macOS/Linux: export AIGUARD_KEY=...; "
                     "PowerShell: $env:AIGUARD_KEY = \"...\"), then pass %s AIGUARD_KEY" % flag,
                     "Or leave %s out and type the value when asked (input hidden)" % flag],
                state="Nothing was changed.")
        value = os.environ.get(name, "").strip()
        if not value:
            raise AiguardError(
                "Environment variable %s is not set" % name, code="cli.env_missing",
                why="%s %s reads %s from that variable, and it is empty." % (flag, name, what),
                fix=["Set %s first (macOS/Linux: export %s=...; PowerShell: $env:%s = \"...\")"
                     % (name, name, name),
                     "Or leave %s out and type the value when asked (input hidden)" % flag],
                state="Nothing was changed.")
        _redact.register_secret(value, keep_tail=keep_tail)
        return value

    def pause(self, text: str) -> None:
        if not self.arg("guided") or self.arg("no_pause"):
            return
        try:
            self.c.input("    %s " % self.dim("%s %s" % (self.c.g("arrow"), text)))
        except EOFError:
            self.p()
            self.args.no_pause = True
