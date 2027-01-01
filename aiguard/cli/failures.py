"""The five-field error block, and how a command ends early."""

from __future__ import annotations

import traceback
from typing import List, Optional, Sequence, Tuple

from .. import redact as _redact
from ..errors import AiguardError
from .exitcodes import EXIT_ERROR, EXIT_INTERRUPTED, EXIT_OK
from .output import FIELD_W


class _NoticeError(AiguardError):
    """A five-field notice dict (``ApplyResult.notices``) for :meth:`_Run.render_error`."""

    def __init__(self, data: dict) -> None:
        super().__init__(str(data.get("what") or ""), code=data.get("code"),
                         server_said=data.get("server_said"), why=data.get("why"),
                         fix=list(data.get("fix") or []), state=data.get("state"))
        self.log_line = data.get("log_line")


class _Failures(object):
    """Part of ``_Run``: errors, interruption and cancelling."""

    def render_error(self, err: AiguardError, *, header: Optional[str] = None,
                     badge: str = "FAILED") -> None:
        """The five-field block (What failed / Server said / Why / Fix / State) + Details."""
        if getattr(err, "log_line", None) is None and self.log is not None:
            try:
                self.log.exception(err, "cli")
            except Exception:  # noqa: BLE001 - rendering must not fail
                pass
        d = err.to_dict() if hasattr(err, "to_dict") else {"what": str(err)}
        dot = self.c.g("dot")
        rows: List[Tuple[str, List[str]]] = [("What failed", self.wrap(d.get("what") or "", 18))]
        said = d.get("server_said")
        if said:
            text = str(said).strip()
            if len(text) > 600:
                text = text[:597] + "..."
            lines: List[str] = []
            for raw in [ln.strip() for ln in text.splitlines() if ln.strip()]:
                lines.extend(self.wrap(raw, 20))
            lines = lines or [""]
            lines[0] = '"' + lines[0]
            lines[-1] = lines[-1] + '"'
            rows.append(("Server said", [lines[0]] + [" " + ln for ln in lines[1:]]))
        if d.get("why"):
            rows.append(("Why", self.wrap(d["why"], 18)))
        fixes = [str(f) for f in (d.get("fix") or []) if str(f).strip()]
        if fixes:
            rows.append(("Fix", ["%d. %s" % (i, f) for i, f in enumerate(fixes, 1)]
                         if len(fixes) > 1 else fixes))
        else:
            rows.append(("Fix", ["See the log line below for the details"]))
        if d.get("state"):
            rows.append(("State", self.wrap(d["state"], 18)))
        line_no = getattr(err, "log_line", None)
        if self.log is not None:
            rows.append(("Details", ["log line %s %s %s" % (line_no, dot, self.log.path)
                                     if line_no else str(self.log.path)]))
        self.p()
        self.p("   %s  %s" % (self.st(" %s " % badge, "failed" if badge == "FAILED" else "stopped"),
                              self.bold(_redact.redact(header or d.get("what") or ""))))
        for label, lines in rows:
            for i, ln in enumerate(lines):
                self.p("  %s%s" % ((label if i == 0 else "").ljust(FIELD_W), ln))

    def stopped(self, title: str, rows: Sequence[Tuple[str, Sequence[str]]]) -> None:
        self.p()
        self.p("   %s  %s" % (self.st(" STOPPED ", "stopped"), self.bold(title)))
        for label, lines in rows:
            for i, ln in enumerate(lines):
                self.p("  %s%s" % ((label if i == 0 else "").ljust(FIELD_W), ln))

    def discard_open_session(self) -> str:
        s = self.session
        client = getattr(s, "client", None) if s is not None else None
        if client is None or not getattr(client, "logged_in", False):
            return ""
        try:
            return ("The unpublished changes of this management session were discarded."
                    if s.discard() else "")
        except Exception:  # noqa: BLE001 - best effort
            return ""

    def interrupted(self) -> int:
        self._clear_live()
        self.c.print()
        note = self.discard_open_session()
        self.c.print("  %s Interrupted (Ctrl-C).%s" % (self.st(self.c.g("warn"), "amber"),
                                                      (" " + note) if note else ""))
        if self.session is not None:
            self.c.print("    If changes were already published, undo them with: aiguard rollback")
        if self.log is not None:
            try:
                self.log.warn("cli", "interrupted by the user", stage=self.stage or None,
                              discarded=bool(note))
            except Exception:  # noqa: BLE001
                pass
        return EXIT_INTERRUPTED

    def input_ended(self) -> int:
        self._clear_live()
        self.c.print()
        note = self.discard_open_session()
        self.c.print("  %s Input ended before the command finished. Nothing more was done.%s"
                     % (self.st(self.c.g("warn"), "amber"), (" " + note) if note else ""))
        if self.log is not None:
            self.log.warn("cli", "input ended (EOF)", stage=self.stage or None)
        return EXIT_INTERRUPTED

    def internal_error(self, exc: BaseException) -> int:
        if self.log is not None:
            try:
                self.log.debug("cli", "unexpected error", traceback=_redact.redact(
                    "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))))
            except Exception:  # noqa: BLE001
                pass
        self.discard_open_session()
        err = AiguardError(
            "Unexpected error in aiguard %s" % getattr(self.args, "command", ""),
            code="aiguard.internal",
            why="%s: %s" % (type(exc).__name__, _redact.redact(str(exc))[:300]),
            fix=["Send the log file %s to the demo owner" % (self.log.path if self.log else
                                                             "(no log was started)")],
            state="The command stopped. Unpublished changes were discarded; see the log for what "
                  "was done before the error.")
        self.render_error(err, header=self.stage or None)
        return EXIT_ERROR

    def cancelled(self) -> int:
        self.p()
        self.p("  Cancelled. Nothing was changed.")
        if self.log is not None:
            self.log.info("cli", "cancelled by the user", stage=self.stage or None)
        return EXIT_OK
