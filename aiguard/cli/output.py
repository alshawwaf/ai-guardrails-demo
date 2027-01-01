"""How a command prints: lines, sections, notes and the live bar."""

from __future__ import annotations

import textwrap
from typing import List, Optional

from .. import __version__

LABEL_W = 30          # width of the "? Label" / "OK Label" column
FIELD_W = 14          # width of the "What failed" column of an error block


class _Output(object):
    """Part of ``_Run``: printing."""

    def p(self, text: str = "") -> None:
        self._clear_live()
        self.c.print(text)

    def st(self, text: str, *names: str) -> str:
        return self.c.style(text, *names)

    def dim(self, text: str) -> str:
        return self.c.style(text, "dim")

    def bold(self, text: str) -> str:
        return self.c.style(text, "white")

    def live(self, text: str) -> None:
        """A transient progress line (terminals only)."""
        if not self.c.live:
            return
        self.c.write("\r" + text[: self.c.width - 1].ljust(self.c.width - 1))
        self._live_open = True

    def _clear_live(self) -> None:
        if self._live_open:
            self.c.write("\r" + " " * (self.c.width - 1) + "\r")
            self._live_open = False

    def wrap(self, text: str, indent: int = 18) -> List[str]:
        width = max(40, self.c.width - indent)
        out: List[str] = []
        for para in str(text or "").splitlines() or [""]:
            out.extend(textwrap.wrap(para, width=width) or [""])
        return out

    def bar(self, pct: Optional[float], cells: int = 20) -> str:
        pct = max(0.0, min(100.0, float(pct or 0)))
        full = int(round(cells * pct / 100.0))
        return self.st(self.c.g("full") * full, "green") + self.dim(self.c.g("empty") * (cells - full))

    def banner(self) -> None:
        bar = self.st(self.c.g("bar"), "magenta")
        dot = self.c.g("dot")
        self.p()
        self.p("  %s%s %s" % (bar, self.bold("AI Guard Demo Kit"),
                              self.dim("v%s  %s  Check Point AI Agent Security" % (__version__, dot))))
        if self.log is not None:
            self.p("  %s%s" % (bar, self.dim("log  %s %s" % (self.c.g("to"), self.log.path))))

    def section(self, n: Optional[int], total: int, title: str, extra: str = "") -> None:
        self.p()
        head = ("%s " % self.st("[%d/%d]" % (n, total), "blue")) if n else ""
        self.p("  %s%s%s" % (head, self.bold(title), ("  " + self.dim(extra)) if extra else ""))

    def line(self, kind: str, label: str, value: str = "", note: str = "") -> None:
        sym = {"ok": (self.c.g("ok"), "green"), "fail": (self.c.g("fail"), "red"),
               "warn": (self.c.g("warn"), "amber"), "skip": (self.c.g("dash"), "dim"),
               "q": ("?", "blue"), "info": (" ", None)}.get(kind, (" ", None))
        mark = self.st(sym[0], sym[1]) if sym[1] else sym[0]
        text = "  %s %s" % (mark, label.ljust(LABEL_W) + value if (value or note) else label)
        if note:
            text += "  " + self.dim(note)
        self.p(text.rstrip())

    def note(self, text: str, indent: int = 4) -> None:
        for ln in self.wrap(text, indent + 2):
            self.p(" " * indent + self.dim(ln))
