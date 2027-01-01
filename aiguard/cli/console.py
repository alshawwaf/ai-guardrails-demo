"""The terminal: output, colours, glyphs, visible and hidden input."""

from __future__ import annotations

import codecs
import getpass
import os
import shutil
import sys
from typing import Any, Optional

_GLYPHS_UTF8 = {
    "ok": "✓", "fail": "✗", "warn": "!", "arrow": "▸", "full": "█",
    "empty": "░", "bar": "▌", "pick": "›", "pipe": "│", "dash": "–",
    "rule": "─", "dot": "·", "to": "→", "dots": "•" * 8, "ell": "…",
}
_GLYPHS_ASCII = {
    "ok": "OK", "fail": "X", "warn": "!", "arrow": ">", "full": "#", "empty": ".",
    "bar": "|", "pick": ">", "pipe": "|", "dash": "-", "rule": "-", "dot": "-", "to": "->",
    "dots": "*" * 8, "ell": "...",
}

_STYLES = {
    "bold": "1", "dim": "90", "white": "1;97", "magenta": "95", "blue": "94",
    "amber": "33", "green": "32", "red": "91",
    "blocked": "1;30;105", "allowed": "1;30;42", "unknown": "1;30;43", "error": "1;97;41",
    "failed": "1;97;41", "stopped": "1;30;43",
}


def _isatty(stream: Any) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _utf8_capable(stream: Any) -> bool:
    enc = getattr(stream, "encoding", None)
    if not enc:
        return False
    try:
        return codecs.lookup(enc).name in ("utf-8", "utf-8-sig", "utf-16", "utf-32")
    except LookupError:
        return False


def _enable_windows_vt(stream: Any) -> bool:
    """Turn on ANSI escape handling in a Windows console (best effort, via ctypes)."""
    if os.name != "nt":
        return True
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-12 if stream is sys.stderr else -11)
        mode = wintypes.DWORD()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_vt = 0x0004  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        if mode.value & enable_vt:
            return True
        return bool(kernel32.SetConsoleMode(handle, mode.value | enable_vt))
    except Exception:  # noqa: BLE001 - no colour is fine
        return False


def _color_capable(stream: Any) -> bool:
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    if not _isatty(stream):
        return False
    return _enable_windows_vt(stream)


def _reconfigure_stdio() -> None:
    """``errors="replace"`` so a cp1252 console never crashes on a glyph."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(errors="replace")
        except (ValueError, OSError, TypeError):
            pass


class Console(object):
    """Terminal I/O for every command. Tests subclass it and script ``input`` /
    ``secret`` (and capture ``print`` / ``write``).

    ``unicode``: use the ✓ ✗ ▸ █ glyphs (only when stdout can encode them);
    otherwise ASCII ``OK X > #``. ``color``: ANSI colours (only on a terminal,
    never with ``NO_COLOR`` / ``--no-color``).
    """

    def __init__(self, stdout: Any = None, stdin: Any = None, *, color: Optional[bool] = None,
                 unicode: Optional[bool] = None, width: Optional[int] = None) -> None:
        self.stdout = stdout if stdout is not None else sys.stdout
        self.stdin = stdin if stdin is not None else sys.stdin
        self.unicode = _utf8_capable(self.stdout) if unicode is None else bool(unicode)
        self.color = _color_capable(self.stdout) if color is None else bool(color)
        if width is None:
            try:
                width = shutil.get_terminal_size((100, 24)).columns
            except (OSError, ValueError):
                width = 100
        self.width = max(60, min(int(width), 160))

    # ------------------------------------------------------------------ properties

    @property
    def interactive(self) -> bool:
        """A person can answer prompts (stdin is a terminal)."""
        return _isatty(self.stdin)

    @property
    def live(self) -> bool:
        """stdout is a terminal (transient progress lines are allowed)."""
        return _isatty(self.stdout)

    # ------------------------------------------------------------------ output

    def write(self, text: str) -> None:
        try:
            self.stdout.write(text)
        except UnicodeEncodeError:
            enc = getattr(self.stdout, "encoding", None) or "ascii"
            self.stdout.write(text.encode(enc, "replace").decode(enc, "replace"))
        try:
            self.stdout.flush()
        except (OSError, ValueError, AttributeError):
            pass

    def print(self, text: str = "") -> None:
        self.write(text + "\n")

    # ------------------------------------------------------------------ input

    def input(self, prompt: str = "") -> str:
        """One line from the user (raises EOFError when input ended)."""
        if self.stdin is sys.stdin and self.stdout is sys.stdout:
            return input(prompt)
        self.write(prompt)
        line = self.stdin.readline()
        if not line:
            raise EOFError
        return line.rstrip("\r\n")

    def secret(self, prompt: str = "") -> str:
        """A hidden answer (never echoed, never logged)."""
        return getpass.getpass(prompt)

    # ------------------------------------------------------------------ styling

    def style(self, text: str, *names: str) -> str:
        if not self.color or not names:
            return text
        codes = ";".join(_STYLES[n] for n in names if n in _STYLES)
        return "\x1b[%sm%s\x1b[0m" % (codes, text) if codes else text

    def g(self, name: str) -> str:
        return (_GLYPHS_UTF8 if self.unicode else _GLYPHS_ASCII).get(name, "")
