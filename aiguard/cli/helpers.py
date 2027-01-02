"""Small helpers the commands share."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

from .. import redact as _redact


class _Stop(Exception):
    """End the command with this exit code (the reason was already printed)."""

    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


def _unique(items: Iterable[str]) -> List[str]:
    out: List[str] = []
    for item in items:
        if item and item not in out:
            out.append(item)
    return out


def _preview(text: str, limit: int = 58) -> str:
    one = " ".join(_redact.redact(str(text or "")).split())    # before a secret is cut in half
    return one if len(one) <= limit else one[: limit - 3].rstrip() + "..."


def _match_choice(answer: str, options: Sequence[str]) -> Optional[str]:
    a = answer.strip()
    if a.isdigit() and 1 <= int(a) <= len(options):
        return options[int(a) - 1]
    low = a.lower()
    for o in options:
        if o.lower() == low:
            return o
    hits = [o for o in options if o.lower().startswith(low)]
    return hits[0] if len(hits) == 1 else None


def _write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(".%s.%d.tmp" % (path.name, os.getpid()))
    try:
        with open(str(tmp), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.replace(str(tmp), str(path))
    except BaseException:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
