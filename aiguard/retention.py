"""Removes old run logs, reports and finished rollback points.

Nothing in the kit deleted these files, so a console that runs for months filled the disk.
:func:`prune` runs when a session starts. A file goes when it is older than its limit or when
more than :data:`MAX_RUNS` runs are kept, but never

* when it was written in the last :data:`ACTIVE_HOURS` hours (another session may use it),
* when it belongs to one of the newest :data:`MIN_RUNS` runs,
* when its name is not exactly one the kit gives to such a file.

A rollback point goes only when it is finished (:meth:`aiguard.state.State.prune_finished`).
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

from . import paths as _paths

__all__ = ["prune", "prune_files", "LOG_DAYS", "REPORT_DAYS", "POINT_DAYS", "MAX_RUNS", "MIN_RUNS",
           "ACTIVE_HOURS"]

LOG_DAYS = 30
REPORT_DAYS = 180
POINT_DAYS = 90
MAX_RUNS = 200
MIN_RUNS = 20
ACTIVE_HOURS = 24

_STAMP = r"\d{4}-\d{2}-\d{2}_\d{6}(?:_\d+)?"
_LOG_RE = re.compile(r"(?:[A-Za-z0-9-]+_)?%s\.(?:log|jsonl)" % _STAMP)
_REPORT_RE = re.compile(r"report_%s\.(?:json|html)" % _STAMP)


def prune_files(folder: Path, names: "re.Pattern[str]", *, days: int) -> int:
    """Remove the old runs in ``folder`` (a run: the files with one stem). Returns how many
    files went. A file that cannot be removed, such as one in use on Windows, stays."""
    runs: Dict[str, List[Tuple[float, Path]]] = {}
    try:
        for path in folder.iterdir():
            if names.fullmatch(path.name) and path.is_file() and not path.is_symlink():
                runs.setdefault(path.stem, []).append((path.stat().st_mtime, path))
    except OSError:
        return 0
    now = time.time()
    removed = 0
    newest_first = sorted(runs.values(), key=lambda files: max(files)[0], reverse=True)
    for rank, files in enumerate(newest_first):
        age = now - max(files)[0]
        if rank < MIN_RUNS or age < ACTIVE_HOURS * 3600:
            continue
        if rank < MAX_RUNS and age < days * 86400:
            continue
        for _mtime, path in files:
            try:
                path.unlink()
                removed += 1
            except OSError:
                pass
    return removed


def prune(home: Path, state: Any) -> Dict[str, int]:
    """Remove what is old in this home. Returns ``{"logs", "reports", "rollback_points"}``."""
    return {
        "logs": prune_files(_paths.logs_dir(home, create=False), _LOG_RE, days=LOG_DAYS),
        "reports": prune_files(_paths.reports_dir(home, create=False), _REPORT_RE,
                               days=REPORT_DAYS),
        "rollback_points": len(state.prune_finished(days=POINT_DAYS, keep=MIN_RUNS)),
    }
