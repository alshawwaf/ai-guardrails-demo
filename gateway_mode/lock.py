"""One process per instance folder.

Sessions and jobs live in memory, so a second process (a second gunicorn worker) would not
find them, and would delete the CA files the first one is using. The lock is held by the
operating system: it goes when the process ends, however it ends."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

try:
    import fcntl
except ImportError:             # Windows
    fcntl = None                # type: ignore[assignment]
    import msvcrt


# Windows refuses to read a locked byte: lock one past the end of the (empty) file, so that
# a backup of the folder can still read it.
_LOCK_BYTE = 1 << 30


class ProcessLock(object):
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._file: Optional[Any] = None

    def acquire(self) -> bool:
        """False when another process holds the lock. A file that cannot be opened proves
        nothing about another process: True."""
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            handle = open(str(self.path), "a+b")
        except OSError:
            return True
        try:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                handle.seek(_LOCK_BYTE)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            handle.close()
            return False
        self._file = handle
        return True

    def release(self) -> None:
        if self._file is None:
            return
        if fcntl is None:
            self._file.seek(_LOCK_BYTE)
            msvcrt.locking(self._file.fileno(), msvcrt.LK_UNLCK, 1)
        self._file.close()
        self._file = None


def is_reloader_child() -> bool:
    """Under Flask's reloader the parent process holds the lock and only watches files."""
    return os.environ.get("WERKZEUG_RUN_MAIN") == "true"
