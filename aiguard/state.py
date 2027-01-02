"""Persistent state: rollback points + last-used connection.

``<home>/state.json``, written atomically (temp file + ``os.replace``), mode
0600. **No secrets, ever**: every key and value that is added is checked first
(:func:`check_secret_free`); when one holds a secret the write is refused with
``ValueError`` and the file is left as it was. What is already in the file was checked
when it was written and is not checked again: a password somebody types later can be
the same word as a name in an old record.

A file that cannot be read is renamed to ``state.json.corrupt-<time>`` and reported by
:meth:`State.damaged_files`, because the rollback points in it are no longer listed.

File shape::

    {"version": 1,
     "last": {"server": ..., "port": ..., "domain": ..., "gateway": ...,
              "ca_file": ..., "server_name": ..., "auth": "api-key"|"password",
              "user": ..., "updated_at": ...},
     "rollbacks": [{"id": "3fa9c1", "created_at": ..., "status": "recorded", ...}, ...]}

``list_rollbacks()`` returns points oldest first (append order);
``latest_rollback()`` picks the newest one that still has something to undo, optionally
for one server.

Writers serialise on the file: every ``State`` for the same path shares one in-process
lock, and each read-modify-write also holds an exclusive lock on ``<state.json>.lock``
(``fcntl.flock`` on POSIX, ``msvcrt.locking`` on Windows), so several web sessions and a
CLI sharing one home never lose each other's rollback points.
"""

from __future__ import annotations

import contextlib
import copy
import datetime as _dt
import errno
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple, Union

try:  # POSIX
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows
    _fcntl = None  # type: ignore[assignment]
try:  # Windows
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None  # type: ignore[assignment]

from . import paths as _paths
from . import redact as _redact

__all__ = ["State", "check_secret_free", "STATE_VERSION", "DONE_STATUSES", "PARTIAL_STATUS",
           "moderation_in_place", "demo_policy_state", "DEMO_TEMPLATE", "UNSETTLED_STATUSES",
           "FINISHED_POINTS_SHOWN",
           "same_server", "same_domain", "made_here", "shown_status", "open_and_recent"]

STATE_VERSION = 1

#: Rollback points with these statuses have nothing left to undo.
DONE_STATUSES = ("rolled-back", "discarded")
#: A rollback that could not finish: ``objects`` holds what is left to undo, and
#: ``install_pending`` says that the gateway may still enforce the demo policy.
PARTIAL_STATUS = "rollback-partial"
#: The publish has not ended, or nobody wrote down how it ended. ``recorded``: not sent yet;
#: ``publishing``: sent; ``publish-unknown``: the connection or the process ended meanwhile.
UNSETTLED_STATUSES = ("recorded", "publishing", "publish-unknown")
#: So many finished rollback points are listed; open ones are always listed.
FINISHED_POINTS_SHOWN = 10
#: The template of the demo policy (the other one only turns HTTPS Inspection on).
DEMO_TEMPLATE = "ai-agent-security"

_FILE_LOCK_TIMEOUT = 30.0
_DAMAGED_SUFFIX = ".corrupt-"

#: Fields that hold the name of something on the server, never a secret.
_NAME_FIELDS = frozenset((
    "action", "command", "domain", "gateway", "https_layer", "id", "install-on", "kind", "layer",
    "name", "package", "plan_id", "policy-package", "profile_name", "protected-scope",
    "publish_task", "rule_name", "server", "status", "step", "targets", "template",
    "threat_layer", "uid", "user"))


class _PathLock(object):
    """One per state file path in this process: a re-entrant thread lock plus, while a
    write is in progress, an exclusive OS lock on ``<path>.lock`` (other processes)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.rlock = threading.RLock()
        self._depth = 0
        self._fd: Optional[int] = None

    def _acquire_file(self) -> None:
        lock_path = self.path.with_name(self.path.name + ".lock")
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        except OSError:
            return   # cannot lock (read-only folder ...): the write itself will report it
        deadline = time.monotonic() + _FILE_LOCK_TIMEOUT
        try:
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_EX)
            elif _msvcrt is not None:  # pragma: no cover - Windows
                while True:
                    try:
                        _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.05)
        except OSError:
            os.close(fd)
            return
        self._fd = fd

    def _release_file(self) -> None:
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_UN)
            elif _msvcrt is not None:  # pragma: no cover - Windows
                try:
                    os.lseek(fd, 0, 0)
                    _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        finally:
            os.close(fd)

    @contextlib.contextmanager
    def write(self) -> Iterator[None]:
        with self.rlock:
            if self._depth == 0:
                self._acquire_file()
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
                if self._depth == 0:
                    self._release_file()


def _replace(source: Path, target: Path) -> None:
    """``os.replace``, again for up to a second while Windows refuses it because another
    program (a virus scanner, a backup) has the file open."""
    for _attempt in range(20):
        try:
            os.replace(str(source), str(target))
            return
        except PermissionError:
            time.sleep(0.05)
    os.replace(str(source), str(target))


def _try_lock(path: Path) -> Optional[int]:
    """Lock a file for as long as this process keeps it open: its descriptor, or None when
    another process has the lock. The system frees the lock when the process ends."""
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        elif _msvcrt is not None:  # pragma: no cover - Windows
            _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
            os.close(fd)
            return None
        # A file system without locks: other processes are not seen, this one still is.
    return fd


_HELD: Dict[Tuple[str, str], int] = {}     # (state file, rollback point) -> descriptor

_PATH_LOCKS: Dict[str, _PathLock] = {}
_PATH_LOCKS_GUARD = threading.Lock()


def _lock_for(path: Path) -> _PathLock:
    key = os.path.normcase(os.path.abspath(str(path)))
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = _PATH_LOCKS[key] = _PathLock(path)
        return lock


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _default(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (_dt.datetime, _dt.date)):
        return value.isoformat()
    if isinstance(value, (set, frozenset, tuple)):
        return list(value)
    raise TypeError("State cannot store %s values" % type(value).__name__)


def _normalize(value: Any) -> Any:
    """Plain JSON types only (Path -> str, tuple -> list ...)."""
    try:
        return json.loads(json.dumps(value, default=_default))
    except (TypeError, ValueError) as exc:
        raise ValueError("State only stores JSON data: %s" % exc) from None


def _where(path: List[str]) -> str:
    return "".join(path) or "<root>"


def check_secret_free(obj: Any, _path: Optional[List[str]] = None, _field: str = "") -> None:
    """Raise ``ValueError`` if ``obj`` holds a secret (see :func:`aiguard.redact.secret_in`).

    The message names the location and the reason, never the value.
    """
    path = _path or []
    if isinstance(obj, dict):
        for key, value in obj.items():
            loc = path + ["[%s]" % json.dumps(_redact.redact(str(key)))]
            if isinstance(key, str) and _redact.secret_in(key, is_name=True):
                raise ValueError("refusing to store a secret-looking key at %s"
                                 % _where(path))
            if _redact.is_sensitive_key(key) and _redact.redact_obj({key: value}) != {key: value}:
                raise ValueError(
                    "refusing to store a secret at %s: secrets are never written to disk"
                    % _where(loc))
            check_secret_free(value, loc, str(key))
        return
    if isinstance(obj, (list, tuple)):
        for i, value in enumerate(obj):
            check_secret_free(value, path + ["[%d]" % i], _field)
        return
    reason = _redact.secret_in(obj, is_name=_field in _NAME_FIELDS) if isinstance(obj, str) else None
    if reason:
        raise ValueError("refusing to store the value at %s: %s, and secrets are never "
                         "written to disk" % (_where(path), reason))


def moderation_in_place(point: dict) -> bool:
    """True when this rollback point says that content moderation is on: the plan turned it
    on, or found it on already, and it was not rolled back."""
    return point.get("status") not in DONE_STATUSES and (
        bool(point.get("moderation_on"))
        or any((o or {}).get("step") == "moderation" for o in point.get("objects") or []))


def same_server(point: dict, server: Any, gateway_uids: Iterable[str] = ()) -> bool:
    """Was this point made on the management server at ``server``? The address can differ (a
    name one day, an IP address the next), so the uid of the point's gateway counts too:
    ``gateway_uids`` are the gateways the present connection has seen."""
    return (str(point.get("server") or "").lower() == str(server or "").lower()
            or (bool(point.get("gateway_uid")) and point["gateway_uid"] in gateway_uids))


def same_domain(point: dict, domain: Optional[str]) -> bool:
    """True also for a point without a domain."""
    return (point.get("domain") or "").lower() in ("", (domain or "").lower())


def made_here(point: dict, client: Any) -> bool:
    """Was this point made on the server and in the domain ``client`` is connected to?"""
    return (same_server(point, client.server, getattr(client, "gateway_uids", ()))
            and same_domain(point, getattr(client, "domain", None)))


def shown_status(rec: dict, in_use: bool) -> str:
    """The status to show. The run that publishes writes how it ended; when it is gone and did
    not, the changes may be published."""
    status = str(rec.get("status") or "")
    return "publish-unknown" if status in UNSETTLED_STATUSES and not in_use else status


def open_and_recent(points: Iterable[dict], finished: int) -> Tuple[List[dict], int]:
    """Every point that still has something to undo and the newest ``finished`` of the others,
    in their order; and how many were left out."""
    points = list(points)
    done = [p for p in points if p.get("status") in DONE_STATUSES]
    hidden = done[:max(0, len(done) - finished)]
    return [p for p in points if not any(p is h for h in hidden)], len(hidden)


def _may_be_installed(rec: dict) -> bool:
    """An installation was started, and the gateway has a part of it or did not say how it ended."""
    return any(part != "not installed" for part in (rec.get("install_status") or {}).values())


def demo_policy_state(points: Iterable[dict]) -> Dict[str, Any]:
    """What the rollback points of one gateway (oldest first) say about the demo policy:
    ``{"state": "installed" | "not_installed" | "unknown", "text", "installed_at",
    "rollback_id"}``. They only know what was done from this computer."""
    found: Optional[dict] = None
    published = rolled_back = False
    for rec in reversed([p for p in points if p.get("template", DEMO_TEMPLATE) == DEMO_TEMPLATE
                         and p.get("status") != "discarded"]):
        if rec.get("status") == "published" and not _may_be_installed(rec):
            published = True        # an earlier version may still be the installed one
        elif rec.get("status") == "rolled-back":
            rolled_back = True
        else:
            found = rec
            break
    status = found.get("status") if found else None
    if status == "installed" and not rolled_back:
        return {"state": "installed", "text": "The demo policy is installed.",
                "installed_at": found.get("installed_at"), "rollback_id": found.get("id")}
    if found is None:
        text = ("The demo policy was published but not installed." if published else
                "The demo policy was rolled back." if rolled_back else
                "No installation of the demo policy on this gateway is recorded here.")
        return {"state": "not_installed", "text": text, "installed_at": None, "rollback_id": None}
    text = ("The latest installation was rolled back, but an earlier one is still recorded."
            if status == "installed" else
            "The last change of the demo policy did not finish, or its result is not known.")
    return {"state": "unknown", "text": text + " Check the rollback points and SmartConsole.",
            "installed_at": None, "rollback_id": found.get("id")}


def _only_install_left(rec: dict) -> bool:
    return not rec.get("objects") and (
        (rec.get("status") == PARTIAL_STATUS and bool(rec.get("install_pending")))
        or rec.get("status") == "rollback-published")      # its own installation failed


def _published_before(rec: dict, started: Optional[str]) -> bool:
    at = rec.get("published_at")
    return rec.get("status") == "published" and (not at or not started or str(at) <= started)


def _finished() -> Dict[str, Any]:
    now = _now()
    return {"status": "rolled-back", "rolled_back_at": now, "updated_at": now,
            "rollback_installed": True, "install_pending": False}


def older_than(rec: dict, limit: _dt.datetime) -> bool:
    """False when the record has no date in this module's own format (see :func:`_now`)."""
    text = str(rec.get("updated_at") or rec.get("created_at") or "")
    try:
        when = _dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return False
    return when.replace(tzinfo=_dt.timezone.utc) < limit


class State:
    """Read/modify/write access to ``state.json``.

    Each call re-reads the file, so a CLI and the web console sharing one home see each
    other's rollback points. Writes are serialised per file across ``State`` objects and
    processes (see the module docstring), so no update is lost.
    """

    def __init__(self, path: Optional[Union[str, Path]] = None) -> None:
        self.path: Path = Path(path).expanduser() if path is not None else _paths.state_path()
        self._path_lock = _lock_for(self.path)
        self._lock = self._path_lock.rlock   # shared by every State for this path

    # ------------------------------------------------------------------ file I/O

    @staticmethod
    def _empty() -> Dict[str, Any]:
        return {"version": STATE_VERSION, "last": {}, "rollbacks": []}

    def _set_aside(self) -> None:
        """Keep a file that cannot be read under another name. Raises ``OSError`` when that
        fails: going on would overwrite the rollback points that may still be in it."""
        base = self.path.name + _DAMAGED_SUFFIX + _dt.datetime.now().strftime("%Y%m%d%H%M%S")
        aside = self.path.with_name(base)
        n = 1
        while aside.exists():
            n += 1
            aside = self.path.with_name("%s_%d" % (base, n))
        os.replace(str(self.path), str(aside))

    def damaged_files(self) -> List[Path]:
        """Earlier state files that could not be read and were renamed, oldest first."""
        try:
            return sorted(p for p in self.path.parent.iterdir()
                          if p.name.startswith(self.path.name + _DAMAGED_SUFFIX))
        except OSError:
            return []

    def _load(self) -> Dict[str, Any]:
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            return self._empty()
        except ValueError:      # not JSON, or not UTF-8
            data = None
        if not isinstance(data, dict):
            self._set_aside()
            return self._empty()
        data.setdefault("version", STATE_VERSION)
        if not isinstance(data.get("last"), dict):
            data["last"] = {}
        if not isinstance(data.get("rollbacks"), list):
            data["rollbacks"] = []
        data["rollbacks"] = [r for r in data["rollbacks"] if isinstance(r, dict)]
        return data

    def _save(self, data: Dict[str, Any], added: Any) -> None:
        """Write ``data``; ``added`` is the part of it that is new (checked for secrets)."""
        check_secret_free(_normalize(added))
        data = _normalize(data)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.path.with_name(".%s.%d.%s.tmp" % (self.path.name, os.getpid(),
                                                     secrets.token_hex(4)))
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            _replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(str(tmp))
            except OSError:
                pass
            raise

    # ------------------------------------------------------------------ last used

    def last(self) -> dict:
        """Last-used connection settings (a copy; ``{}`` if none)."""
        with self._lock:
            return copy.deepcopy(self._load().get("last", {}))

    def set_last(self, **kwargs: Any) -> None:
        """Merge settings (server, port, domain, gateway, ca_file, server_name,
        auth, user, ...). ``None`` removes a key. Secret-looking keys or values
        raise ``ValueError`` and nothing is written."""
        with self._path_lock.write():
            data = self._load()
            last = dict(data.get("last") or {})
            for key, value in kwargs.items():
                if _redact.is_sensitive_key(key):
                    raise ValueError("refusing to store '%s' in state: secrets are never "
                                     "written to disk" % key)
                if value is None:
                    last.pop(key, None)
                else:
                    last[key] = _normalize(value)
            last["updated_at"] = _now()
            data["last"] = last
            self._save(data, kwargs)

    # ------------------------------------------------------------------ rollbacks

    def add_rollback(self, point: dict, *, used_by: Optional[Dict[str, str]] = None) -> str:
        """Store a rollback point; returns its short id (6 hex characters). ``used_by``: the
        run that adds it goes on working on it (see :meth:`hold`).

        ``id`` is assigned here; ``created_at`` (UTC ISO) and ``status``
        (``"recorded"``) are added when missing.
        """
        if not isinstance(point, dict):
            raise TypeError("rollback point must be a dict")
        record = _normalize(point)
        with self._path_lock.write():
            data = self._load()
            used = {str(r.get("id")) for r in data["rollbacks"]}
            rid = secrets.token_hex(3)
            while rid in used:
                rid = secrets.token_hex(3)
            record["id"] = rid
            record.setdefault("created_at", _now())
            record.setdefault("status", "recorded")
            data["rollbacks"].append(record)
            self._save(data, record)
            if used_by is not None:
                self.hold(rid, used_by)
            return rid

    # While an apply or a rollback works on a point, no other one may start on it: a rollback
    # during the publish finds nothing to delete yet, and calls that success.

    def _hold_path(self, rid: str) -> Path:
        return self.path.with_name("%s.%s.lock" % (self.path.name, rid))

    def hold(self, rid: str, used_by: Dict[str, str]) -> bool:
        """Mark a point as in use (``used_by``: ``{"doing": "apply" | "rollback", "by": text}``)
        until :meth:`release` or the end of this process. False when another run has it."""
        key = (str(self._path_lock.path), rid)
        with self._path_lock.write():
            fd = None if key in _HELD else _try_lock(self._hold_path(rid))
            if fd is None:
                return False
            _HELD[key] = fd
            with contextlib.suppress(OSError, ValueError):
                self._set_user(rid, dict(used_by, since=_now()))    # a note: the lock decides
            return True

    def release(self, rid: str) -> None:
        """The run that held the point has ended."""
        with self._path_lock.write():
            fd = _HELD.pop((str(self._path_lock.path), rid), None)
            if fd is None:
                return
            os.close(fd)        # this also frees the lock
            with contextlib.suppress(OSError):
                self._hold_path(rid).unlink()
            with contextlib.suppress(OSError, ValueError):
                self._set_user(rid, None)

    def _set_user(self, rid: str, user: Optional[Dict[str, str]]) -> None:
        data = self._load()
        for rec in data["rollbacks"]:
            if rec.get("id") == rid:
                rec.pop("in_use", None)
                if user:
                    rec["in_use"] = _normalize(user)
                self._save(data, user or {})

    def user_of(self, point: dict) -> Optional[Dict[str, str]]:
        """Who works on this point right now (``{"doing", "by", "since"}``), or None."""
        rid, user = str(point.get("id") or ""), point.get("in_use")
        if not rid or not user:
            return None
        with self._path_lock.write():
            if (str(self._path_lock.path), rid) in _HELD:
                return dict(user)
            path = self._hold_path(rid)
            if not path.exists():
                return None
            fd = _try_lock(path)
            if fd is None:
                return dict(user)
            os.close(fd)        # left behind by a process that was killed
            with contextlib.suppress(OSError):
                path.unlink()
            return None

    def get_rollback(self, rid: Any) -> Optional[dict]:
        """The rollback point with this id (a copy) or ``None``."""
        key = str(rid or "").strip().lower()
        if not key:
            return None
        with self._lock:
            for rec in self._load()["rollbacks"]:
                if str(rec.get("id", "")).lower() == key:
                    return copy.deepcopy(rec)
        return None

    def list_rollbacks(self) -> List[dict]:
        """All rollback points, oldest first (copies)."""
        with self._lock:
            return copy.deepcopy(self._load()["rollbacks"])

    def latest_rollback(self, server: Optional[str] = None, *,
                        include_done: bool = False,
                        domain: Optional[str] = None, install: bool = True,
                        gateway_uids: Iterable[str] = ()) -> Optional[dict]:
        """Newest rollback point (for ``server`` and, when given, ``domain``). Points with
        nothing left to undo (status ``"rolled-back"`` or ``"discarded"``) are skipped
        unless ``include_done``. With ``install`` False, points that only wait for a policy
        installation are skipped too: undoing them without one does nothing.

        A rollback that could not finish comes after the points nobody rolled back yet,
        because what it waits for is often in one of those (a host object both plans use)."""
        points = list(reversed(self.list_rollbacks()))
        if not include_done:
            points.sort(key=lambda p: p.get("status") == PARTIAL_STATUS)
        for rec in points:
            if server is not None and not same_server(rec, server, gateway_uids):
                continue
            if domain is not None and not same_domain(rec, domain):
                continue
            if not include_done and (rec.get("status") in DONE_STATUSES
                                     or (not install and _only_install_left(rec))):
                continue
            return rec
        return None

    def mark_rollback(self, rid: Any, **kw: Any) -> Optional[dict]:
        """Update fields of a rollback point (``id`` cannot change); adds
        ``updated_at``. Returns the updated copy, or ``None`` if there is no such
        point. Secret-looking values raise ``ValueError`` and nothing is written."""
        key = str(rid or "").strip().lower()
        with self._path_lock.write():
            data = self._load()
            for rec in data["rollbacks"]:
                if str(rec.get("id", "")).lower() == key and key:
                    for k, v in kw.items():
                        if k == "id":
                            continue
                        rec[k] = _normalize(v)
                    rec["updated_at"] = _now()
                    self._save(data, kw)
                    return copy.deepcopy(rec)
        return None

    def mark_rollback_if(self, rid: Any, current: Tuple[str, ...], **kw: Any) -> Optional[dict]:
        """:meth:`mark_rollback`, but only while the point's status is still one of
        ``current`` (checked and written under one lock, so a status another thread
        or process just recorded is never overwritten). Returns the updated copy, or
        ``None`` when nothing was written."""
        key = str(rid or "").strip().lower()
        if not key:
            return None
        with self._path_lock.write():
            data = self._load()
            for rec in data["rollbacks"]:
                if str(rec.get("id", "")).lower() != key:
                    continue
                if rec.get("status") not in current:
                    return None
                for k, v in kw.items():
                    if k != "id":
                        rec[k] = _normalize(v)
                rec["updated_at"] = _now()
                self._save(data, kw)
                return copy.deepcopy(rec)
        return None

    def settle_installs(self, *, server: str, domain: Optional[str], gateway: str, package: str,
                        access: bool, threat_prevention: bool, started: Optional[str] = None,
                        gateway_uid: Optional[str] = None) -> List[str]:
        """A policy was just installed: finish the rollbacks that only waited for that, and mark
        the points that were published but not installed (same gateway and package, and at least
        the same policy types). An installation takes everything that was published when it
        ``started``. Returns their ids."""
        done: List[str] = []
        installed = {"status": "installed", "installed_at": _now()}
        with self._path_lock.write():
            data = self._load()
            for rec in data["rollbacks"]:
                wants = rec.get("install") or {}
                if not (same_server(rec, server, (gateway_uid,)) and same_domain(rec, domain)
                        and rec.get("gateway") == gateway and rec.get("package") == package
                        and (access or not wants.get("access", False))
                        and (threat_prevention or not wants.get("threat_prevention", True))):
                    continue
                if _only_install_left(rec):
                    rec.update(_finished())
                elif _published_before(rec, started):
                    rec.update(installed)
                    rec.pop("install_error", None)
                    rec.pop("install_status", None)
                else:
                    continue
                done.append(str(rec.get("id")))
            if done:
                self._save(data, dict(_finished(), **installed))
        return done

    def moderation_turned_off(self, *, server: str, domain: Optional[str], gateway: str,
                              gateway_uid: Optional[str] = None) -> List[str]:
        """A rollback just turned content moderation off: points that only found it on already
        must not go on saying that it is on. Returns their ids."""
        changed: List[str] = []
        with self._path_lock.write():
            data = self._load()
            for rec in data["rollbacks"]:
                if (rec.get("moderation_on") and same_server(rec, server, (gateway_uid,))
                        and same_domain(rec, domain) and rec.get("gateway") == gateway):
                    rec["moderation_on"] = False
                    changed.append(str(rec.get("id")))
            if changed:
                self._save(data, {})
        return changed

    def prune_finished(self, *, days: int, keep: int) -> List[str]:
        """Remove finished rollback points older than ``days``, except the newest ``keep``.
        Returns the removed ids.

        Only points that are certainly finished go: discarded ones, and rolled back ones
        whose policy was installed afterwards. Earlier versions also marked points as rolled
        back without an installation, so those stay, as does every point without a date
        that can be read."""
        limit = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=days)
        with self._path_lock.write():
            data = self._load()
            finished = [r for r in data["rollbacks"]
                        if r.get("status") == "discarded"
                        or (r.get("status") == "rolled-back" and r.get("rollback_installed") is True)]
            old = {str(r.get("id")) for r in finished[:max(0, len(finished) - keep)]
                   if older_than(r, limit)}
            if old:
                data["rollbacks"] = [r for r in data["rollbacks"] if str(r.get("id")) not in old]
                self._save(data, {})
        return sorted(old)

    # ------------------------------------------------------------------ misc

    def to_dict(self) -> dict:
        """The whole state (a copy)."""
        with self._lock:
            return copy.deepcopy(self._load())

    def __repr__(self) -> str:
        return "State(%s)" % self.path
