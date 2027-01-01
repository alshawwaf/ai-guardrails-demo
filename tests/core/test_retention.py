"""Old logs, reports and finished rollback points are removed; nothing that is needed is."""
from __future__ import annotations

import datetime as dt
import json
import os
import time

import pytest

from aiguard import retention
from aiguard.engine import Session
from aiguard.state import State

DAY = 86400


def add_runs(folder, pattern, count, *, age_days):
    """``count`` files, the newest first; each one a second older than the one before."""
    folder.mkdir(parents=True, exist_ok=True)
    out = []
    for i in range(count):
        path = folder / (pattern % ("2026-01-01_%06d" % i))
        path.write_text("x", encoding="utf-8")
        when = time.time() - age_days * DAY - i
        os.utime(path, (when, when))
        out.append(path)
    return out


def test_old_logs_go_and_the_newest_runs_stay(aiguard_home):
    logs = aiguard_home / "logs"
    files = add_runs(logs, "%s.log", retention.MIN_RUNS + 5, age_days=retention.LOG_DAYS + 1)
    other = logs / "my notes.log"
    other.write_text("mine", encoding="utf-8")
    os.utime(other, (1, 1))
    assert retention.prune(aiguard_home, State(aiguard_home / "state.json"))["logs"] == 5
    assert [p.exists() for p in files] == [True] * retention.MIN_RUNS + [False] * 5
    assert other.exists()                           # not a name the kit gives


def test_recent_files_stay_however_many_there_are(aiguard_home, monkeypatch):
    monkeypatch.setattr(retention, "MAX_RUNS", 25)
    young = add_runs(aiguard_home / "logs", "%s.log", 30, age_days=0)
    add_runs(aiguard_home / "reports", "report_%s.html", 30, age_days=2)
    removed = retention.prune(aiguard_home, State(aiguard_home / "state.json"))
    assert removed == {"logs": 0, "reports": 5, "rollback_points": 0}
    assert all(p.exists() for p in young)           # written in the last 24 hours


def write_points(home, points):
    path = home / "state.json"
    path.write_text(json.dumps({"version": 1, "last": {}, "rollbacks": points}), encoding="utf-8")
    return State(path)


def test_only_finished_rollback_points_are_removed(aiguard_home):
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=retention.POINT_DAYS + 1)).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ")
    needed = [
        {"id": "installed", "status": "installed", "updated_at": old},
        {"id": "unknown", "status": "publish-unknown", "updated_at": old},
        {"id": "partial", "status": "rollback-partial", "updated_at": old},
        {"id": "no-install", "status": "rolled-back", "updated_at": old,
         "rollback_installed": False},
        {"id": "older-kit", "status": "rolled-back", "updated_at": old},
        {"id": "no-date", "status": "discarded", "updated_at": "some day"},
    ]
    finished = [{"id": "done-%d" % i, "status": "rolled-back", "rollback_installed": True,
                 "updated_at": old} for i in range(retention.MIN_RUNS + 2)]
    state = write_points(aiguard_home, finished[:1] + needed + finished[1:])
    assert retention.prune(aiguard_home, state)["rollback_points"] > 0
    left = {p["id"] for p in state.list_rollbacks()}
    assert {p["id"] for p in needed} <= left
    assert "done-0" not in left and finished[-1]["id"] in left


def test_session_start_prunes_and_survives_a_failure(aiguard_home, monkeypatch):
    add_runs(aiguard_home / "logs", "%s.log", retention.MIN_RUNS + 3, age_days=99)
    session = Session(home=aiguard_home)
    assert len(list((aiguard_home / "logs").glob("2026-01-01_*.log"))) <= retention.MIN_RUNS
    session.close()

    def broken(*_a):
        raise OSError("fake failure")

    monkeypatch.setattr(retention, "prune", broken)
    session = Session(home=aiguard_home)
    assert session.status()["log_path"]
    session.close()


@pytest.mark.parametrize("name,matches", [
    ("2026-01-02_030405.log", True), ("2026-01-02_030405_2.jsonl", True),
    ("2026-01-02_030405.log.bak", False), ("state.json", False)])
def test_log_names(name, matches):
    assert bool(retention._LOG_RE.fullmatch(name)) is matches
