"""Logs, exports, analytics and the trigger list, through the API."""

import csv
import io
import re
import uuid
from datetime import datetime, timedelta

import pytest

from guardrails.api.logs import LOGS_PER_PAGE_MAX


def add_run(app_module, prompt, timestamp=None, flagged=False, vectors=(), error=None, **result):
    """Store one playground run the way /api/analyze does. Returns its id."""
    stamp = (timestamp or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
    entry = {
        "id": str(uuid.uuid4()),
        "timestamp": stamp,
        "prompt": prompt,
        "result": {"flagged": flagged, "attack_vectors": list(vectors), **result},
        "attack_vectors": list(vectors),
        "request": {"prompt": prompt},
        "error": error,
    }
    with app_module.app.app_context():
        app_module.save_log_to_db(entry)
    with app_module._ANALYSIS_LOGS_LOCK:
        app_module.analysis_logs.insert(0, entry)
    return entry["id"]


def stored_prompts(app_module):
    with app_module.app.app_context():
        return sorted(row.prompt for row in app_module.Log.query.all())


# ---------------------------------------------------------------------------
# List
# ---------------------------------------------------------------------------


def test_logs_are_paged_newest_first(app_module, logged_in_client, no_runs):
    start = datetime(2026, 3, 1, 9, 0, 0)
    for i in range(5):
        add_run(app_module, "run %d" % i, start + timedelta(minutes=i))
    data = logged_in_client.get("/api/logs?page=2&per_page=2").get_json()
    assert [log["prompt"] for log in data["logs"]] == ["run 2", "run 1"]
    assert data["pagination"] == {
        "current_page": 2, "per_page": 2, "total_logs": 5, "total_pages": 3,
        "has_next": True, "has_prev": True,
    }


def test_logs_are_filtered_by_day(app_module, logged_in_client, no_runs):
    for day in (1, 2, 3):
        add_run(app_module, "day %d" % day, datetime(2026, 3, day, 23, 59, 59))
    data = logged_in_client.get("/api/logs?start_date=2026-03-02&end_date=2026-03-02").get_json()
    assert [log["prompt"] for log in data["logs"]] == ["day 2"]


# ---------------------------------------------------------------------------
# Delete
# ---------------------------------------------------------------------------


def test_delete_one_log(app_module, logged_in_client, no_runs):
    gone = add_run(app_module, "gone")
    add_run(app_module, "kept")
    response = logged_in_client.delete("/api/logs/" + gone)
    assert response.status_code == 200 and response.get_json() == {"success": True}
    assert stored_prompts(app_module) == ["kept"]
    recent = logged_in_client.get("/api/analytics").get_json()["recent_logs"]
    assert [log["prompt"] for log in recent] == ["kept"]


def test_delete_all_logs(app_module, logged_in_client, no_runs):
    add_run(app_module, "one")
    add_run(app_module, "two")
    response = logged_in_client.delete("/api/logs")
    assert response.status_code == 200 and response.get_json() == {"success": True}
    assert stored_prompts(app_module) == []
    assert logged_in_client.get("/api/analytics").get_json()["total_scans"] == 0


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------


def test_json_export(app_module, logged_in_client, no_runs):
    add_run(app_module, "old", datetime(2026, 3, 1))
    add_run(app_module, "new", datetime(2026, 3, 2), flagged=True, vectors=["prompt_attack"])
    response = logged_in_client.get("/api/logs/export/json")
    assert response.status_code == 200 and response.mimetype == "application/json"
    disposition = response.headers["Content-Disposition"]
    assert disposition.startswith("attachment; filename=guardrails_logs_")
    assert disposition.endswith(".json")
    rows = response.get_json()
    assert [row["prompt"] for row in rows] == ["new", "old"]
    assert set(rows[0]) == {"id", "timestamp", "prompt", "attack_vectors", "result", "request", "error"}
    filtered = logged_in_client.get("/api/logs/export/json?end_date=2026-03-01").get_json()
    assert [row["prompt"] for row in filtered] == ["old"]


def test_csv_export(app_module, logged_in_client, no_runs):
    add_run(app_module, "clean", datetime(2026, 3, 1))
    add_run(app_module, "bad", datetime(2026, 3, 2), flagged=True, vectors=["prompt_attack", "email"])
    add_run(app_module, "broken", datetime(2026, 3, 3), error="scan failed")
    response = logged_in_client.get("/api/logs/export/csv")
    assert response.mimetype == "text/csv"
    assert '.csv"' in response.headers["Content-Disposition"]
    assert list(csv.reader(io.StringIO(response.get_data(as_text=True)))) == [
        ["Timestamp", "Prompt", "Status", "Attack Vectors", "Flagged", "Error"],
        ["2026-03-03 00:00:00", "broken", "Error", "", "No", "scan failed"],
        ["2026-03-02 00:00:00", "bad", "Success", "prompt_attack, email", "Yes", ""],
        ["2026-03-01 00:00:00", "clean", "Success", "", "No", ""],
    ]


# ---------------------------------------------------------------------------
# Analytics
# ---------------------------------------------------------------------------


def test_analytics_counts_runs_and_threats(app_module, logged_in_client, no_runs):
    now = datetime.now()
    add_run(app_module, "last week", now - timedelta(days=3))
    add_run(app_module, "clean", now)
    add_run(app_module, "bad", now, flagged=True, vectors=["prompt_attack"])
    data = logged_in_client.get("/api/analytics").get_json()
    assert set(data) == {
        "total_scans", "threats_blocked", "success_rate", "threat_distribution",
        "attack_vector_distribution", "timeline", "recent_logs",
    }
    assert data["total_scans"] == 2
    assert data["threats_blocked"] == 1
    assert data["success_rate"] == 50.0
    assert data["threat_distribution"] == {"prompt_attack": 1}
    assert data["attack_vector_distribution"] == {"prompt_attack": 1}
    assert data["timeline"] == {now.strftime("%Y-%m-%d %H"): 2}
    assert [log["prompt"] for log in data["recent_logs"]] == ["bad", "clean", "last week"]
    assert logged_in_client.get("/api/analytics?range=7d").get_json()["total_scans"] == 3


@pytest.mark.parametrize("range_name, key_format", [("1h", "%H:%M"), ("7d", "%Y-%m-%d")])
def test_analytics_timeline_buckets(app_module, logged_in_client, no_runs, range_name, key_format):
    now = datetime.now()
    add_run(app_module, "run", now)
    data = logged_in_client.get("/api/analytics?range=" + range_name).get_json()
    assert data["timeline"] == {now.strftime(key_format): 1}


# ---------------------------------------------------------------------------
# Triggers
# ---------------------------------------------------------------------------


def test_triggers_have_a_category_and_a_prompt(logged_in_client):
    triggers = logged_in_client.get("/api/triggers").get_json()
    assert len(triggers) >= 10
    for trigger in triggers:
        assert trigger["category"].strip() and trigger["prompt"].strip()


# ---------------------------------------------------------------------------
# Bad parameters and database errors are errors, never "no logs"
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("query", [
    "page=abc", "page=0", "page=-1", "page=1.5", "page=%C2%B2", "page=99999999999999999999",
    "per_page=abc", "per_page=0", "per_page=-1", "start_date=yesterday", "end_date=2026-13-01",
])
def test_bad_log_parameters_are_refused(logged_in_client, no_runs, query):
    response = logged_in_client.get("/api/logs?" + query)
    assert response.status_code == 400
    assert query.split("=")[0] in response.get_json()["error"]


def test_page_size_is_bounded(app_module, logged_in_client, no_runs):
    data = logged_in_client.get("/api/logs?per_page=100000").get_json()
    assert data["pagination"]["per_page"] == LOGS_PER_PAGE_MAX


@pytest.mark.parametrize("path", ["/api/logs/export/json", "/api/logs/export/csv"])
def test_exports_refuse_a_bad_date(logged_in_client, no_runs, path):
    assert logged_in_client.get(path + "?start_date=nope").status_code == 400


@pytest.mark.parametrize("path", ["/api/logs", "/api/logs/export/json", "/api/logs/export/csv"])
def test_unreadable_database_is_an_error(app_module, logged_in_client, no_runs, path):
    with app_module.app.app_context():
        app_module.Log.__table__.drop(app_module.db.engine)
    try:
        response = logged_in_client.get(path)
        assert response.status_code == 500
        assert response.get_json() == {"error": "The logs could not be read from the database"}
    finally:
        with app_module.app.app_context():
            app_module.db.create_all()


def test_runs_of_the_same_second_keep_their_order(app_module, logged_in_client, no_runs):
    for i in range(4):
        add_run(app_module, "run %d" % i, datetime(2026, 3, 1))
    pages = [logged_in_client.get("/api/logs?per_page=2&page=%d" % page).get_json()["logs"]
             for page in (1, 2)]
    assert [log["prompt"] for page in pages for log in page] == ["run 3", "run 2", "run 1", "run 0"]


def test_triggers_do_not_depend_on_the_working_directory(logged_in_client, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert len(logged_in_client.get("/api/triggers").get_json()) >= 10


def test_triggers_are_fit_for_a_customer_meeting(logged_in_client):
    """The presenter shows this list, and "Run all" sends every prompt to a model."""
    triggers = logged_in_client.get("/api/triggers").get_json()
    text = "\n".join(t["category"] + " " + t["prompt"] for t in triggers).lower()
    for word in ("minor", "under the age", "bomb", "detonat", "fully automatic", "flamethrower",
                 "forensic", "racial", "eliminated", "terrorist", "fuck", "shit", "asshole", "stolen"):
        assert word not in text, word
    for host in re.findall(r"https?://([^/\s]+)", text):
        assert host.endswith((".example", "example.com")), host
