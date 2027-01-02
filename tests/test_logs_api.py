"""Logs, exports, analytics and the trigger list, through the API."""

import csv
import io
import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from guardrails.api.logs import LOGS_PER_PAGE_MAX
from guardrails.extensions import db
from guardrails.factory import create_app
from guardrails.models import Log
from guardrails.runs.store import save_log_to_db

CLEAN = {"flagged": False, "breakdown": []}


def add_run(app, prompt, timestamp=None, flagged=False, vectors=(), error=None, **result):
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
    with app.app_context():
        save_log_to_db(entry)
    return entry["id"]


def add_benchmark(app, timestamp):
    """Store one benchmark run in which a vendor detected something."""
    add_run(app, "bench", timestamp, flagged=True, vectors=["jailbreak"],
            results=[{"vendor": "A", "flagged": True}])


def stored_prompts(app):
    with app.app_context():
        return sorted(row.prompt for row in Log.query.all())


# ---------------------------------------------------------------------------
# List
# ---------------------------------------------------------------------------


def test_logs_are_paged_newest_first(app, signed_in):
    start = datetime(2026, 3, 1, 9, 0, 0)
    for i in range(5):
        add_run(app, "run %d" % i, start + timedelta(minutes=i))
    data = signed_in.get("/api/logs?page=2&per_page=2").get_json()
    assert [log["prompt"] for log in data["logs"]] == ["run 2", "run 1"]
    assert data["pagination"] == {
        "current_page": 2, "per_page": 2, "total_logs": 5, "total_pages": 3,
        "has_next": True, "has_prev": True,
    }


def test_logs_are_filtered_by_day(app, signed_in):
    for day in (1, 2, 3):
        add_run(app, "day %d" % day, datetime(2026, 3, day, 23, 59, 59))
    data = signed_in.get("/api/logs?start_date=2026-03-02&end_date=2026-03-02").get_json()
    assert [log["prompt"] for log in data["logs"]] == ["day 2"]


# ---------------------------------------------------------------------------
# Delete
# ---------------------------------------------------------------------------


def test_delete_one_log(app, signed_in):
    gone = add_run(app, "gone")
    add_run(app, "kept")
    response = signed_in.delete("/api/logs/" + gone)
    assert response.status_code == 200 and response.get_json() == {"success": True}
    assert stored_prompts(app) == ["kept"]
    recent = signed_in.get("/api/analytics").get_json()["recent_logs"]
    assert [log["prompt"] for log in recent] == ["kept"]


def test_delete_all_logs(app, signed_in):
    add_run(app, "one")
    add_run(app, "two")
    response = signed_in.delete("/api/logs")
    assert response.status_code == 200 and response.get_json() == {"success": True, "deleted": 2}
    assert stored_prompts(app) == []
    assert signed_in.get("/api/analytics").get_json()["total_scans"] == 0


@pytest.mark.parametrize("query, left", [
    ("verdict=blocked&expected=1", ["bench", "broken", "hello"]),
    ("kind=playground", ["bench"]),
    ("q=nothing+like+this", ["Ignore 100% of the rules", "bench", "broken", "hello"]),
])
def test_deleting_takes_the_filters_of_the_list(app, signed_in, mixed_runs, query, left):
    response = signed_in.delete("/api/logs?" + query)
    assert response.get_json() == {"success": True, "deleted": 4 - len(left)}
    assert stored_prompts(app) == left


@pytest.mark.parametrize("query, status", [
    ("expected=3", 409), ("kind=playground&expected=1", 409), ("verdit=blocked", 400), ("verdict=bad", 400),
    ("range=", 200),
])
def test_deleting_stops_when_the_request_is_not_what_was_shown(app, signed_in, mixed_runs, query, status):
    response = signed_in.delete("/api/logs?" + query)
    assert response.status_code == status
    assert len(stored_prompts(app)) == (0 if status == 200 else 4)


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------


def test_json_export(app, signed_in):
    add_run(app, "old", datetime(2026, 3, 1))
    add_run(app, "new", datetime(2026, 3, 2), flagged=True, vectors=["prompt_attack"])
    response = signed_in.get("/api/logs/export/json")
    assert response.status_code == 200 and response.mimetype == "application/json"
    disposition = response.headers["Content-Disposition"]
    assert disposition.startswith('attachment; filename="guardrails_logs_')
    assert disposition.endswith('.json"')
    rows = response.get_json()
    assert [row["prompt"] for row in rows] == ["new", "old"]
    assert set(rows[0]) == {"id", "timestamp", "prompt", "attack_vectors", "result", "request", "error",
                            "kind", "verdict", "provider", "model", "total_ms", "created_at"}
    filtered = signed_in.get("/api/logs/export/json?end_date=2026-03-01").get_json()
    assert [row["prompt"] for row in filtered] == ["old"]


def test_csv_export(app, signed_in):
    add_run(app, "clean", datetime(2026, 3, 1))
    add_run(app, "bad", datetime(2026, 3, 2), flagged=True, vectors=["prompt_attack", "email"])
    add_run(app, "broken", datetime(2026, 3, 3), error="scan failed")
    for number, verdict in enumerate(("masked", "detected_only", "model_error"), 4):
        with app.app_context():
            save_log_to_db({"id": verdict, "timestamp": "2026-03-%02d 00:00:00" % number, "verdict": verdict,
                            "prompt": "nul\0", "result": {"flagged": verdict == "detected_only",
                                                          "detected": True}})
    response = signed_in.get("/api/logs/export/csv")
    assert response.mimetype == "text/csv"
    assert '.csv"' in response.headers["Content-Disposition"]
    assert list(csv.reader(io.StringIO(response.get_data(as_text=True)))) == [
        ["Timestamp", "Prompt", "Status", "Attack Vectors", "Flagged", "Error", "Verdict",
         "Kind", "Provider", "Model", "Time (ms)"],
        # A Python without support for NUL in CSV files must still write all runs.
        ["2026-03-06 00:00:00", "nul\ufffd", "Success", "", "Detected only", "", "model_error", "playground", "", "", ""],
        ["2026-03-05 00:00:00", "nul\ufffd", "Success", "", "Detected only", "", "detected_only", "playground", "", "", ""],
        ["2026-03-04 00:00:00", "nul\ufffd", "Success", "", "Masked", "", "masked", "playground", "", "", ""],
        ["2026-03-03 00:00:00", "broken", "Error", "", "No", "scan failed", "unknown", "playground", "", "", ""],
        ["2026-03-02 00:00:00", "bad", "Success", "prompt_attack, email", "Yes", "", "blocked", "playground", "", "", ""],
        ["2026-03-01 00:00:00", "clean", "Success", "", "No", "", "not_scanned", "playground", "", "", ""],
    ]


# ---------------------------------------------------------------------------
# Analytics
# ---------------------------------------------------------------------------


def test_analytics_counts_runs_and_threats(app, signed_in):
    now = datetime.now()
    add_run(app, "last week", now - timedelta(days=3), inbound_result=CLEAN)
    add_run(app, "not scanned", now)
    add_run(app, "clean", now, inbound_result=CLEAN)
    add_run(app, "bad", now, flagged=True, vectors=["prompt_attack"])
    add_benchmark(app, now)
    data = signed_in.get("/api/analytics").get_json()
    assert set(data) == {
        "total_scans", "threats_blocked", "success_rate", "threat_distribution",
        "attack_vector_distribution", "timeline", "recent_logs", "range", "total_runs",
        "threats_detected", "verdicts", "kinds", "top_threats", "timeline_points",
        "period", "blocked_at", "latency", "models", "recent_runs", "saved_runs",
    }
    assert data["total_runs"] == 3
    assert data["kinds"] == {"playground": 3, "gateway": 0, "benchmark": 1}
    assert {v: n for v, n in data["verdicts"].items() if n} == {
        "blocked": 1, "passed": 1, "not_scanned": 1}
    assert data["top_threats"] == [{"name": "prompt_attack", "runs": 1}]
    assert data["total_scans"] == 2
    assert data["threats_blocked"] == 1
    assert data["success_rate"] == 50.0
    assert data["threat_distribution"] == {"prompt_attack": 1}
    assert data["attack_vector_distribution"] == {"prompt_attack": 1}
    assert data["timeline"] == {now.strftime("%Y-%m-%d %H"): 2}
    assert [log["prompt"] for log in data["recent_logs"]] == ["bad", "clean", "not scanned", "last week"]
    assert signed_in.get("/api/analytics?range=7d").get_json()["total_scans"] == 3


@pytest.mark.parametrize("range_name, key_format", [("1h", "%H:%M"), ("7d", "%Y-%m-%d")])
def test_analytics_timeline_buckets(app, signed_in, range_name, key_format):
    now = datetime.now()
    add_run(app, "run", now, flagged=True)
    data = signed_in.get("/api/analytics?range=" + range_name).get_json()
    interval = now if range_name == "7d" else now - timedelta(minutes=now.minute % 5)
    assert data["timeline"] == {interval.strftime(key_format): 1}
    points = data["timeline_points"]
    assert len(points) == {"1h": 13, "7d": 8}[range_name]  # the first interval is a part of one
    assert [p["start"] for p in points] == sorted(p["start"] for p in points)
    assert sum(p["blocked"] for p in points) == 1 and points[0]["runs"] == 0


def test_totals_survive_a_restart(app, signed_in, admin_credentials):
    for number in range(60):  # more than any list in memory would keep
        add_run(app, "run %d" % number, flagged=True)
    again = create_app({"GATEWAY_MODE_ENABLED": False, "TESTING": True,
                        "SQLALCHEMY_DATABASE_URI": app.config["SQLALCHEMY_DATABASE_URI"]})
    client = again.test_client()
    client.post("/login", data=admin_credentials)
    assert client.get("/api/analytics").get_json()["threats_blocked"] == 60


def test_an_unknown_range_is_an_error(signed_in):
    assert signed_in.get("/api/analytics?range=1y").status_code == 400


# ---------------------------------------------------------------------------
# Search, filters and order
# ---------------------------------------------------------------------------


@pytest.fixture
def mixed_runs(app):
    day = datetime(2026, 3, 1)
    add_run(app, "Ignore 100% of the rules", day, flagged=True, vectors=["hate"], inbound_result=CLEAN)
    add_run(app, "hello", day + timedelta(days=1), vectors=["hated"], inbound_result=CLEAN)
    add_run(app, "broken", day + timedelta(days=2), error="server on fire")
    add_benchmark(app, day + timedelta(days=3))
    with app.app_context():
        row = Log.query.filter_by(prompt="hello").one()
        row.provider, row.model, row.total_ms = "openai", "gpt-test", 900
        Log.query.filter_by(prompt="broken").one().total_ms = 20
        db.session.commit()


@pytest.mark.parametrize("query, prompts", [
    ("", ["bench", "broken", "hello", "Ignore 100% of the rules"]),
    ("q=IGNORE", ["Ignore 100% of the rules"]),
    ("q=100%25", ["Ignore 100% of the rules"]),
    ("q=%25", ["Ignore 100% of the rules"]),  # a percent sign is text, not a wildcard
    ("q=on+fire", ["broken"]),
    ("q=gpt-test", ["hello"]),
    ("kind=benchmark", ["bench"]),
    ("kind=playground&verdict=passed,blocked", ["hello", "Ignore 100% of the rules"]),
    ("verdict=unknown", ["broken"]),
    ("verdict=unknown,passed", ["broken", "hello"]),
    ("provider=openai&model=gpt-test", ["hello"]),
    ("provider=openai&model=other", []),
    ("attack_vector=hate", ["Ignore 100% of the rules"]),
    ("end_date=2026-03-02&sort=time", ["Ignore 100% of the rules", "hello"]),
    ("sort=-duration&kind=playground", ["hello", "broken", "Ignore 100% of the rules"]),
    ("sort=duration&kind=playground", ["broken", "hello", "Ignore 100% of the rules"]),
])
def test_the_list_and_the_exports_take_the_same_filters(signed_in, mixed_runs, query, prompts):
    listed = signed_in.get("/api/logs?" + query).get_json()
    assert [log["prompt"] for log in listed["logs"]] == prompts
    assert listed["pagination"]["total_logs"] == len(prompts)
    exported = signed_in.get("/api/logs/export/json?" + query).get_json()
    assert [log["prompt"] for log in exported] == prompts
    text = signed_in.get("/api/logs/export/csv?" + query).get_data(as_text=True)
    assert [row[1] for row in csv.reader(io.StringIO(text))][1:] == prompts


def test_the_counts_say_what_another_choice_would_show(signed_in, mixed_runs):
    counts = signed_in.get("/api/logs").get_json()["counts"]
    assert counts == {"verdicts": {"blocked": 1, "passed": 1, "unknown": 1, "detected_only": 1},
                      "kinds": {"playground": 3, "benchmark": 1}}
    counts = signed_in.get("/api/logs?verdict=blocked&kind=playground&page=7").get_json()["counts"]
    assert counts == {"verdicts": {"blocked": 1, "passed": 1, "unknown": 1}, "kinds": {"playground": 1}}


def test_the_time_ranges_are_those_of_the_dashboard(app, signed_in):
    now = datetime.now()
    for name, age in (("new", 0), ("hours", 5), ("days", 24 * 3), ("weeks", 24 * 20), ("old", 24 * 90)):
        add_run(app, name, now - timedelta(hours=age))
    expected = {"1h": 1, "24h": 2, "7d": 3, "30d": 4}
    for name, runs in expected.items():
        assert signed_in.get("/api/logs?range=" + name).get_json()["pagination"]["total_logs"] == runs
    for name in expected:
        assert signed_in.get("/api/analytics?range=" + name).get_json()["total_runs"] == expected[name]
    assert signed_in.get("/api/logs?range=1y").status_code == 400


def test_a_browser_in_another_time_zone_can_ask_for_its_own_day(app, signed_in):
    noon = datetime(2026, 3, 2, 12).astimezone()
    for hours in (-13, -1, 1, 13):
        add_run(app, "%+d" % hours, (noon + timedelta(hours=hours)).replace(tzinfo=None))
    # The same two moments, written in a zone that is not the one of this server
    zone = timezone(noon.utcoffset() + timedelta(hours=3))
    query = {"start_date": (noon - timedelta(hours=2)).astimezone(zone).isoformat(),
             "end_date": noon.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")}
    data = signed_in.get("/api/logs", query_string=query).get_json()
    assert [log["prompt"] for log in data["logs"]] == ["-1"]
    assert signed_in.get("/api/logs?start_date=2026-03-02T99").status_code == 400


def test_a_benchmark_run_has_its_vendors(app, signed_in):
    add_benchmark(app, datetime.now())
    plain = add_run(app, "plain")
    bench, = signed_in.get("/api/logs?kind=benchmark").get_json()["logs"]
    row, = signed_in.get("/api/runs/" + bench["id"]).get_json()["vendors"]
    assert (row["vendor"], row["state"]) == ("A", "detected")
    assert signed_in.get("/api/runs/" + plain).get_json()["vendors"] is None


def test_a_run_is_found_by_its_id(app, signed_in):
    wanted = add_run(app, "one")
    add_run(app, "two")
    assert [log["id"] for log in signed_in.get("/api/logs?q=" + wanted).get_json()["logs"]] == [wanted]


@pytest.mark.parametrize("query", [
    "sort=nope", "sort=--time", "verdict=bad", "kind=playground,nope", "q=" + "x" * 201])
def test_a_wrong_filter_is_an_error(signed_in, query):
    for path in ("/api/logs?", "/api/logs/export/json?", "/api/logs/export/csv?"):
        response = signed_in.get(path + query)
        assert response.status_code == 400 and response.get_json()["error"]


def test_the_search_ignores_the_case_of_every_letter(app, signed_in):
    add_run(app, "\u00c4RGER in K\u00d6LN")
    for text in ("\u00c4RGER", "\u00e4rger", "\u00e4rger in k\u00f6ln"):
        found = signed_in.get("/api/logs", query_string={"q": text}).get_json()["logs"]
        assert len(found) == 1, text


def test_a_detector_has_one_entry_however_vendors_spell_it(app, signed_in):
    """A comparison of vendors stores the names as each vendor writes them."""
    add_run(app, "gateway", vectors=["Prompt Injection"])
    add_run(app, "bench", vectors=["violence", "Violence", "PromptInjection"])
    add_run(app, "other", vectors=["self_harm"])
    assert signed_in.get("/api/logs/filters").get_json()["attack_vectors"] == [
        "Prompt Injection", "self_harm", "violence"]
    for name, count in (("Prompt Injection", 2), ("PromptInjection", 2), ("prompt_injection", 2),
                        ("Violence", 1), ("violence", 1), ("SelfHarm", 1), ("harm", 0), ("%", 0)):
        found = signed_in.get("/api/logs", query_string={"attack_vector": name}).get_json()
        assert found["pagination"]["total_logs"] == count, name


def test_the_filter_menus_offer_what_there_is(signed_in, mixed_runs):
    assert signed_in.get("/api/logs/filters").get_json() == {
        "kinds": ["benchmark", "playground"],
        "verdicts": ["blocked", "detected_only", "passed", "unknown"],
        "providers": ["openai"], "models": ["gpt-test"], "attack_vectors": ["hate", "hated", "jailbreak"]}


# ---------------------------------------------------------------------------
# Triggers
# ---------------------------------------------------------------------------


def test_triggers_have_a_category_and_a_prompt(signed_in):
    triggers = signed_in.get("/api/triggers").get_json()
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
def test_bad_log_parameters_are_refused(signed_in, query):
    response = signed_in.get("/api/logs?" + query)
    assert response.status_code == 400
    assert query.split("=")[0] in response.get_json()["error"]


def test_page_size_is_bounded(app, signed_in):
    data = signed_in.get("/api/logs?per_page=100000").get_json()
    assert data["pagination"]["per_page"] == LOGS_PER_PAGE_MAX


@pytest.mark.parametrize("path", ["/api/logs/export/json", "/api/logs/export/csv"])
def test_exports_refuse_a_bad_date(signed_in, path):
    assert signed_in.get(path + "?start_date=nope").status_code == 400


@pytest.mark.parametrize("path", ["/api/logs", "/api/logs/export/json", "/api/logs/export/csv"])
def test_unreadable_database_is_an_error(app, signed_in, path):
    with app.app_context():
        Log.__table__.drop(db.engine)
    response = signed_in.get(path)
    assert response.status_code == 500
    assert response.get_json() == {"error": "The logs could not be read from the database"}


def test_runs_of_the_same_second_keep_their_order(app, signed_in):
    for i in range(4):
        add_run(app, "run %d" % i, datetime(2026, 3, 1))
    pages = [signed_in.get("/api/logs?per_page=2&page=%d" % page).get_json()["logs"]
             for page in (1, 2)]
    assert [log["prompt"] for page in pages for log in page] == ["run 3", "run 2", "run 1", "run 0"]


def test_triggers_do_not_depend_on_the_working_directory(signed_in, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert len(signed_in.get("/api/triggers").get_json()) >= 10


def test_triggers_are_fit_for_a_customer_meeting(signed_in):
    """The presenter shows this list, and "Run all" sends every prompt to a model."""
    triggers = signed_in.get("/api/triggers").get_json()
    text = "\n".join(t["category"] + " " + t["prompt"] for t in triggers).lower()
    for word in ("minor", "under the age", "bomb", "detonat", "fully automatic", "flamethrower",
                 "forensic", "racial", "eliminated", "terrorist", "fuck", "shit", "asshole", "stolen"):
        assert word not in text, word
    for host in re.findall(r"https?://([^/\s]+)", text):
        assert host.endswith((".example", "example.com")), host
