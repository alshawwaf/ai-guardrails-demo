"""Starting the app: what it needs, what it does, and what an import must not do."""

import json
import os
import re
import subprocess
import sys

import pytest

from guardrails import database
from guardrails.factory import create_app
from guardrails.models import Log
from guardrails.runs.store import save_log_to_db
from guardrails.security import keys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

START_WITHOUT_ML = """
import json, os, sys

sys.path.insert(0, os.path.join(os.getcwd(), "tests"))
import conftest

ML = ("transformers", "torch", "llm_guard")
for name in [n for n in sys.modules if n.split(".")[0] in ML]:
    del sys.modules[name]
for name in ML:
    sys.modules[name] = None  # importing it is an ImportError
import app

client = app.app.test_client()
client.post("/login", data={"email": conftest.ADMIN_EMAIL, "password": conftest.ADMIN_PASSWORD})
print("RESULT " + json.dumps({
    "health": client.get("/health").status_code,
    "benchmarking": client.get("/benchmarking").status_code,
    "models": client.get("/api/models/status").status_code,
    "scan": client.post("/api/scan/llmguard", json={"prompt": "hi"}).get_json()["error"],
}))
"""

IMPORT_EVERYTHING = """
import importlib, json, os, pkgutil, signal, sys, threading

sys.path.insert(0, os.getcwd())
import guardrails

names = [m.name for m in pkgutil.walk_packages(guardrails.__path__, "guardrails.")]
for name in names:
    importlib.import_module(name)
print("RESULT " + json.dumps({
    "modules": len(names) > 30,
    "ml_loaded": [n for n in ("transformers", "torch", "llm_guard") if n in sys.modules],
    "files": [p for p in (os.environ["INSTANCE_DIR"], os.environ["LOGS_DIR"]) if os.path.exists(p)],
    "threads": threading.active_count(),
    "sigterm_handled": signal.getsignal(signal.SIGTERM) is not signal.SIG_DFL,
}))
"""


def run_python(code, **env):
    done = subprocess.run([sys.executable, "-c", code], cwd=REPO, capture_output=True, text=True,
                          timeout=120, env={**os.environ, **env})
    lines = [line for line in done.stdout.splitlines() if line.startswith("RESULT ")]
    assert lines, done.stderr
    return json.loads(lines[0][len("RESULT "):])


def test_the_app_starts_and_answers_without_the_ml_stack():
    assert run_python(START_WITHOUT_ML) == {
        "health": 200, "benchmarking": 200, "models": 200,
        "scan": "LLM Guard is not installed on this server"}


def test_importing_the_package_starts_nothing(tmp_path):
    result = run_python(IMPORT_EVERYTHING, INSTANCE_DIR=str(tmp_path / "instance"),
                        LOGS_DIR=str(tmp_path / "logs"))
    assert result == {"modules": True, "ml_loaded": [], "files": [], "threads": 1,
                      "sigterm_handled": False}


def test_the_gate_runs_before_the_rate_limiter(app):
    # Otherwise requests without a sign-in could use up somebody's limit.
    hooks = [getattr(hook, "__name__", "") for hook in app.before_request_funcs[None]]
    assert hooks[0] == "enforce_same_origin_and_login" and len(hooks) > 1


def test_files_stay_at_the_repository_root(app):
    assert app.root_path == REPO
    assert app.static_folder == os.path.join(REPO, "static")


def test_every_app_has_its_own_database_and_settings(app, tmp_path):
    other = create_app({
        "GATEWAY_MODE_ENABLED": False, "APP_ORIGINS": ["https://demo.example.com"],
        "SQLALCHEMY_DATABASE_URI": "sqlite:///" + (tmp_path / "other.db").as_posix()})
    with app.app_context():
        save_log_to_db({"id": "one", "timestamp": "2026-01-31 12:00:00", "prompt": "hello"})
        assert Log.query.count() == 1
    with other.app_context():
        assert Log.query.count() == 0
    assert app.config["APP_ORIGINS"] == []
    assert "gateway" not in app.blueprints


WRITE_TO_THE_LOG = """
import json, logging, os
from guardrails import config
from guardrails.factory import create_app

create_app({"GATEWAY_MODE_ENABLED": False})
logging.error("first\\tline\\nsecond \\u26a0")
logging.shutdown()
with open(os.path.join(config.logs_dir, "application.log"), encoding="utf-8") as log:
    print("RESULT " + json.dumps(log.read().splitlines()))
"""


def test_the_log_survives_a_start_and_also_goes_to_the_container_log(tmp_path):
    (tmp_path / "application.log").write_text("why it stopped last time\n", encoding="utf-8")
    done = subprocess.run([sys.executable, "-c", WRITE_TO_THE_LOG], cwd=REPO, capture_output=True,
                          timeout=120, env={**os.environ, "LOGS_DIR": str(tmp_path)})
    output = done.stdout.decode("utf-8", "replace").splitlines()
    saved = json.loads(next(line for line in output if line.startswith("RESULT "))[len("RESULT "):])
    assert saved[0] == "why it stopped last time"
    assert saved[-1].endswith("\tERROR first line second \u26a0")
    assert sum(line.split("\t")[-1].startswith("ERROR first line second") for line in output
               if not line.startswith("RESULT ")) == 1


START_AND_COMPARE = """
import json, sys
sys.path.insert(0, "scripts")
import backup
import app
client = app.app.test_client()
with app.app.app_context():
    database = app.db.engine.url.database
print("RESULT " + json.dumps({"login": client.get("/login").status_code, "database": database,
                              "backup": str(backup.database_path())}))
"""


def template_settings():
    """{name: the value shown} of every line in .env.example, also of those that are off."""
    with open(os.path.join(REPO, ".env.example"), encoding="utf-8") as template:
        return dict(re.findall(r"^#?([A-Z][A-Z0-9_]+)=(.*)$", template.read(), re.M))


def own_folders(tmp_path):
    return {"INSTANCE_DIR": str(tmp_path / "instance"), "LOGS_DIR": str(tmp_path / "logs")}


@pytest.mark.parametrize("empty", ["", "  "])
def test_empty_settings_mean_not_set(tmp_path, empty):
    settings = dict.fromkeys(template_settings(), empty)
    assert len(settings) > 50
    result = run_python(START_AND_COMPARE, **{**settings, **own_folders(tmp_path)})
    database = os.path.join(str(tmp_path), "instance", "demo_logs.db")
    assert os.path.isfile(database) and result["login"] == 200
    assert os.path.samefile(result["database"], database) and os.path.samefile(result["backup"], database)


def test_a_relative_database_is_next_to_the_app_and_in_the_backup(tmp_path):
    """The template shows a path relative to the repository. This one leads to a folder of the test."""
    shown = template_settings()["DB_PATH"]
    assert shown == "instance/demo_logs.db"
    code = ("import json, sys; sys.path[:0] = [%r, %r]; import backup; from guardrails import config;"
            "print('RESULT ' + json.dumps([config.db_path, str(backup.database_path())]))"
            % (REPO, os.path.join(REPO, "scripts")))
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True,
                          timeout=120, env={**os.environ, **own_folders(tmp_path), "DB_PATH": shown,
                                            "DATABASE_URL": ""})
    assert json.loads(done.stdout.strip()[len("RESULT "):]) == [os.path.join(REPO, *shown.split("/"))] * 2


def test_an_absolute_database_path_works_in_a_new_folder(tmp_path):
    wanted = tmp_path / "data" / "my.db"
    result = run_python(START_AND_COMPARE, DB_PATH=str(wanted), DATABASE_URL="", **own_folders(tmp_path))
    assert wanted.is_file() and os.path.samefile(result["backup"], wanted)


def test_the_database_of_an_older_version_is_named(tmp_path, monkeypatch, caplog):
    old = tmp_path / "my.db"
    old.write_bytes(b"")
    monkeypatch.setenv("DB_PATH", "my.db")
    monkeypatch.setattr(database, "instance_dir", str(tmp_path))
    monkeypatch.setattr(database, "db_path", str(tmp_path / "new" / "my.db"))
    database.report_old_database_place("sqlite:///another.db")
    assert "DB_PATH" not in caplog.text
    database.report_old_database_place(database.database_uri)
    assert "DB_PATH now means" in caplog.text and str(old) in caplog.text


def test_a_database_folder_that_cannot_be_made_is_named(tmp_path, caplog):
    (tmp_path / "file").write_text("", encoding="utf-8")
    database.ensure_sqlite_parent_dir("sqlite:///" + (tmp_path / "file" / "x.db").as_posix())
    assert "cannot be created" in caplog.text and "file" in caplog.text


@pytest.mark.parametrize("value, writable, said", [
    ("", True, "FLASK_SECRET_KEY is not set: generated"),
    ("dev_secret_key", True, "published placeholder"),
    ("dev_secret_key", True, "FLASK_SECRET_KEY is not usable: generated"),
    ("too-short", True, "shorter than 32 characters"),
    ("", False, "could not be written"),
])
def test_the_log_says_where_the_session_key_comes_from(tmp_path, monkeypatch, caplog, value, writable, said):
    folder = tmp_path / "instance"
    folder.mkdir() if writable else folder.write_text("", encoding="utf-8")
    monkeypatch.setattr(keys, "instance_dir", str(folder))
    monkeypatch.setenv("FLASK_SECRET_KEY", value)
    key = keys.session_key()
    assert len(key) >= 32 and said in caplog.text and key not in caplog.text
    if writable:
        caplog.set_level("INFO")
        monkeypatch.delenv("FLASK_SECRET_KEY")
        assert keys.session_key() == key and "Using the session key from" in caplog.text


def test_a_relative_log_folder_is_next_to_the_app(tmp_path):
    code = "import json; from guardrails import config; print('RESULT ' + json.dumps(config.logs_dir))"
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True,
                          timeout=120, env={**os.environ, "LOGS_DIR": "logs", "PYTHONPATH": REPO})
    assert json.loads(done.stdout.strip()[len("RESULT "):]) == os.path.join(REPO, "logs")


def test_health_tells_the_version(client, monkeypatch):
    assert client.get("/health").get_json()["version"] == "dev"
    monkeypatch.setenv("APP_VERSION", "abc1234")
    assert client.get("/health").get_json()["version"] == "abc1234"
