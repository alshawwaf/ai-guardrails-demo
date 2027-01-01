"""Starting the app: what it needs, what it does, and what an import must not do."""

import json
import os
import subprocess
import sys

from guardrails.factory import create_app
from guardrails.models import Log
from guardrails.runs.store import save_log_to_db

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


def test_a_relative_log_folder_is_next_to_the_app(tmp_path):
    code = "import json; from guardrails import config; print('RESULT ' + json.dumps(config.logs_dir))"
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True,
                          timeout=120, env={**os.environ, "LOGS_DIR": "logs", "PYTHONPATH": REPO})
    assert json.loads(done.stdout.strip()[len("RESULT "):]) == os.path.join(REPO, "logs")


def test_health_tells_the_version(client, monkeypatch):
    assert client.get("/health").get_json()["version"] == "dev"
    monkeypatch.setenv("APP_VERSION", "abc1234")
    assert client.get("/health").get_json()["version"] == "abc1234"
