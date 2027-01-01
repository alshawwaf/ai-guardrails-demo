"""Starts the real app (`python app.py`) for the browser tests and for capture.py.

Every start has its own temporary folder for the database, keys and logs, and a made-up
administrator. Settings of the developer's shell and .env are not used, and no model server is
reachable, so nothing leaves this computer.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
START_SECONDS = 180  # the first import of the machine learning packages is slow

# Settings of the app by the start of their name. They must not reach the test app.
APP_SETTINGS = (
    "AIGUARD_", "ANTHROPIC_", "APP_", "AZURE_", "CORS_", "DATABASE_", "DB_", "DEFAULT_", "DEMO_", "FLASK_",
    "FRAME_", "GATEWAY_", "GEMINI_", "GOOGLE_", "INSTANCE_", "LAKERA_", "LLM_", "LOG", "OLLAMA_", "OPENAI_",
    "RATE_", "REDIS_", "SESSION_", "SETTINGS_", "TRUSTED_",
)


@dataclass(frozen=True)
class RunningApp:
    url: str
    email: str
    password: str
    database: Path | None = None  # the SQLite file, for a test that needs runs of another age


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def app_environment(folder, port, email, password):
    env = {name: value for name, value in os.environ.items() if not name.upper().startswith(APP_SETTINGS)}
    env.update(
        PYTHON_DOTENV_DISABLED="1",
        APP_HOST="127.0.0.1",
        APP_PORT=str(port),
        INSTANCE_DIR=str(folder / "instance"),
        LOGS_DIR=str(folder / "logs"),
        DATABASE_URL="sqlite:///" + (folder / "e2e.db").as_posix(),
        AIGUARD_HOME=str(folder / "aiguard"),
        FLASK_SECRET_KEY=secrets.token_hex(32),
        DEFAULT_ADMIN_EMAIL=email,
        DEFAULT_ADMIN_PASSWORD=password,
        GATEWAY_MODE_ENABLED="true",
        OLLAMA_API_URL="http://127.0.0.1:9",  # nothing listens there
        OLLAMA_CONTAINER_HOST="127.0.0.1",
        HF_HUB_OFFLINE="1",
    )
    return env


def _wait_until_ready(process, url, output):
    deadline = time.monotonic() + START_SECONDS
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        with contextlib.suppress(OSError, urllib.error.URLError):
            with urllib.request.urlopen(url + "/health", timeout=5):
                return
        time.sleep(0.25)
    raise RuntimeError("The app did not start:\n" + output.read_text(encoding="utf-8", errors="replace")[-4000:])


def _delete(folder):
    """Python of a virtual environment on Windows is two processes, and the second one
    holds the files open a moment longer."""
    for _ in range(50):
        shutil.rmtree(folder, ignore_errors=True)
        if not folder.exists():
            return
        time.sleep(0.2)


@contextlib.contextmanager
def running_app(port=None, environment=None, script="app.py"):
    """Yield a RunningApp, and stop the process and delete its data afterwards.

    ``environment`` adds settings, such as FakeServers().environment of tests/fakes.
    ``script`` starts the app in place of app.py, such as still_app.py.
    """
    folder = Path(tempfile.mkdtemp(prefix="guardrails-e2e-"))
    app = RunningApp("http://127.0.0.1:%d" % (port or free_port()), "e2e@example.com", secrets.token_urlsafe(18),
                     folder / "e2e.db")
    output = folder / "output.txt"
    env = app_environment(folder, app.url.rsplit(":", 1)[1], app.email, app.password)
    env.update(environment or {})
    with output.open("wb") as stream:
        process = subprocess.Popen([sys.executable, script], cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT)
    try:
        _wait_until_ready(process, app.url, output)
        yield app
    finally:
        process.terminate()
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        _delete(folder)
