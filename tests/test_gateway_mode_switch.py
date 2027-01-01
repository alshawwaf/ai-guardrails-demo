"""GATEWAY_MODE_ENABLED: Gateway Mode is off unless the operator turns it on.

conftest.py turns it on for the test process, and the app reads the setting
once at start, so "off" is checked in a second Python process.
"""

import json
import os
import subprocess
import sys

import pytest

CHECK_APP = """
import json, os, signal, sys, threading

sys.path.insert(0, os.path.join(os.environ["CHECK_REPO"], "tests"))
import conftest

conftest.install_stubs(force_ml=True)  # the real transformers takes seconds to load
value = os.environ["CHECK_VALUE"]
os.environ.pop("GATEWAY_MODE_ENABLED")
if value:
    os.environ["GATEWAY_MODE_ENABLED"] = value
import app

from guardrails.providers import ollama

ollama.list_models = lambda: []
client = app.app.test_client()
anonymous = client.get("/gateway/").status_code
client.post("/login", data={"email": conftest.ADMIN_EMAIL, "password": conftest.ADMIN_PASSWORD})
pages = {}
for path in ("/", "/playground", "/dashboard", "/logs", "/benchmarking", "/settings", "/apidocs/"):
    response = client.get(path)
    pages[path] = [response.status_code, "Gateway Mode" in response.get_data(as_text=True)]
print("RESULT " + json.dumps({
    "anonymous": anonymous,
    "gateway": client.get("/gateway/").status_code,
    "gateway_api": client.get("/gateway/api/status").status_code,
    "pages": pages,
    "logout": client.get("/logout").status_code,
    "reaper": "aiguard-web-reaper" in [t.name for t in threading.enumerate()],
    "routes_imported": "gateway_mode.routes" in sys.modules,
    "sigterm_handled": signal.getsignal(signal.SIGTERM) is not signal.SIG_DFL,
}))
"""


def start_app(value):
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    done = subprocess.run(
        [sys.executable, "-c", CHECK_APP], cwd=repo, capture_output=True, text=True, timeout=120,
        env={**os.environ, "CHECK_REPO": repo, "CHECK_VALUE": value},
    )
    lines = [line for line in done.stdout.splitlines() if line.startswith("RESULT ")]
    assert lines, done.stderr
    return json.loads(lines[0][len("RESULT "):])


@pytest.mark.parametrize("value", ["", "false"])
def test_gateway_mode_is_off_by_default(value):
    result = start_app(value)
    assert result["anonymous"] == 302  # the sign-in gate still answers first
    assert result["gateway"] == 404 and result["gateway_api"] == 404
    assert result["pages"] == {path: [200, False] for path in result["pages"]}
    assert result["logout"] == 302
    assert result["reaper"] is False and result["routes_imported"] is False
    assert result["sigterm_handled"] is True


def test_gateway_mode_can_be_switched_on():
    result = start_app("true")
    assert result["gateway"] in (200, 302) and result["gateway_api"] == 200
    assert result["pages"] == {path: [200, True] for path in result["pages"]}
    assert result["reaper"] is True and result["sigterm_handled"] is True
