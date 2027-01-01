"""Starting the app: what it must not need, and what it must not do."""

import json
import os
import subprocess
import sys

START_WITHOUT_ML = """
import json, os, sys

sys.path.insert(0, os.path.join(os.environ["CHECK_REPO"], "tests"))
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


def test_the_app_starts_and_answers_without_the_ml_stack():
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    done = subprocess.run(
        [sys.executable, "-c", START_WITHOUT_ML], cwd=repo, capture_output=True, text=True,
        timeout=120, env={**os.environ, "CHECK_REPO": repo})
    lines = [line for line in done.stdout.splitlines() if line.startswith("RESULT ")]
    assert lines, done.stderr
    assert json.loads(lines[0][len("RESULT "):]) == {
        "health": 200, "benchmarking": 200, "models": 200,
        "scan": "LLM Guard is not installed on this server"}
