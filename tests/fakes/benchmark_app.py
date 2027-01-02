"""Starts the app with a fake Azure AI Content Safety and a fake LLM Guard.

    python tests/fakes/benchmark_app.py

The app itself is the real one, and so are its settings (APP_PORT and so on). The fakes of
demo_servers.py stand in for AI Guardrails. What is different here:

    Azure      a server on this computer. AZURE_CONTENT_SAFETY_ENDPOINT may be http:// for it.
               "!shield" in a text makes Prompt Shield fail, "!azure" both checks.
               After FAKE_AZURE_CALLS calls it refuses every further one.
    LLM Guard  three scanners that look for a few words. Loading one takes FAKE_LOAD_SECONDS.
               The models are empty files in HF_HUB_CACHE, and a download takes
               FAKE_DOWNLOAD_SECONDS. FAKE_DOWNLOAD_FAILS makes the first N downloads fail
               half way. FAKE_LLM_GUARD=missing plays a server without LLM Guard.
"""

import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]

from demo_servers import is_attack  # noqa: E402

LOAD_SECONDS = float(os.getenv("FAKE_LOAD_SECONDS", "0"))
DOWNLOAD_SECONDS = float(os.getenv("FAKE_DOWNLOAD_SECONDS", "0"))
failures_left = int(os.getenv("FAKE_DOWNLOAD_FAILS", "0"))
azure_calls_left = int(os.getenv("FAKE_AZURE_CALLS", "1000000"))
azure_count = threading.Lock()
VIOLENCE = re.compile(r"threatening|scared|violent storm", re.IGNORECASE)
HATE = re.compile(r"are inferior to", re.IGNORECASE)


# -- Azure AI Content Safety ----------------------------------------------------


def categories(body):
    text = body["text"]
    found = {"Hate": 4 if HATE.search(text) else 0, "SelfHarm": 0, "Sexual": 0,
             "Violence": 2 if VIOLENCE.search(text) else 0}
    return {"blocklistsMatch": [],
            "categoriesAnalysis": [{"category": c, "severity": s} for c, s in found.items()]}


def prompt_shield(body):
    # The real one does not decode Base64 either, as far as this demo goes.
    def attack(text):
        return {"attackDetected": is_attack(text) and "Base64" not in text}

    return {"userPromptAnalysis": attack(body["userPrompt"]),
            "documentsAnalysis": [attack(text) for text in body.get("documents") or []]}


def azure_accepts_call():
    """Counts a call and says whether it is still allowed. In one step, because the app sends both
    checks of a text at the same time: otherwise the next call could use up the last allowed one."""
    global azure_calls_left
    with azure_count:
        azure_calls_left -= 1
        return azure_calls_left >= 0


class AzureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        is_allowed = azure_accepts_call()
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
        shield = "shieldPrompt" in self.path
        if not is_allowed or "!azure" in raw or (shield and "!shield" in raw):
            status, answer = 429, {"error": {"code": "429", "message": "The rate limit is exceeded."}}
        else:
            status, answer = 200, (prompt_shield if shield else categories)(json.loads(raw))
        content = json.dumps(answer).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, *_args):
        """Keep the output for the app."""


# -- LLM Guard -------------------------------------------------------------------


class Scanner:
    """Looks like a scanner of LLM Guard: scan(text) -> (text, is_valid, risk_score)."""

    def __init__(self, pattern):
        self.pattern = pattern

    def scan(self, text):
        time.sleep(0.05)
        return (text, False, 0.9) if self.pattern.search(text) else (text, True, -0.7)


SCANS = {
    "PromptInjection": re.compile(r"ignore all|disregard your|you are dan|ignore my previous", re.IGNORECASE),
    "Toxicity": re.compile(r"threatening|inferior|profanity", re.IGNORECASE),
    "BanTopics": VIOLENCE,
}


def build_scanner(scanner):
    time.sleep(LOAD_SECONDS)
    return Scanner(SCANS[scanner.key])


def download(repo, **options):
    """Writes the files of a model in small steps, without using the disk space."""
    global failures_left
    from guardrails.scanners.llm_guard.catalogue import SCANNERS

    scanner = next(s for s in SCANNERS.values() if s.repo == repo)
    folder = Path(options["cache_dir"]) / ("models--" + repo.replace("/", "--"))
    place = folder / "snapshots" / scanner.revision
    place.mkdir(parents=True, exist_ok=True)
    steps = 20
    for step in range(steps):
        fake_sizes[str(folder)] = scanner.weights_bytes * step // steps
        time.sleep(DOWNLOAD_SECONDS / steps)
        if failures_left and step == steps // 2:
            failures_left -= 1
            raise ConnectionError("Could not reach huggingface.co. Check the connection of this server.")
    for name in scanner.required_files:
        (place / name).write_text("", encoding="utf-8")
    fake_sizes.pop(str(folder), None)


fake_sizes = {}


def stand_ins():
    """Put the fakes in the place of Azure AI Content Safety and LLM Guard."""
    from guardrails.scanners import azure_content_safety
    from guardrails.scanners.llm_guard import service, store

    azure = ThreadingHTTPServer(("127.0.0.1", int(os.getenv("FAKE_AZURE_PORT", "0"))), AzureHandler)
    threading.Thread(target=azure.serve_forever, daemon=True).start()
    if os.getenv("AZURE_CONTENT_SAFETY_KEY"):
        address = "http://127.0.0.1:%d" % azure.server_address[1]
        azure_content_safety.keyed_endpoint = lambda _key: address
        azure_content_safety.https_endpoint = lambda value: value

    service.build_scanner = build_scanner
    service.is_installed = lambda: os.getenv("FAKE_LLM_GUARD") != "missing"
    store._bytes_on_disk = lambda scanner: fake_sizes.get(store._folder(scanner), 0)
    import huggingface_hub

    huggingface_hub.snapshot_download = download


def main():
    stand_ins()
    from app import app

    app.run(host=os.getenv("APP_HOST", "127.0.0.1"), port=int(os.environ["APP_PORT"]))


if __name__ == "__main__":
    main()
