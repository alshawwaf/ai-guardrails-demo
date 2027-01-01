"""The app for the pictures of the documents: `python tests/e2e/still_app.py` in place of
`python app.py`. Its clock stands still, and a call to a fake server always seems to take the
same time. Real durations would differ in every picture, and say nothing about the real services.
Everything else is the real app."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import zlib
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests" / "fakes")]

import requests  # noqa: E402
from still_clock import MOMENT, StillDatetime  # noqa: E402

# Part of an address, the shortest time of a call in ms, and how much longer it can be.
CALLS = (("/guard", 110, 70), ("/chat", 640, 500), ("", 30, 20))
# Modules that measure a time or note a moment for the pages. Sign-ins keep the real clock.
TIMED = ("guardrails.outbound", "guardrails.pipeline", "guardrails.readiness", "guardrails.batch", "guardrails.benchmark.jobs")
BENCHMARK_MS = {"guardrails": 140, "azure": 190, "llmguard": 320}


class StillTime:
    """Stands in for the module time. Its time() stands still, and its perf_counter() moves only with a call, and by one
    millisecond each time somebody looks at it."""

    def __init__(self):
        self._thread = threading.local()

    def __getattr__(self, name):
        return getattr(time, name)

    def time(self):
        return MOMENT.timestamp()

    def perf_counter(self):
        return self.advance(1)

    def advance(self, ms):
        self._thread.now = getattr(self._thread, "now", 0) + ms
        return self._thread.now / 1000


def _steady(call, clock):
    """requests.get or requests.post. How long it took depends only on what was sent."""
    def send(url, **options):
        answer = call(url, **options)
        shortest, more = next((ms, more) for part, ms, more in CALLS if part in url)
        body = json.dumps(options.get("json"), sort_keys=True).encode("utf-8")
        clock.advance(shortest + zlib.crc32(body) % more)
        return answer
    return send


def _modules():
    return [module for name, module in list(sys.modules.items()) if name.split(".")[0] == "guardrails"]


def stop_the_clock():
    clock = StillTime()
    requests.get, requests.post = _steady(requests.get, clock), _steady(requests.post, clock)
    for module in _modules():
        if getattr(module, "datetime", None) is datetime:
            module.datetime = StillDatetime
        if module.__name__ in TIMED:
            module.time = clock

    from guardrails.scanners import result

    def add_time(found, _started):
        ms = BENCHMARK_MS[found["vendor_id"]]
        return {**found, "execution_time": ms / 1000, "ms": ms}

    result.add_time = add_time


def main():
    if os.getenv("AZURE_CONTENT_SAFETY_KEY"):
        from benchmark_app import stand_ins

        stand_ins()
    from app import app  # loads every module, so it comes before the clock

    stop_the_clock()
    app.run(host=os.environ["APP_HOST"], port=int(os.environ["APP_PORT"]))


if __name__ == "__main__":
    main()
