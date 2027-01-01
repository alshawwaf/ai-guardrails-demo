"""Run many scenarios one after the other, and compare the results with what they expect.

Every scenario becomes a normal playground run with its own trace in Logs.
"""

import logging
import threading
import time
import uuid
from statistics import median_low

from guardrails import expectation
from guardrails.jobs import JobList, iso_time
from guardrails.pipeline import run_guarded
from guardrails.runs.store import runs_of_job, store_run
from guardrails.trace import RunReport

EXTENSION = "scenario_batches"
# After this many failed scans in a row the rest would fail too, each after its timeout.
STOP_AFTER_FAILED_SCANS = 3


class Batches(JobList):
    """The batches of one app."""

    def start(self, requests, guard, pause=0):
        """Run RunRequests that each have a scenario. ``pause``: seconds between two runs,
        for a provider that allows few requests per minute."""
        return self.run(_Batch(self.app, requests, guard, pause))


class _Batch:
    def __init__(self, app, requests, guard, pause):
        self.id = uuid.uuid4().hex
        self._app = app
        self._requests = requests
        self._guard = guard
        self._pause = pause
        self._started = time.time()
        self._finished = None
        self._cancelled = threading.Event()
        self._go_on = threading.Event()  # cleared while the batch is paused
        self._go_on.set()
        self._scanning = False  # a run is on its way
        self._lock = threading.Lock()
        self._entries = []  # log entries, in the order of the requests
        self._saved = []
        self._problem = None  # why it stopped early, and the structured error of the last scan
        self._problem_error = None

    def start(self):
        threading.Thread(target=self._work, daemon=True, name="scenario-batch").start()

    def is_running(self):
        return self._finished is None

    def cancel(self):
        """Stop after the run that is on its way."""
        with self._lock:  # so that a pause at the same moment cannot win
            self._cancelled.set()
            self._go_on.set()

    def pause(self):
        """Wait after the run that is on its way, until resume() or cancel()."""
        with self._lock:
            if not self._cancelled.is_set():
                self._go_on.clear()

    def resume(self):
        self._go_on.set()

    def _may_go_on(self, index):
        """Wait until the next run may start. False when there is no next run."""
        if index:
            self._cancelled.wait(self._pause)
        self._go_on.wait()
        return not self._cancelled.is_set()

    def _work(self):
        try:
            for index, request in enumerate(self._requests):
                if not self._may_go_on(index):
                    break
                self._scanning = True
                with self._app.app_context():
                    entry = self._run(index, request)
                    saved = store_run(entry)
                with self._lock:
                    self._entries.append(entry)
                    self._saved.append(saved)
                    self._scanning = False
                if self._scans_keep_failing():
                    self._problem = "Stopped after %d failed scans in a row: %s" % (
                        STOP_AFTER_FAILED_SCANS, entry["error"])
                    self._problem_error = _scan_error(entry)
                    break
        except Exception:
            logging.exception("A batch of scenarios stopped")
            self._problem = "Stopped by an error. The application log has the details."
        finally:
            self._finished = time.time()

    def _run(self, index, request):
        report = RunReport(run_guarded(request, self._guard))
        entry = report.log_entry()
        entry["request"]["batch"] = {
            "id": self.id, "index": index, "inputs": len(self._requests),
            "scan_ms": _scan_ms(report.trace["stages"]),
            "found": _found(report.trace["stages"])}
        return entry

    def _scans_keep_failing(self):
        last = self._entries[-STOP_AFTER_FAILED_SCANS:]
        return len(last) == STOP_AFTER_FAILED_SCANS and all(
            entry["verdict"] == "scan_error" for entry in last)

    def _is_waiting(self):
        return not self._go_on.is_set()

    def snapshot(self):
        """The batch as JSON, at any moment."""
        running = self.is_running()  # first: a batch that has finished adds no entries
        with self._lock:
            entries, saved = list(self._entries), list(self._saved)
            scanning = self._scanning
        items = [item_of(entry, kept) for entry, kept in zip(entries, saved, strict=True)]
        for index in range(len(entries), len(self._requests)):
            waiting = "pending" if running and not self._cancelled.is_set() else "not_run"
            first = running and index == len(entries) and (scanning or not self._is_waiting())
            items.append(_waiting_item(self._requests[index].scenario, "running" if first else waiting))
        if running:
            state = "paused" if self._is_waiting() else "running"
        elif self._problem:
            state = "stopped"
        else:
            state = "cancelled" if len(entries) < len(self._requests) else "done"
        request = self._requests[0]
        return _as_json(self.id, state, self._started, self._finished, items, {
            "mode": "scan_only" if request.scan_only else "full",
            "provider": None if request.scan_only else request.provider,
            "model": None if request.scan_only else request.model,
            "on_personal_data": "mask" if request.mask_personal_data else "block",
        }, self._problem, problem_error=self._problem_error)


def _scan_error(entry):
    return next(s["error"] for s in entry["trace"]["stages"] if s["status"] == "error")


def _scan_ms(stages):
    times = [s["ms"] for s in stages if s["kind"] == "guard" and s["ms"] is not None]
    return sum(times) if times else None


def _found(stages):
    """The full type of everything that was found, once each. The short names of
    attack_vectors do not tell pii/custom from moderated_content/custom."""
    return list(dict.fromkeys(
        detector["type"] for stage in stages for detector in stage.get("detectors") or []
        if detector["detected"]))


_ITEM_FIELDS = ("id", "title", "group", "category", "direction", "expect", "threat_kind", "requires")


def item_of(run, saved=True):
    """A finished item, from a log entry or from a saved run."""
    scenario = run["request"]["scenario"]
    return {
        **{name: scenario[name] for name in _ITEM_FIELDS},
        "prompt": run["prompt"],
        "state": "done",
        "verdict": run["verdict"],
        "outcome": scenario["outcome"],
        "attack_vectors": run["attack_vectors"],
        "found": run["request"]["batch"].get("found", run["attack_vectors"]),
        "total_ms": run["total_ms"],
        "scan_ms": run["request"]["batch"]["scan_ms"],
        "error": run["error"],
        "run_id": run["id"] if saved else None,
        "saved": saved,
    }


def _waiting_item(scenario, state):
    return {**{name: scenario[name] for name in (*_ITEM_FIELDS, "prompt")}, "state": state,
            "verdict": None, "outcome": None, "attack_vectors": [], "found": [], "total_ms": None,
            "scan_ms": None, "error": None, "run_id": None, "saved": None}


def saved_batch(batch_id):
    """A batch read back from its saved runs, or None."""
    runs = runs_of_job("playground", "batch", batch_id)
    if not runs:
        return None
    rows = [run.to_dict() for run in runs]
    request = rows[0]["request"]
    times = [run.timestamp.timestamp() for run in runs]
    state = "done" if len(rows) == request["batch"]["inputs"] else "incomplete"
    return _as_json(batch_id, state, min(times), max(times), [item_of(row) for row in rows], {
        "mode": request["mode"],
        "provider": rows[0]["provider"],
        "model": request["model_name"] if rows[0]["provider"] else None,
        "on_personal_data": request["on_personal_data"],
    }, None, total=request["batch"]["inputs"])


def _as_json(batch_id, state, started, finished, items, options, problem, problem_error=None, total=None):
    done = [item for item in items if item["state"] == "done"]
    # The time until an error says nothing about the time of a scan.
    times = [item["scan_ms"] for item in done
             if item["scan_ms"] is not None and item["verdict"] != "scan_error"]
    return {
        "id": batch_id,
        "state": state,
        "problem": problem,
        "problem_error": problem_error,
        "started_at": iso_time(started),
        "finished_at": iso_time(finished),
        **options,
        "progress": {"done": len(done), "total": total or len(items)},
        "items": items,
        "summary": {**expectation.totals(done),
                    # median_low: the same rule as the Dashboard (runs/timing.py).
                    "median_scan_ms": median_low(times) if times else None},
    }
