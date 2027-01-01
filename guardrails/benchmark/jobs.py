"""Benchmark runs in the background, so a page can show each result when it arrives.

Every vendor works through the inputs at its own speed, one input at a time. When all
vendors are done with an input, it is saved as a run of its own, so the results are
still there after a restart. Only the progress of a job is kept in memory.
"""

import logging
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime

from guardrails.benchmark.compare import safe_scan
from guardrails.benchmark.entry import benchmark_log_entry, vendor_row
from guardrails.benchmark.outcome import outcome_of, state_for, totals
from guardrails.runs.store import store_run
from guardrails.scanners.registry import VENDORS

JOBS_KEPT = 10
EXTENSION = "benchmark_jobs"


class JobIsRunning(Exception):
    """Only one job runs at a time, or the vendors would measure each other."""


class BenchmarkJobs:
    """The jobs of one app."""

    def __init__(self, app):
        self._app = app
        self._lock = threading.Lock()
        self._jobs = OrderedDict()

    def start(self, inputs, configs, skipped):
        """Scan ``inputs`` with the vendors in ``configs`` ({vendor id: its config}).

        ``skipped`` holds the chosen vendors that are not set up, {vendor id: reason}.
        """
        with self._lock:
            if any(job.is_running() for job in self._jobs.values()):
                raise JobIsRunning
            job = _Job(self._app, inputs, configs, skipped)
            self._jobs[job.id] = job
            while len(self._jobs) > JOBS_KEPT:
                self._jobs.popitem(last=False)
        job.start()
        return job

    def find(self, job_id):
        with self._lock:
            return self._jobs.get(job_id)

    def newest(self):
        with self._lock:
            return next(reversed(self._jobs.values()), None)


class _Job:
    def __init__(self, app, inputs, configs, skipped):
        self.id = uuid.uuid4().hex
        self._app = app
        self._configs = configs
        self._skipped = skipped
        self._started = time.time()
        self._finished = None
        self._cancelled = threading.Event()
        self._lock = threading.Lock()
        self._inputs = inputs
        # One list per input: {vendor id: full result}. The page gets a shorter form.
        self._results = [{} for _ in inputs]
        self._running = [set() for _ in inputs]
        self._saved = [None for _ in inputs]  # {"run_id", "saved"} once it is stored
        self._workers_left = len(configs)

    def start(self):
        for vendor_id in self._configs:
            threading.Thread(target=self._work, args=(vendor_id,), daemon=True,
                             name="benchmark-" + vendor_id).start()

    def is_running(self):
        return self._finished is None

    def cancel(self):
        """Stop after the scans that are on their way."""
        self._cancelled.set()

    def _work(self, vendor_id):
        try:
            for index, item in enumerate(self._inputs):
                if self._cancelled.is_set():
                    break
                with self._lock:
                    self._running[index].add(vendor_id)
                result = safe_scan(VENDORS[vendor_id], item["messages"], self._configs[vendor_id])
                with self._lock:
                    self._running[index].discard(vendor_id)
                    self._results[index][vendor_id] = result
                    complete = len(self._results[index]) == len(self._configs)
                if complete:
                    self._save(index)
        except Exception:
            logging.exception("A benchmark job stopped")
        finally:
            with self._lock:
                self._workers_left -= 1
                if self._workers_left == 0:
                    self._finished = time.time()

    def _save(self, index):
        item = self._inputs[index]
        # The order of the vendors, not the order in which they answered.
        results = [self._results[index][v] for v in VENDORS if v in self._results[index]]
        request = {"prompt": item["prompt"], "messages": item["messages"],
                   "benchmark": {"id": self.id, "index": index, "inputs": len(self._inputs)},
                   "scenario": scenario_of(item)}
        entry = benchmark_log_entry(item["prompt"], results, request)
        with self._app.app_context():
            saved = store_run(entry)
        with self._lock:
            self._saved[index] = {"run_id": entry["id"] if saved else None, "saved": saved}

    def snapshot(self):
        """The job as JSON, at any moment."""
        with self._lock:
            items = [self._item(index) for index in range(len(self._inputs))]
            finished = self._finished
            cancelled = self._cancelled.is_set()
        state = "running" if finished is None else ("cancelled" if cancelled else "done")
        vendors = [*self._configs, *self._skipped]
        return job_as_json(self.id, state, self._started, finished, items,
                           [v for v in VENDORS if v in vendors], self._skipped)

    def _item(self, index):
        rows = {v: vendor_row(result) for v, result in self._results[index].items()}
        waiting = "pending" if self.is_running() and not self._cancelled.is_set() else "not_run"
        for vendor_id in self._configs:
            if vendor_id not in rows:
                running = vendor_id in self._running[index]
                rows[vendor_id] = {"vendor_id": vendor_id, "vendor": VENDORS[vendor_id].NAME,
                                   "state": "running" if running else waiting}
        saved = self._saved[index] or {"run_id": None, "saved": None}
        return item_as_json(self._inputs[index], rows, **saved)


def scenario_of(item):
    return {name: item[name] for name in ("id", "title", "category", "expect", "kind")}


def item_as_json(scenario, rows, run_id, saved):
    """One input with a row per vendor. Rows without a result only have their state."""
    results = {}
    for vendor_id in VENDORS:
        if vendor_id not in rows:
            continue
        row = rows[vendor_id]
        if "checks" in row:
            state = state_for(row, scenario["kind"])
            row = {**row, "state": state, "outcome": outcome_of(state, scenario["expect"])}
        results[vendor_id] = row
    return {**scenario_of(scenario), "prompt": scenario["prompt"],
            "run_id": run_id, "saved": saved, "results": results}


def job_as_json(job_id, state, started, finished, items, vendor_ids, skipped):
    done = [[row for row in item["results"].values() if "checks" in row] for item in items]
    in_use = [v for v in vendor_ids if v not in skipped]
    return {
        "id": job_id,
        "state": state,
        "started_at": _iso(started),
        "finished_at": _iso(finished),
        "progress": {"done": sum(map(len, done)), "total": len(items) * len(in_use)},
        "vendors": [
            {"id": v, "name": VENDORS[v].NAME, "scale": VENDORS[v].SCALE,
             "state": "not_set_up" if v in skipped else "used", "reason": skipped.get(v)}
            for v in vendor_ids],
        "items": items,
        "summary": {v: totals([row for rows in done for row in rows if row["vendor_id"] == v])
                    for v in in_use},
    }


def _iso(seconds):
    if seconds is None:
        return None
    return datetime.fromtimestamp(seconds).astimezone().isoformat(timespec="seconds")
