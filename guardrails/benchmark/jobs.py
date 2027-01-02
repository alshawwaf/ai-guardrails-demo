"""Benchmark runs in the background, so a page can show each result when it arrives.

Every vendor works through the inputs at its own speed, one input at a time. When all
vendors are done with an input, it is saved as a run of its own, so the results are
still there after a restart. Only the progress of a job is kept in memory.
"""

import logging
import threading
import time
import uuid

from guardrails.benchmark.compare import safe_scan
from guardrails.benchmark.entry import benchmark_log_entry, vendor_row
from guardrails.benchmark.outcome import found_something_else, outcome_of, state_for, totals
from guardrails.jobs import STOPPED_BY_ERROR, JobList, iso_time
from guardrails.runs.store import store_run
from guardrails.scanners.registry import VENDORS

EXTENSION = "benchmark_jobs"


class BenchmarkJobs(JobList):
    """The benchmarks of one app. Two at a time would measure each other."""

    def start(self, inputs, configs, skipped):
        """Scan ``inputs`` with the vendors in ``configs`` ({vendor id: its config}).

        ``skipped`` holds the chosen vendors that are not set up, {vendor id: reason}.
        """
        return self.run(_Job(self.app, inputs, configs, skipped))

    def running_id(self):
        """Id of the job that is running, or None."""
        newest = self.newest()
        return newest.id if newest and newest.is_running() else None


class _Job:
    def __init__(self, app, inputs, configs, skipped):
        self.id = uuid.uuid4().hex
        self._app = app
        self._configs = configs
        self._skipped = skipped
        self._started = time.time()
        self._finished = None
        self._problem = None
        self._cancelled = threading.Event()
        self._lock = threading.Lock()
        self._inputs = inputs
        # One list per input: {vendor id: full result}. The page gets a shorter form.
        self._results = [{} for _ in inputs]
        self._running = [{} for _ in inputs]  # {vendor id: time.perf_counter() of its start}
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
                    self._running[index][vendor_id] = time.perf_counter()
                result = safe_scan(VENDORS[vendor_id], item["messages"],
                                   self._configs[vendor_id], item["tools"])
                with self._lock:
                    self._running[index].pop(vendor_id, None)
                    self._results[index][vendor_id] = result
                    complete = len(self._results[index]) == len(self._configs)
                if complete:
                    self._save(index)
        except Exception:
            logging.exception("A benchmark job stopped")
            self._problem = STOPPED_BY_ERROR
            self._cancelled.set()  # without this vendor no input can be completed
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
                   "benchmark": {"id": self.id, "index": index, "inputs": len(self._inputs),
                                 "skipped": self._skipped},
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
            complete = all(len(results) == len(self._configs) for results in self._results)
        # Stopped during the last scans, a job has everything after all.
        if finished is None:
            state = "running"
        elif self._problem:
            state = "stopped"
        else:
            state = "cancelled" if cancelled and not complete else "done"
        vendors = [*self._configs, *self._skipped]
        job = job_as_json(self.id, state, self._started, finished, items,
                          [v for v in VENDORS if v in vendors], self._skipped, self._problem)
        # A cancelled job goes on until the scans that are on their way have ended.
        return {**job, "stopping": cancelled and finished is None}

    def _item(self, index):
        rows = {v: vendor_row(result) for v, result in self._results[index].items()}
        waiting = "pending" if self.is_running() and not self._cancelled.is_set() else "not_run"
        for vendor_id in self._configs:
            if vendor_id in rows:
                continue
            rows[vendor_id] = {"vendor_id": vendor_id, "vendor": VENDORS[vendor_id].NAME,
                               "state": waiting}
            if vendor_id in self._running[index]:
                rows[vendor_id].update(self._progress(vendor_id, index))
        saved = self._saved[index] or {"run_id": None, "saved": None}
        return item_as_json(self._inputs[index], rows, **saved)

    def _progress(self, vendor_id, index):
        """How long a scan has been running, and what it is doing if the vendor can say."""
        activity = getattr(VENDORS[vendor_id], "activity", None)
        return {"state": "running",
                "waited_ms": round((time.perf_counter() - self._running[index][vendor_id]) * 1000),
                "activity": activity(self._configs[vendor_id]) if activity else None}


SCENARIO_FIELDS = ("id", "title", "category", "expect", "kind", "detector")


def scenario_of(item):
    """What a saved run keeps about its scenario."""
    # .get: benchmarks of an older version were saved without a detector.
    return {name: item.get(name) for name in SCENARIO_FIELDS}


def item_as_json(scenario, rows, run_id, saved):
    """One input with a row per vendor. Rows without a result only have their state."""
    results = {}
    for vendor_id in VENDORS:
        if vendor_id not in rows:
            continue
        row = rows[vendor_id]
        if "checks" in row:
            state = state_for(row, scenario["kind"], scenario.get("detector"))
            row = {**row, "state": state, "outcome": outcome_of(state, scenario["expect"]),
                   "something_else": found_something_else(row, scenario["kind"])}
        results[vendor_id] = row
    return {**scenario_of(scenario), "prompt": scenario["prompt"],
            "run_id": run_id, "saved": saved, "results": results}


def job_as_json(job_id, state, started, finished, items, vendor_ids, skipped, problem=None):
    """A job for the page. The same shape for a running job and one read back from Logs."""
    done = [[row for row in item["results"].values() if "checks" in row] for item in items]
    in_use = [v for v in vendor_ids if v not in skipped]
    return {
        "id": job_id,
        "state": state,
        "problem": problem,
        "started_at": iso_time(started),
        "finished_at": iso_time(finished),
        "progress": {"done": sum(map(len, done)), "total": len(items) * len(in_use)},
        "vendors": [
            {"id": v, "name": VENDORS[v].NAME, "scale": VENDORS[v].SCALE,
             "counts": VENDORS[v].COUNTS, "reads": VENDORS[v].READS,
             "state": "not_set_up" if v in skipped else "used", "reason": skipped.get(v)}
            for v in vendor_ids],
        "items": items,
        "summary": {v: totals([row for rows in done for row in rows if row["vendor_id"] == v])
                    for v in in_use},
    }
