"""A finished benchmark job, read back from its saved runs."""

import re

from sqlalchemy import Text, cast

from guardrails.benchmark.entry import rows_of_run
from guardrails.benchmark.jobs import item_as_json, job_as_json
from guardrails.models import Log
from guardrails.runs.store import benchmark_runs


def saved_job(job_id):
    """The job in the shape of a running one, or None. Inputs that were deleted or never
    finished are left out."""
    if not re.fullmatch(r"[0-9a-f]{32}", job_id):
        return None
    found = (benchmark_runs().filter(cast(Log.request_json, Text).contains(job_id))
             .order_by(Log.id).all())
    runs = [run for run in found if _job_part(run).get("id") == job_id]
    if not runs:
        return None
    runs.sort(key=lambda run: _job_part(run)["index"])
    items = []
    for run in runs:
        rows = {row["vendor_id"]: row for row in rows_of_run(run)}
        scenario = {**run.request_json["scenario"], "prompt": run.prompt}
        items.append(item_as_json(scenario, rows, run_id=run.uuid, saved=True))
    times = [run.timestamp.timestamp() for run in runs]
    vendors = list(dict.fromkeys(v for item in items for v in item["results"]))
    state = "done" if len(items) == _job_part(runs[0])["inputs"] else "incomplete"
    return job_as_json(job_id, state, min(times), max(times), items, vendors, {})


def _job_part(run):
    return (run.request_json or {}).get("benchmark") or {}
