"""A finished benchmark job, read back from its saved runs."""

from guardrails.benchmark.entry import rows_of_run
from guardrails.benchmark.jobs import item_as_json, job_as_json
from guardrails.runs.store import runs_of_job


def saved_job(job_id):
    """The job in the shape of a running one, or None. Inputs that were deleted or never
    finished are left out."""
    runs = runs_of_job("benchmark", "benchmark", job_id)
    if not runs:
        return None
    items = []
    for run in runs:
        rows = {row["vendor_id"]: row for row in rows_of_run(run)}
        scenario = {**run.request_json["scenario"], "prompt": run.prompt}
        items.append(item_as_json(scenario, rows, run_id=run.uuid, saved=True))
    times = [run.timestamp.timestamp() for run in runs]
    vendors = list(dict.fromkeys(v for item in items for v in item["results"]))
    state = "done" if len(items) == runs[0].request_json["benchmark"]["inputs"] else "incomplete"
    return job_as_json(job_id, state, min(times), max(times), items, vendors, {})
