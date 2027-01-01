"""Benchmark jobs, read back from their saved runs: one of them, or a list of all."""

from guardrails.benchmark.entry import is_incomplete, rows_of_run
from guardrails.benchmark.jobs import item_as_json, job_as_json
from guardrails.extensions import db
from guardrails.models import Log
from guardrails.runs.store import find_run, runs_of_job
from guardrails.scanners.registry import VENDORS


def saved_job(job_id):
    """The job in the shape of a running one, or None. Inputs that were deleted or never
    finished are left out. A run that belongs to no job is a job of its own."""
    runs = runs_of_job("benchmark", "benchmark", job_id)
    if not runs:
        run = find_run(job_id)
        runs = [run] if run is not None and run.kind == "benchmark" else []
    return _job_of_runs(job_id, runs) if runs else None


def _job_of_runs(job_id, runs):
    part = _job_part(runs[0].request_json)
    items, skipped = [], dict(part.get("skipped") or {})
    for run in runs:
        rows = {row["vendor_id"]: row for row in rows_of_run(run)}
        # Older versions stored a vendor without a key like a result.
        skipped.update({v: row["error"] for v, row in rows.items() if row["state"] == "not_set_up"})
        rows = {v: row for v, row in rows.items() if row["state"] != "not_set_up"}
        scenario = {**((run.request_json or {}).get("scenario") or {}), "prompt": run.prompt}
        items.append(item_as_json({"expect": None, "kind": None, **scenario}, rows,
                                  run_id=run.uuid, saved=True))
    times = [run.timestamp.timestamp() for run in runs]
    used = {v for item in items for v in item["results"]}
    inputs = part.get("inputs", 1)
    job = job_as_json(job_id, "done" if len(items) == inputs else "incomplete", min(times),
                      max(times), items, [v for v in VENDORS if v in used or v in skipped],
                      {v: reason for v, reason in skipped.items() if v not in used})
    return {**job, "inputs": inputs, "stopping": False}


def _job_part(request):
    part = (request or {}).get("benchmark")
    return part if isinstance(part, dict) else {}


def list_saved_jobs(page, per_page, leave_out=None):
    """(the jobs of one page without their items, number of jobs, number of runs), the newest
    first. ``leave_out`` is the id of a job that is still running."""
    groups, runs = {}, 0
    newest_first = db.select(Log.id, Log.uuid, Log.request_json).where(
        Log.kind == "benchmark").order_by(Log.timestamp.desc(), Log.id.desc())
    for row_id, uuid, request in db.session.execute(newest_first).yield_per(200):
        runs += 1
        groups.setdefault(_job_part(request).get("id") or uuid, []).append(row_id)
    groups.pop(leave_out, None)
    wanted = list(groups.items())[(page - 1) * per_page:page * per_page]
    return [_entry_of(job_id, ids) for job_id, ids in wanted], len(groups), runs


def _entry_of(job_id, row_ids):
    runs = Log.query.filter(Log.id.in_(row_ids)).order_by(Log.id).all()
    job = _job_of_runs(job_id, runs)
    items = job.pop("items")

    def vendors_with(test):
        return [v for v in job["summary"]
                if any(test(i["results"][v]) for i in items if v in i["results"])]

    return {**job, "saved": len(items),
            "incomplete": vendors_with(is_incomplete),
            "something_else": vendors_with(lambda row: row["something_else"]),
            "first": {name: items[0][name] for name in ("id", "title", "prompt", "expect")}}
