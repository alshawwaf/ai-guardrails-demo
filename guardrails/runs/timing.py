"""How long the steps of a run take, for the Dashboard. Worked out by the database.

Only playground runs with the three fixed steps count. The steps of an agent walk-through
have no model in between, and a Gateway Mode run only has the time of the whole request.
"""

from guardrails.extensions import db
from guardrails.models import Log

SCAN_ANSWERED = ("pass", "detect", "mask", "block")
MODEL_ASKED = ("run", "error")
PLAYGROUND_STEPS = ["inbound", "model", "outbound"]
MIDDLE, SLOW_END = 50, 95  # percentiles


def step_columns(trace):
    """The columns of Log that are copied from the trace of a run."""
    stages = trace["stages"] if trace else []
    found = {"stopped_at": trace["stopped_at"] if trace else None}
    if [stage["id"] for stage in stages] != PLAYGROUND_STEPS:
        return found
    # A scan that failed has no time here: the wait for a timeout is not the time of a scan.
    answered = {stage["id"]: stage["ms"] for stage in stages
                if stage["status"] in (*SCAN_ANSWERED, "run")}
    return {
        **found,
        "inbound_ms": answered.get("inbound"),
        "model_ms": answered.get("model"),
        "outbound_ms": answered.get("outbound"),
        "model_status": stages[1]["status"],
    }


def step_times(start):
    """The times of every step of the runs since ``start``.

    steps has inbound, model, outbound, and for runs in which the model answered and at least
    one scan ran: scans (the scans of a run together) and run (all of it). scan_share is the
    median of scans as a part of the median of run, in percent, or None without such a run.
    """
    runs = _runs_since(start)
    both = runs.c.scans.isnot(None) & runs.c.model_ms.isnot(None)
    measured = db.union_all(
        _measure("inbound", runs.c.inbound_ms, runs.c.inbound_ms.isnot(None)),
        _measure("model", runs.c.model_ms, runs.c.model_ms.isnot(None)),
        _measure("outbound", runs.c.outbound_ms, runs.c.outbound_ms.isnot(None)),
        _measure("scans", runs.c.scans, both),
        _measure("run", runs.c.total_ms, both & runs.c.total_ms.isnot(None)),
    ).subquery()
    found = {row.step: _numbers(row) for row in db.session.execute(
        _percentiles(measured.c.ms, measured.c.step))}
    nothing = {"runs": 0, "median_ms": None, "p95_ms": None}
    steps = {step: found.get(step, nothing)
             for step in ("inbound", "model", "outbound", "scans", "run")}
    # From the two numbers that stand next to it, so that a reader who divides them agrees.
    scanned, total = steps["scans"]["median_ms"], steps["run"]["median_ms"]
    return {"steps": steps, "scan_share": round(100 * scanned / total, 1) if total else None}


def model_times(start):
    """One entry for each model that was asked since ``start``, the most used one first."""
    runs = _runs_since(start)
    asked = runs.c.model_status.in_(MODEL_ASKED)
    answers = db.select(runs).where(runs.c.model_ms.isnot(None)).subquery()
    times = {(row.provider, row.model): _numbers(row) for row in db.session.execute(
        _percentiles(answers.c.model_ms, answers.c.provider, answers.c.model))}
    failed = db.func.count(db.case((runs.c.model_status == "error", 1)))
    counted = db.session.execute(
        db.select(runs.c.provider, runs.c.model, db.func.count().label("asked"), failed.label("failed"))
        .where(asked).group_by(runs.c.provider, runs.c.model)
        .order_by(db.desc("asked"), runs.c.provider, runs.c.model))
    return [{
        "provider": row.provider, "model": row.model, "asked": row.asked, "failed": row.failed,
        "median_ms": times.get((row.provider, row.model), {}).get("median_ms"),
        "p95_ms": times.get((row.provider, row.model), {}).get("p95_ms"),
    } for row in counted]


def _runs_since(start):
    return db.select(
        Log.provider, Log.model, Log.total_ms, Log.inbound_ms, Log.outbound_ms,
        Log.model_ms, Log.model_status,
        # None when neither scan ran; x + None would be None when only one of them did.
        db.func.coalesce(Log.inbound_ms + Log.outbound_ms, Log.inbound_ms, Log.outbound_ms)
        .label("scans"),
    ).where(Log.kind == "playground", Log.timestamp >= start).cte()


def _measure(step, time, condition):
    return db.select(db.literal(step).label("step"), time.label("ms")).where(condition)


def _percentiles(time, *group):
    """Number of times, median and slow end of each group. SQLite has no percentile function:
    the value is the smallest one that so many percent of all do not exceed (nearest rank)."""
    place = db.func.row_number().over(partition_by=group, order_by=time).label("place")
    size = db.func.count().over(partition_by=group).label("size")
    ranked = db.select(*group, time.label("ms"), place, size).subquery()

    def at(percent):
        return db.func.min(db.case((100 * ranked.c.place >= percent * ranked.c.size, ranked.c.ms)))

    names = [ranked.c[column.name] for column in group]
    return db.select(*names, db.func.max(ranked.c.size).label("runs"), at(MIDDLE).label("median_ms"),
                     at(SLOW_END).label("p95_ms")).group_by(*names)


def _numbers(row):
    return {"runs": row.runs, "median_ms": row.median_ms, "p95_ms": row.p95_ms}
