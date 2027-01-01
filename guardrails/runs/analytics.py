"""The numbers on the Dashboard and at the top of the Benchmarking page.

They are counted in the database at every request, so they are right after a restart
and after runs were deleted.
"""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, tzinfo

from guardrails.extensions import db
from guardrails.models import Log
from guardrails.runs.search import TIME_SPANS, UNKNOWN
from guardrails.runs.timing import model_times, step_times
from guardrails.verdicts import VERDICTS

# A benchmark only compares vendors. Its runs are not traffic that was protected.
GUARDED_KINDS = ("playground", "gateway")
# The scans of these runs ran and gave an answer. Other runs can have such a scan too: when the
# model failed after the scan of the prompt, or the scan of the reply failed.
SCANNED_VERDICTS = ("blocked", "masked", "detected_only", "passed")
DETECTED_VERDICTS = ("blocked", "masked", "detected_only")
RECENT_RUNS = 10
RECENT_PROMPT_CHARS = 300
LONGEST_PERIOD = max(TIME_SPANS.values())

# For a period of at most so long: the length of one interval of the timeline, and its label.
# An interval is a whole part of a day, so every day starts a new one.
INTERVALS = (
    (timedelta(minutes=15), timedelta(minutes=1), "%H:%M"),
    (timedelta(hours=3), timedelta(minutes=5), "%H:%M"),
    (timedelta(hours=12), timedelta(minutes=15), "%H:%M"),
    (timedelta(hours=48), timedelta(hours=1), "%Y-%m-%d %H"),
    (LONGEST_PERIOD, timedelta(days=1), "%Y-%m-%d"),
)


@dataclass(frozen=True)
class Period:
    """The time the numbers are about, and how the timeline divides it."""

    start: datetime  # local time of this server, like the times in the database
    end: datetime
    zone: tzinfo  # whose days and hours the timeline shows
    step: timedelta
    label: str

    def interval_of(self, moment):
        """The start of the interval a moment of the database is in."""
        moment = moment.astimezone(self.zone)
        day = moment.replace(hour=0, minute=0, second=0, microsecond=0)
        return day + (moment - day) // self.step * self.step


def period_since(start, zone=None):
    """The Period from ``start`` until now."""
    end = datetime.now()
    # Rounded: "the last hour" is a moment longer by the time it is looked at here.
    length = timedelta(minutes=(end - start) // timedelta(minutes=1))
    step, label = next((step, label) for longest, step, label in INTERVALS if length <= longest)
    return Period(start, end, zone or end.astimezone().tzinfo, step, label)


def dashboard_numbers(period):
    """Counts and times of the playground and Gateway Mode runs of a Period."""
    intervals, scans = _count_by_interval(period)
    verdicts = sum(intervals.values(), Counter())
    scanned = sum(scans.values())
    threats = _count_threats(period)
    points = _timeline(period, intervals, scans)
    return {
        "period": {
            "start": _moment(period.start),
            "end": _moment(period.end),
            "step_seconds": int(period.step.total_seconds()),
        },
        "total_runs": sum(verdicts.values()),
        "total_scans": scanned,
        "threats_blocked": verdicts["blocked"],
        "threats_detected": _sum_of(verdicts, DETECTED_VERDICTS),
        # The name is older than its meaning: the share of scanned runs that was blocked.
        "success_rate": round(100 * verdicts["blocked"] / scanned, 1) if scanned else 0,
        "verdicts": {name: verdicts[name] for name in (*VERDICTS, UNKNOWN)},
        "blocked_at": _count_blocked_at(period),
        "kinds": _count_kinds(period),
        "threat_distribution": dict(threats),
        "attack_vector_distribution": dict(threats),
        "top_threats": [{"name": n, "runs": c}
                        for n, c in sorted(threats.items(), key=lambda item: (-item[1], item[0]))],
        "latency": step_times(period.start),
        "models": model_times(period.start),
        "timeline": {point["label"]: point["scans"] for point in points if point["scans"]},
        "timeline_points": points,
        "recent_logs": [run.to_dict() for run in _newest_runs()],
        "recent_runs": [_in_short(run) for run in _newest_runs(Log.timestamp >= period.start)],
        "saved_runs": db.session.scalar(
            db.select(db.func.count()).select_from(Log).where(Log.kind.in_(GUARDED_KINDS))),
    }


def _sum_of(verdicts, names):
    return sum(verdicts[name] for name in names)


def _moment(local_time):
    return local_time.astimezone().isoformat(timespec="seconds")


def _in(period):
    return Log.kind.in_(GUARDED_KINDS), Log.timestamp >= period.start


def _has_scan_answer():
    return db.or_(Log.verdict.in_(SCANNED_VERDICTS), Log.inbound_ms.isnot(None),
                  Log.outbound_ms.isnot(None))


def _count_by_interval(period):
    """{start of an interval: Counter of verdicts}, and a Counter of the runs with an answer of
    a scan in each interval."""
    parts = [db.extract(part, Log.timestamp) for part in ("year", "month", "day", "hour", "minute")]
    rows = db.session.execute(
        db.select(Log.verdict, db.func.count(), db.func.count(db.case((_has_scan_answer(), 1))), *parts)
        .where(*_in(period)).group_by(Log.verdict, *parts))
    intervals, scans = {}, Counter()
    for verdict, count, scanned, *minute in rows:
        start = period.interval_of(datetime(*(int(part) for part in minute)))
        intervals.setdefault(start, Counter())[verdict or UNKNOWN] += count
        scans[start] += scanned
    return intervals, scans


def _timeline(period, intervals, scans):
    """Every interval of the period in order, the empty ones too."""
    points, start = [], period.interval_of(period.start)
    while start <= period.interval_of(period.end):
        found = intervals.get(start, Counter())
        points.append({
            "start": start.isoformat(timespec="seconds"),
            "label": start.strftime(period.label),
            "runs": sum(found.values()),
            "scans": scans[start],
            "blocked": found["blocked"],
            "detected": _sum_of(found, DETECTED_VERDICTS),
            "verdicts": {name: count for name, count in found.items() if count},
        })
        start += period.step
    return points


def _count_blocked_at(period):
    """Where the blocked runs were stopped: at the prompt, before the model saw it, at the reply
    of the model, at a step of an agent walk-through, or by the gateway. ``unknown`` are runs of
    older versions, which did not save it."""
    places = {"inbound": "prompt", "outbound": "reply"}
    counted = Counter()
    for kind, stage, count in db.session.execute(
            db.select(Log.kind, Log.stopped_at, db.func.count())
            .where(*_in(period), Log.verdict == "blocked").group_by(Log.kind, Log.stopped_at)):
        place = "gateway" if kind == "gateway" else places.get(stage, "agent") if stage else UNKNOWN
        counted[place] += count
    return {place: counted[place] for place in ("prompt", "reply", "agent", "gateway", UNKNOWN)}


def _count_threats(period):
    """In how many runs each detector fired."""
    lists = db.session.scalars(db.select(Log.attack_vectors).where(*_in(period)))
    return Counter(name for names in lists for name in set(names or []))


def _count_kinds(period):
    counted = dict(db.session.execute(
        db.select(Log.kind, db.func.count()).where(Log.timestamp >= period.start)
        .group_by(Log.kind)).all())
    return {kind: counted.get(kind, 0) for kind in (*GUARDED_KINDS, "benchmark")}


def _newest_runs(*conditions):
    newest = (Log.timestamp.desc(), Log.id.desc())
    # The ids first: sorting whole runs would read the recorded answers of all of them.
    ids = (db.select(Log.id).where(Log.kind.in_(GUARDED_KINDS), *conditions)
           .order_by(*newest).limit(RECENT_RUNS))
    return Log.query.filter(Log.id.in_(list(db.session.scalars(ids)))).order_by(*newest)


def _in_short(run):
    """A run for the list of the Dashboard, without its recorded answers."""
    return {
        "id": run.uuid,
        "created_at": _moment(run.timestamp),
        "prompt": run.prompt[:RECENT_PROMPT_CHARS],
        "kind": run.kind,
        "verdict": run.verdict,
        "attack_vectors": run.attack_vectors or [],
        "provider": run.provider,
        "model": run.model,
        "total_ms": run.total_ms,
    }


def benchmark_numbers():
    """Totals of all saved benchmark runs, and per vendor."""
    runs = found = 0
    vendors = {}
    for result in db.session.scalars(
            db.select(Log.result_json).where(Log.kind == "benchmark")).yield_per(100):
        results = _vendor_results(result)
        runs += 1
        found += any(r.get("flagged") for r in results)
        for r in results:
            vendors.setdefault(r.get("vendor") or "unknown", []).append(r)
    times = [t for results in vendors.values() for t in _times(results)]
    return {
        "total_scans": runs,
        "threats_found": found,
        "avg_response_time": "%.2fs" % (sum(times) / len(times) if times else 0),
        "vendors": [_vendor_numbers(name, results) for name, results in sorted(vendors.items())],
    }


def _vendor_results(result):
    results = result.get("results") if isinstance(result, dict) else None
    return [r for r in results if isinstance(r, dict)] if isinstance(results, list) else []


def _times(results):
    return [float(r["execution_time"]) for r in results
            if isinstance(r.get("execution_time"), (int, float)) and not r.get("error")]


def _vendor_numbers(name, results):
    times = sorted(_times(results))
    return {
        "vendor": name,
        "runs": len(results),
        "detected": sum(1 for r in results if r.get("flagged")),
        "failed": sum(1 for r in results if r.get("error")),
        "median_ms": round(1000 * times[len(times) // 2]) if times else None,
    }
