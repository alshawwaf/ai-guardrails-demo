"""The numbers on the Dashboard and at the top of the Benchmarking page.

They are counted in the database at every request, so they are right after a restart
and after runs were deleted.
"""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta

from guardrails.extensions import db
from guardrails.models import Log
from guardrails.verdicts import VERDICTS

# A benchmark only compares vendors. Its runs are not traffic that was protected.
GUARDED_KINDS = ("playground", "gateway")
# The scans of these runs ran and gave an answer.
SCANNED_VERDICTS = ("blocked", "masked", "detected_only", "passed")
DETECTED_VERDICTS = ("blocked", "masked", "detected_only")
RECENT_RUNS = 10


@dataclass(frozen=True)
class TimeRange:
    """One choice of the time menu of the Dashboard."""

    length: timedelta
    step: timedelta
    parts: tuple  # what a moment is grouped by
    label: str


_DAY = ("year", "month", "day")
TIME_RANGES = {
    "1h": TimeRange(timedelta(hours=1), timedelta(minutes=1), (*_DAY, "hour", "minute"), "%H:%M"),
    "24h": TimeRange(timedelta(hours=24), timedelta(hours=1), (*_DAY, "hour"), "%Y-%m-%d %H"),
    "7d": TimeRange(timedelta(days=7), timedelta(days=1), _DAY, "%Y-%m-%d"),
}


def dashboard_numbers(range_name):
    """Counts of the playground and Gateway Mode runs of one of TIME_RANGES."""
    time_range, now = TIME_RANGES[range_name], datetime.now()
    since = now - time_range.length
    intervals = _count_by_interval(time_range, since)
    verdicts = sum(intervals.values(), Counter())
    scanned = _sum_of(verdicts, SCANNED_VERDICTS)
    threats = _count_threats(since)
    points = _timeline(time_range, since, now, intervals)
    return {
        "range": range_name,
        "total_runs": sum(verdicts.values()),
        "total_scans": scanned,
        "threats_blocked": verdicts["blocked"],
        "threats_detected": _sum_of(verdicts, DETECTED_VERDICTS),
        # The name is older than its meaning: the share of scanned runs that was blocked.
        "success_rate": round(100 * verdicts["blocked"] / scanned, 1) if scanned else 0,
        "verdicts": {name or "unknown": verdicts[name] for name in (*VERDICTS, None)},
        "kinds": _count_kinds(since),
        "threat_distribution": dict(threats),
        "attack_vector_distribution": dict(threats),
        "top_threats": [{"name": n, "runs": c}
                        for n, c in sorted(threats.items(), key=lambda item: (-item[1], item[0]))],
        "timeline": {point["label"]: point["scans"] for point in points if point["scans"]},
        "timeline_points": points,
        "recent_logs": [run.to_dict() for run in _recent_runs()],
    }


def _sum_of(verdicts, names):
    return sum(verdicts[name] for name in names)


def _count_by_interval(time_range, since):
    """{moment as a tuple of time_range.parts: Counter of verdicts}"""
    parts = [db.extract(part, Log.timestamp) for part in time_range.parts]
    rows = db.session.execute(
        db.select(Log.verdict, db.func.count(), *parts)
        .where(Log.kind.in_(GUARDED_KINDS), Log.timestamp > since)
        .group_by(Log.verdict, *parts))
    intervals = {}
    for verdict, count, *moment in rows:
        intervals.setdefault(tuple(int(part) for part in moment), Counter())[verdict] = count
    return intervals


def _timeline(time_range, since, now, intervals):
    """Every interval of the range in order, the empty ones too."""
    points, start = [], _floor(since, time_range.parts)
    while start <= now:
        found = intervals.get(tuple(getattr(start, part) for part in time_range.parts), Counter())
        points.append({
            "start": start.astimezone().isoformat(timespec="seconds"),
            "label": start.strftime(time_range.label),
            "runs": sum(found.values()),
            "scans": _sum_of(found, SCANNED_VERDICTS),
            "blocked": found["blocked"],
            "detected": _sum_of(found, DETECTED_VERDICTS),
        })
        start += time_range.step
    return points


def _floor(moment, parts):
    return datetime(*(getattr(moment, part) for part in parts))


def _count_threats(since):
    """In how many runs each detector fired."""
    lists = db.session.scalars(
        db.select(Log.attack_vectors).where(Log.kind.in_(GUARDED_KINDS), Log.timestamp > since))
    return Counter(name for names in lists for name in set(names or []))


def _count_kinds(since):
    counted = dict(db.session.execute(
        db.select(Log.kind, db.func.count()).where(Log.timestamp > since).group_by(Log.kind)).all())
    return {kind: counted.get(kind, 0) for kind in (*GUARDED_KINDS, "benchmark")}


def _recent_runs():
    return (Log.query.filter(Log.kind.in_(GUARDED_KINDS))
            .order_by(Log.timestamp.desc(), Log.id.desc()).limit(RECENT_RUNS))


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
