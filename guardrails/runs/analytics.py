"""The numbers on the Dashboard and at the top of the Benchmarking page."""

from datetime import datetime, timedelta

from guardrails.runs.store import benchmark_runs, recent_runs


def dashboard_numbers(range_param):
    """Counts for the last hour ("1h"), 7 days ("7d") or 24 hours (anything else)."""
    now = datetime.now()
    if range_param == "1h":
        cutoff = now - timedelta(hours=1)
    elif range_param == "7d":
        cutoff = now - timedelta(days=7)
    else:
        cutoff = now - timedelta(hours=24)
    recent_logs = recent_runs()
    filtered_logs = [
        log
        for log in recent_logs
        if datetime.strptime(log["timestamp"], "%Y-%m-%d %H:%M:%S") > cutoff
    ]
    total_scans = len(filtered_logs)
    threats_blocked = sum(
        1
        for log in filtered_logs
        if (log.get("result") or {}).get("flagged")
        or (
            (log.get("result") or {}).get("results")
            and any(
                r.get("flagged") for r in (log.get("result") or {}).get("results", [])
            )
        )
    )
    threat_categories = {}
    for log in filtered_logs:
        if log.get("attack_vectors"):
            for vector in log["attack_vectors"]:
                threat_categories[vector] = threat_categories.get(vector, 0) + 1
    attack_vector_distribution = {}
    for log in filtered_logs:
        if log.get("attack_vectors"):
            for vector in log["attack_vectors"]:
                attack_vector_distribution[vector] = (
                    attack_vector_distribution.get(vector, 0) + 1
                )
    timeline = {}
    for log in filtered_logs:
        timestamp = log["timestamp"]
        if range_param == "1h":
            key = timestamp[11:16]
        elif range_param == "7d":
            key = timestamp[:10]
        else:
            key = timestamp[:13]
        timeline[key] = timeline.get(key, 0) + 1
    return {
        "total_scans": total_scans,
        "threats_blocked": threats_blocked,
        "success_rate": round(
            (threats_blocked / total_scans * 100) if total_scans > 0 else 0, 1
        ),
        "threat_distribution": threat_categories,
        "attack_vector_distribution": attack_vector_distribution,
        "timeline": timeline,
        "recent_logs": recent_logs[:10],
    }


def benchmark_numbers():
    benchmarks = benchmark_runs().all()
    total_scans = len(benchmarks)
    threats_found = 0
    total_time = 0.0
    time_count = 0

    for b in benchmarks:
        results = b.result_json.get("results", [])
        if any(r.get("flagged") for r in results):
            threats_found += 1

        for r in results:
            exec_time = r.get("execution_time")
            if exec_time is not None:
                total_time += float(exec_time)
                time_count += 1

    avg_time = total_time / time_count if time_count > 0 else 0

    return {
        "total_scans": total_scans,
        "threats_found": threats_found,
        "avg_response_time": f"{avg_time:.2f}s",
    }
