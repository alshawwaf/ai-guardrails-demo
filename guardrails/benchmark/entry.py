"""How a benchmark run is stored, and reading the results of every version."""

import uuid
from datetime import datetime

from guardrails.scanners.registry import VENDORS


def benchmark_log_entry(prompt, results, request_body):
    """Log entry for one benchmark run ("results" in the result marks it as one)."""
    vectors = list(dict.fromkeys(name for r in results for name in detections_of(r)))
    error = None
    if all(r.get("error") for r in results):
        error = "No vendor finished its scan: " + "; ".join(
            "%s: %s" % (r.get("vendor") or "unknown", r["error"]) for r in results
        )
    return {
        "id": str(uuid.uuid4()),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "prompt": prompt,
        "result": {
            "results": results,
            "multi_vendor": True,
            "flagged": any(r.get("flagged") for r in results),
        },
        "attack_vectors": vectors,
        "request": request_body,
        "error": error,
    }


def detections_of(result):
    """What one vendor detected. Passed checks and error texts are not detections.

    Scanners list them in "detections"; a caller of /api/benchmark/log that
    leaves the field out marks them with a warning sign in "details".
    """
    if "detections" in result:
        return result["detections"]
    details = result.get("details") or []
    return [d[len("⚠️ "):].split(": ")[0] for d in details if d.startswith("⚠️ ")]


def vendor_row(result):
    """One vendor for the table on the page, also from a result of an older version."""
    seconds = result.get("execution_time")
    ms = result.get("ms")
    if ms is None and isinstance(seconds, (int, float)):
        ms = round(seconds * 1000)
    return {
        "vendor_id": result.get("vendor_id") or _id_of_old_name(result.get("vendor") or ""),
        "vendor": result.get("vendor") or "unknown",
        "state": result.get("state") or _state_of_old(result),
        "error": result.get("error"),
        "ms": ms,
        "load_ms": result.get("load_ms"),
        "mode": result.get("action"),
        "detections": detections_of(result),
        "details": result.get("details") or [],
        "checks": result["checks"] if isinstance(result.get("checks"), list) else [],
        "coverage": result["coverage"] if isinstance(result.get("coverage"), dict) else {},
    }


def _id_of_old_name(name):
    for part, vendor_id in (("AI Guardrails", "guardrails"), ("Azure", "azure"),
                            ("LLM Guard", "llmguard")):
        if part in name:
            return vendor_id
    return None


def _state_of_old(result):
    if result.get("flagged"):
        return "detected"
    error = str(result.get("error") or "")
    if "not configured" in error.lower() or "not installed" in error:
        return "not_set_up"
    return "failed" if error else "passed"


def is_incomplete(row):
    """True when some checks of a failed row did answer."""
    return row["state"] == "failed" and any(c["state"] != "failed" for c in row.get("checks") or [])


def rows_of_run(log):
    """The vendor rows of a stored benchmark run, in the order of the vendors."""
    return rows_of_result(log.result_json)


def rows_of_result(result):
    results = (result or {}).get("results")
    results = [r for r in results if isinstance(r, dict)] if isinstance(results, list) else []
    order = list(VENDORS)
    rows = [vendor_row(result) for result in results]
    return sorted(rows, key=lambda row: order.index(row["vendor_id"])
                  if row["vendor_id"] in order else len(order))
