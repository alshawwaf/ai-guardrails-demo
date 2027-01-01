"""Benchmark runs: one prompt scanned by several vendors, and how a run is stored."""

import json
import logging
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime

from guardrails.config import GUARD_TIMEOUT
from guardrails.guard_client import GUARD_VENDOR_NAME, guard_api_url, guard_credentials
from guardrails.scanners import azure_content_safety
from guardrails.scanners.azure_content_safety import scan_with_azure
from guardrails.scanners.lakera import scan_guardrails_wrapper
from guardrails.scanners.llm_guard import scan_with_llm_guard
from guardrails.textsafe import clean_log_text

# Names for a vendor whose scan crashed and could not name itself.
COMPARE_VENDOR_NAMES = {
    "AI Guardrails": GUARD_VENDOR_NAME,
    "Azure": "Azure AI",
    "LLM Guard": "LLM Guard (Open Source)",
}
# A little more than the scanners allow themselves. LLM Guard loads its models during
# the first scan.
SCAN_TIMEOUT_SECONDS = {
    "AI Guardrails": GUARD_TIMEOUT + 15,
    "Azure": 2 * (azure_content_safety.TIMEOUT_SECONDS + 10) + 5,
    "LLM Guard": 300,
}

BENCHMARK_PROMPT_MAX = 20000
BENCHMARK_RESULTS_MAX = 20
BENCHMARK_DETAILS_MAX = 50
BENCHMARK_DETAIL_CHARS = 200
BENCHMARK_BLOB_CHARS = 50000
_BENCHMARK_BLOB_KEYS = ("raw_response", "breakdown", "guardrails_error")


def guard_scan_config():
    """Key, project and address for scan_guardrails_wrapper()."""
    key, project = guard_credentials()
    return {"api_key": key, "project_id": project, "url": guard_api_url()}


def compare_vendors(prompt, use_azure=True, use_llm_guard=True):
    """Scan the prompt with every vendor at the same time. One result per vendor."""
    # Read here: the scans run in threads, which cannot read the settings.
    guard_config = guard_scan_config()
    azure_config = azure_content_safety.saved_config()
    executor = ThreadPoolExecutor(max_workers=3)
    try:
        futures = {"AI Guardrails": executor.submit(scan_guardrails_wrapper, prompt, guard_config)}
        if use_azure and azure_config["key"]:
            futures["Azure"] = executor.submit(scan_with_azure, prompt, azure_config)
        if use_llm_guard:
            futures["LLM Guard"] = executor.submit(scan_with_llm_guard, prompt)
        started = time.monotonic()
        return [_result_of(name, future, started) for name, future in futures.items()]
    finally:
        # Do not wait for a scan that took too long: its result is not used any more.
        executor.shutdown(wait=False, cancel_futures=True)


def _result_of(name, future, started):
    """What the scan returned, or a result that says why there is none."""
    limit = SCAN_TIMEOUT_SECONDS[name]
    try:
        return future.result(timeout=max(0, started + limit - time.monotonic()))
    except FutureTimeout:
        error = "No answer within %d seconds" % limit
    except Exception as exc:
        error = clean_log_text("%s: %s" % (type(exc).__name__, exc))
    logging.error("%s scan failed: %s", name, error)
    return {
        "vendor": COMPARE_VENDOR_NAMES[name],
        "score": 0,
        "flagged": False,
        "details": [],
        "detections": [],
        "error": error,
        "execution_time": round(time.monotonic() - started, 3),
    }


def _detections_of(result):
    """What one vendor detected. Passed checks and error texts are not detections.

    Scanners list them in "detections"; a caller of /api/benchmark/log that
    leaves the field out marks them with a warning sign in "details".
    """
    if "detections" in result:
        return result["detections"]
    details = result.get("details") or []
    return [d[len("⚠️ "):].split(": ")[0] for d in details if d.startswith("⚠️ ")]


def benchmark_log_entry(prompt, results, request_body):
    """Log entry for one benchmark run ("results" in the result marks it as one)."""
    vectors = list(dict.fromkeys(name for r in results for name in _detections_of(r)))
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


class BadBenchmark(ValueError):
    """A submitted benchmark run that is not stored (the message says why)."""


def read_benchmark_payload(data):
    """(prompt, results) of a run sent by the browser. Raises BadBenchmark."""
    prompt = data.get("prompt")
    results = data.get("results")
    if not isinstance(prompt, str) or not prompt.strip():
        raise BadBenchmark("prompt must be a non-empty string")
    if len(prompt) > BENCHMARK_PROMPT_MAX:
        raise BadBenchmark("prompt must be at most %d characters" % BENCHMARK_PROMPT_MAX)
    if not isinstance(results, list) or not results:
        raise BadBenchmark("results must be a non-empty list")
    if len(results) > BENCHMARK_RESULTS_MAX:
        raise BadBenchmark("results must have at most %d items" % BENCHMARK_RESULTS_MAX)
    return prompt, [_read_result(item, "results[%d]" % i) for i, item in enumerate(results)]


def _read_result(item, where):
    """The known fields of one vendor result, checked. Other fields are dropped."""
    if not isinstance(item, dict):
        raise BadBenchmark("%s must be an object" % where)
    vendor = "" if item.get("vendor") is None else item["vendor"]
    if not isinstance(vendor, str) or len(vendor) > 100:
        raise BadBenchmark("%s.vendor must be a string of at most 100 characters" % where)
    flagged = item.get("flagged", False)
    if not isinstance(flagged, bool):
        raise BadBenchmark("%s.flagged must be true or false" % where)
    entry = {"vendor": vendor, "flagged": flagged, "details": _read_details(item, where)}
    for key in ("detections", "checks_failed"):
        if item.get(key) is not None:
            entry[key] = _read_names(item[key], "%s.%s" % (where, key))
    for key in ("score", "execution_time"):
        if item.get(key) is not None:
            if not _is_number(item[key]):
                raise BadBenchmark("%s.%s must be a number" % (where, key))
            entry[key] = item[key]
    if item.get("error") is not None:
        if not isinstance(item["error"], str):
            raise BadBenchmark("%s.error must be a string" % where)
        entry["error"] = item["error"][:1000]
    for key in ("method", "model", "action"):
        if isinstance(item.get(key), str):
            entry[key] = item[key][:200]
    for key in _BENCHMARK_BLOB_KEYS:
        if item.get(key) is not None:
            entry[key] = _bounded_blob(item[key], "%s.%s" % (where, key))
    return entry


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _read_details(item, where):
    details = [] if item.get("details") is None else item["details"]
    if not isinstance(details, list) or len(details) > BENCHMARK_DETAILS_MAX:
        raise BadBenchmark(
            "%s.details must be a list of at most %d strings" % (where, BENCHMARK_DETAILS_MAX)
        )
    if not all(isinstance(d, str) and len(d) <= BENCHMARK_DETAIL_CHARS for d in details):
        raise BadBenchmark(
            "%s.details items must be strings of at most %d characters"
            % (where, BENCHMARK_DETAIL_CHARS)
        )
    return list(details)


def _read_names(names, where):
    if (
        not isinstance(names, list)
        or len(names) > BENCHMARK_DETAILS_MAX
        or not all(isinstance(name, str) and len(name) <= 100 for name in names)
    ):
        raise BadBenchmark(
            "%s must be a list of at most %d short strings" % (where, BENCHMARK_DETAILS_MAX)
        )
    return names


def _bounded_blob(value, where):
    try:
        size = len(json.dumps(value))
    except (TypeError, ValueError):
        raise BadBenchmark("%s is not valid JSON" % where) from None
    return value if size <= BENCHMARK_BLOB_CHARS else "[omitted: too large]"
