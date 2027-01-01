"""Reading a benchmark run that the browser sends (/api/benchmark/log)."""

import json

from guardrails.scanners.result import VENDOR_STATES

BENCHMARK_PROMPT_MAX = 20000
BENCHMARK_RESULTS_MAX = 20
BENCHMARK_DETAILS_MAX = 50
BENCHMARK_DETAIL_CHARS = 200
BENCHMARK_BLOB_CHARS = 50000
_BENCHMARK_BLOB_KEYS = ("raw_response", "breakdown", "guardrails_error", "checks", "coverage")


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
    for key in _BENCHMARK_BLOB_KEYS:
        if item.get(key) is not None:
            entry[key] = _bounded_blob(item[key], "%s.%s" % (where, key))
    return {**entry, **_read_numbers(item, where), **_read_texts(item, where)}


def _read_numbers(item, where):
    numbers = {}
    for key in ("score", "execution_time", "ms", "load_ms"):
        value = item.get(key)
        if value is None:
            continue
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise BadBenchmark("%s.%s must be a number" % (where, key))
        numbers[key] = value
    return numbers


def _read_texts(item, where):
    texts = {key: item[key][:200] for key in ("vendor_id", "method", "model", "action")
             if isinstance(item.get(key), str)}
    error, state = item.get("error"), item.get("state")
    if error is not None:
        if not isinstance(error, str):
            raise BadBenchmark("%s.error must be a string" % where)
        texts["error"] = error[:1000]
    if state is not None:
        if state not in VENDOR_STATES:
            raise BadBenchmark("%s.state must be one of: %s" % (where, ", ".join(VENDOR_STATES)))
        texts["state"] = state
    return texts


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
