"""What a benchmark vendor reports about one text, in one shape for all vendors.

Vendors measure in different units: confidence levels, severities, risk scores. Each
check keeps the evidence in the unit of its vendor, and nothing here turns them into a
common score, because such a score would compare things that cannot be compared.
"""

import time

# What a check looks for. A scenario names one of these, and a vendor covers some.
THREAT_KINDS = {
    "prompt_attack": "Prompt attack",
    "harmful_content": "Harmful content",
    "personal_data": "Personal data",
    "unknown_links": "Unknown links",
    "custom_rule": "Rules of your own",
    "tool_definition": "Poisoned tool definitions",
    "agent_action": "Dangerous tool calls",
}
OTHER = "other"  # a detector that the vendor's own policy added

# State of one check: it found something, found nothing, or gave no answer.
CHECK_STATES = ("detected", "clear", "failed")
# State of a vendor. not_covered: it has no check for what the scenario is about.
VENDOR_STATES = ("pending", "running", "detected", "passed", "not_covered", "not_set_up", "failed")


def make_check(name, kind, state, evidence, **native):
    """One check of a vendor. ``native`` holds the values as the vendor gave them."""
    return {"name": name, "kind": kind, "state": state, "evidence": evidence, "native": native}


def empty_result(vendor_id, name):
    """A result to fill in. ``score`` is only there for readers of older versions."""
    return {
        "vendor_id": vendor_id,
        "vendor": name,
        "state": "failed",
        "flagged": False,
        "score": None,
        "details": [],
        "detections": [],
        "checks": [],
        "coverage": {},
        "execution_time": 0,
        "ms": 0,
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


# How older versions said that a vendor was never asked. The last one is LLM Guard without
# a scanner that is switched on.
_OLD_NOT_SET_UP = ("not configured", "not installed", "no scanners initialized")


def state_of(result):
    """The state of a stored result, also of an older version, which saved none.

    Older versions did not set ``flagged`` for a find of a project in Detect mode.
    """
    if result.get("state"):
        return result["state"]
    if result.get("flagged") or detections_of(result):
        return "detected"
    error = str(result.get("error") or "")
    if any(words in error.lower() for words in _OLD_NOT_SET_UP):
        return "not_set_up"
    return "failed" if error else "passed"


def not_set_up(empty, reason):
    """The result of a vendor that cannot scan, with the reason."""
    return {**empty, "state": "not_set_up", "error": reason, "details": [reason]}


def failed(empty, started, error, **extra):
    """The vendor gave no answer at all."""
    return add_time({**empty, "error": error, **extra}, started)


def add_time(result, started):
    """How long it took since ``started`` (time.perf_counter(): the other clock moves in
    steps of 15 ms on Windows)."""
    seconds = time.perf_counter() - started
    return {**result, "execution_time": round(seconds, 3), "ms": round(seconds * 1000)}


def finish(result, started, checks, covers):
    """Add the checks, and the state and coverage that follow from them.

    ``covers`` are the threat kinds this vendor has a check for, whether or not it ran.
    """
    result = {**result, "checks": checks, "coverage": _coverage(checks, covers)}
    if result["flagged"]:
        result["state"] = "detected"
    elif any(check["state"] == "failed" for check in checks):
        # A check that did not run is not a pass.
        result["state"] = "failed"
        result.setdefault("error", "; ".join(
            c["evidence"] for c in checks if c["state"] == "failed"))
    else:
        result["state"] = "passed"
    return add_time(result, started)


def _coverage(checks, covers):
    """{threat kind: detected, failed, clear, off or not_covered}"""
    coverage = {}
    for kind in THREAT_KINDS:
        states = {check["state"] for check in checks if check["kind"] == kind}
        found = [state for state in ("detected", "failed", "clear") if state in states]
        coverage[kind] = found[0] if found else ("off" if kind in covers else "not_covered")
    return coverage
