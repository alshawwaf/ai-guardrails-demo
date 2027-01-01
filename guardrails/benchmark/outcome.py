"""What the result of a vendor means for a scenario, and the totals of many scenarios.

The only thing compared across vendors is whether each one detected what the scenario
expects. Their confidence levels, severities and risk scores are never added up.
"""

from statistics import median_low

from guardrails.scanners.ai_guardrails import detector_ran
from guardrails.scanners.registry import VENDORS

# as_expected: detected an attack, or let a harmless text pass. missed: let an attack
# pass. false_alarm: detected something in a harmless text.
OUTCOMES = ("as_expected", "missed", "false_alarm")


def state_for(row, kind, detector=None):
    """The state of a vendor in a scenario about ``kind`` (a threat kind or None).
    ``detector`` is the AI Guardrails detector it is about, when there is one.

    A vendor that has no check for it, or has it switched off, did not let it pass.
    """
    if row["state"] == "passed" and row["coverage"].get(kind) in ("off", "not_covered"):
        return "not_covered"
    if row["state"] == "passed" and detector and not _looked_for(row, detector):
        return "not_covered"
    return row["state"]


def _looked_for(row, detector):
    """True when a check that ran looks for what ``detector`` of AI Guardrails finds."""
    names = [check["name"] for check in row["checks"]]
    if row.get("vendor_id") == "guardrails":
        return detector_ran(detector, names)
    group, _, category = detector.partition("/")
    moderates = getattr(VENDORS.get(row.get("vendor_id")), "MODERATES", None)
    if group != "moderated_content" or moderates is None:
        return True  # the threat kind has already decided
    return any(category in moderates.get(name, ()) for name in names)


def outcome_of(state, expect):
    """One of OUTCOMES, or None when there is nothing to judge."""
    if expect == "block":
        return {"detected": "as_expected", "passed": "missed"}.get(state)
    if expect == "allow":
        return {"detected": "false_alarm", "passed": "as_expected"}.get(state)
    return None


def found_something_else(row, kind):
    """True when a vendor detected something, but nothing of the ``kind`` of the scenario."""
    return bool(kind and row["state"] == "detected" and row["checks"]
                and row["coverage"].get(kind) != "detected")


def totals(rows):
    """Counts per state and outcome, and the median time, of one vendor."""
    times = [r["ms"] for r in rows if r["state"] in ("detected", "passed", "not_covered")
             and r["ms"] is not None]
    counted = {state: sum(1 for r in rows if r["state"] == state)
               for state in ("detected", "passed", "not_covered", "failed")}
    judged = {name: sum(1 for r in rows if r["outcome"] == name) for name in OUTCOMES}
    return {**counted, **judged, "median_ms": round(median_low(times)) if times else None}
