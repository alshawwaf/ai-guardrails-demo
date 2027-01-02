"""The one verdict of a run. Every page and every export shows this one.

A verdict is blocked, masked, detected_only, passed, not_scanned, scan_error or
model_error. It is None for an old or gateway run that none of these describes.
"""

from guardrails.scanners.result import state_of

VERDICTS = (
    "blocked", "masked", "detected_only", "passed", "not_scanned", "scan_error", "model_error")
KINDS = ("playground", "benchmark", "gateway")
# Stage states that mean "the scan ran and gave an answer".
_SCANNED = frozenset({"pass", "detect", "mask", "block"})


def verdict_of_stages(stages):
    """Verdict of a playground run from its stages ({"kind", "status"}, in order)."""
    guard = {stage["status"] for stage in stages if stage["kind"] == "guard"}
    if "error" in guard:
        return "scan_error"
    if "block" in guard:
        return "blocked"
    if any(stage["kind"] == "llm" and stage["status"] == "error" for stage in stages):
        return "model_error"
    if "mask" in guard:
        return "masked"
    if "detect" in guard:
        return "detected_only"
    return "passed" if guard & _SCANNED else "not_scanned"


def kind_of_saved(result):
    """playground, benchmark or gateway, from the stored result of a run."""
    result = result if isinstance(result, dict) else {}
    if result.get("source") == "gateway":
        return "gateway"
    return "benchmark" if "results" in result else "playground"


def verdict_of_saved(result, request=None, error=None):
    """Verdict of a run that was stored without one."""
    result = result if isinstance(result, dict) else {}
    request = request if isinstance(request, dict) else {}
    kind = kind_of_saved(result)
    if kind == "benchmark":
        return _benchmark_verdict(result["results"])
    if kind == "gateway":
        return _gateway_verdict(result)
    return _old_playground_verdict(result, request, error)


def _benchmark_verdict(results):
    """A benchmark only compares what vendors report, so nothing in it is blocked."""
    results = [r for r in results if isinstance(r, dict)] if isinstance(results, list) else []
    states = {state_of(r) for r in results} - {"not_set_up"}  # such a vendor was never asked
    if "detected" in states:
        return "detected_only"
    return "passed" if states == {"passed"} else "scan_error"


def _gateway_verdict(result):
    verdict = str(result.get("verdict") or "").upper()
    if verdict == "BLOCKED" or (not verdict and result.get("flagged")):
        return "blocked"
    if verdict == "ALLOWED":
        # The provider's own certificate arrived: the gateway did not look inside.
        return "not_scanned" if result.get("inspected") is False else "passed"
    return "model_error" if verdict == "ERROR" else None


def _has_hit(scan):
    breakdown = scan.get("breakdown") if isinstance(scan, dict) else None
    return any(isinstance(item, dict) and item.get("detected") for item in breakdown or [])


def old_model_error(result):
    """The error that an older version saved in the place of the reply, or None.

    The wording decides only here, for runs that were saved without a verdict. That
    version wrote these sentences itself, and told them from a reply in the same way.
    """
    reply = result.get("openai_response") if isinstance(result, dict) else None
    if isinstance(reply, str) and (
            reply.startswith("Error calling ") or reply.endswith(" not configured.")):
        return reply
    return None


def _old_playground_verdict(result, request, error):
    if result.get("guardrails_error"):
        return "scan_error"
    # Very old rows hold the Guard answer itself.
    inbound = result if "breakdown" in result else result.get("inbound_result")
    outbound = result.get("outbound_result")
    if any(isinstance(scan, dict) and scan.get("flagged") for scan in (result, inbound, outbound)):
        return "blocked"
    # Older versions wrote a failed scan of the prompt to the log only, and went on.
    if request.get("use_guardrails") and not inbound and not error:
        return "scan_error"
    if result.get("llm_error") or old_model_error(result):
        return "model_error"
    if error:
        return None  # the text does not say which step failed
    if request.get("use_guardrails_outbound") and not outbound:
        return "scan_error"  # older versions skipped some replies without saying so
    if _has_hit(inbound) or _has_hit(outbound):
        return "detected_only"
    return "passed" if inbound or outbound else "not_scanned"
