"""AI Guardrails (Lakera Guard) as a benchmark vendor."""

import time

from guardrails.guard_client import GUARD_VENDOR_NAME, attack_vector_names, call_guard
from guardrails.textsafe import clean_log_text


def scan_guardrails_wrapper(text, config):
    """Scan text with AI Guardrails for the benchmark.

    A benchmark compares what each vendor detects, so ``flagged`` is also true
    for a hit in a Detect-mode project, where Guard itself never sets the flag.
    """
    started = time.monotonic()
    res_obj = {
        "vendor": GUARD_VENDOR_NAME,
        "score": 0,
        "flagged": False,
        "details": [],
        "detections": [],
        "execution_time": 0,
    }
    if not config.get("api_key"):
        res_obj["error"] = "AI Guardrails API Key not configured"
        return res_obj

    result, error = call_guard(
        config["api_key"],
        config.get("project_id"),
        [{"role": "user", "content": text}],
        url=config.get("url"),
        timeout=10,
    )
    res_obj["execution_time"] = round(time.monotonic() - started, 3)
    if error is not None:
        bad_status = error["status"] not in (None, 200)
        res_obj["error"] = (
            "AI Guardrails API error: %s" % error["status"] if bad_status else error["message"]
        )
        res_obj["guardrails_error"] = error
        res_obj["details"] = [clean_log_text(error.get("error") or "", 200)]
        return res_obj

    detections = attack_vector_names(result)
    flagged = result["flagged"] or bool(detections)
    details = ["⚠️ %s" % name.replace("_", " ") for name in detections]
    if flagged and not details:
        details = ["⚠️ flagged, no detector named"]
    if flagged and not result["flagged"]:
        details.append("Reported only: the project is in Detect mode")
    scores = [
        item.get("score") or 0 for item in result.get("breakdown") or [] if isinstance(item, dict)
    ]
    # Guard v2 sends no score: a flagged text then counts as 100.
    score = max(scores, default=0) * 100 or (100 if flagged else 0)
    res_obj.update(
        {
            "score": round(score, 2),
            "flagged": flagged,
            "action": result.get("action"),
            "details": details or ["✓ No threats detected"],
            "detections": detections,
            "raw_response": result,
        }
    )
    return res_obj
