"""AI Guardrails (Lakera Guard) as a benchmark vendor."""

import time

from guardrails.guard_client import GUARD_VENDOR_NAME, ScanError, screen, short_names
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

    try:
        scan = screen([{"role": "user", "content": text}], config["api_key"],
                      config.get("project_id"), url=config.get("url"))
    except ScanError as exc:
        status = exc.details["status"]
        bad_status = status not in (None, 200)
        res_obj["execution_time"] = round(time.monotonic() - started, 3)
        res_obj["error"] = (
            "AI Guardrails API error: %s" % status if bad_status else exc.message
        )
        res_obj["guardrails_error"] = exc.details
        res_obj["details"] = [clean_log_text(exc.details["error"] or "", 200)]
        return res_obj

    detections = short_names(hit.type for hit in scan.hits)
    flagged = scan.flagged or bool(detections)
    details = ["⚠️ %s" % name.replace("_", " ") for name in detections]
    if flagged and not details:
        details = ["⚠️ flagged, no detector named"]
    if flagged and not scan.flagged:
        details.append("Reported only: the project is in Detect mode" if scan.mode == "detect"
                       else "Reported only: AI Guardrails did not flag the text")
    res_obj.update(
        {
            # Guard gives confidence levels (in raw_response) and no score.
            "score": 100 if flagged else 0,
            "flagged": flagged,
            "action": scan.mode,
            "details": details or ["✓ No threats detected"],
            "detections": detections,
            "raw_response": scan.raw,
            "execution_time": round(time.monotonic() - started, 3),
        }
    )
    return res_obj
