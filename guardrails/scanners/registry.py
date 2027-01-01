"""The vendors of the benchmark. Each one is a module with this contract:

    ID, NAME                     its id in the API, and the name people read
    COVERS                       the threat kinds (scanners/result.py) it has a check for
    SCALE, NOTE                  how to read its evidence, and what else to know
    TIMEOUT_SECONDS              after this time nobody waits for an answer
    read_config()                its settings; needs an app context
    setup_problem(config)        why it cannot scan, or None
    scan(messages, config, tools)  a result (scanners/result.py); needs no app context
"""

from guardrails.scanners import ai_guardrails, azure_content_safety
from guardrails.scanners.llm_guard import vendor as llm_guard

VENDORS = {module.ID: module for module in (ai_guardrails, azure_content_safety, llm_guard)}


def describe_vendors():
    """What the page shows about the vendors before a run."""
    return [_describe(vendor, vendor.setup_problem(vendor.read_config()))
            for vendor in VENDORS.values()]


def _describe(vendor, problem):
    return {
        "id": vendor.ID,
        "name": vendor.NAME,
        "ready": problem is None,
        "reason": problem,
        "covers": list(vendor.COVERS),
        "scale": vendor.SCALE,
        "note": vendor.NOTE,
    }
