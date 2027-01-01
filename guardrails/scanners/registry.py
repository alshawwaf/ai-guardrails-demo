"""The vendors of the benchmark. Each one is a module with this contract:

    ID, NAME                     its id in the API, and the name people read
    COVERS                       the threat kinds (scanners/result.py) this app uses
                                 a check of it for
    SCALE, NOTE                  how to read its evidence, and what else it has
    COUNTS                       when this app says that it detected something
    READS                        which parts of a conversation it gets
    TIMEOUT_SECONDS              after this time nobody waits for an answer
    read_config()                its settings; needs an app context
    setup_problem(config)        why it cannot scan, or None
    ABOUT                        one sentence about what it is
    SETUP                        where somebody sets it up: a pane of the Settings page, or
                                 "models" for the LLM Guard models
    PROBLEM_STATES               optional, {problem: state} for a problem that is more exact
                                 than "not_set_up"
    MODERATES                    optional, {check: the kinds of harmful content it looks for, in
                                 the names AI Guardrails uses}. Not every vendor has them all
    activity(config)             optional, what a scan is doing right now, or None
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
        "about": vendor.ABOUT,
        "ready": problem is None,
        # ready, not_set_up, or a more exact one: not_installed, off or no_models
        "state": "ready" if problem is None
        else getattr(vendor, "PROBLEM_STATES", {}).get(problem, "not_set_up"),
        "setup": vendor.SETUP,
        "reason": problem,
        "covers": list(vendor.COVERS),
        "scale": vendor.SCALE,
        "note": vendor.NOTE,
        "counts": vendor.COUNTS,
        "reads": vendor.READS,
    }
