"""The agent walk-through: a scripted agent, and a real scan of every step it takes.

What the user asks, which tools the agent calls and what the tools return is written in
scenarios/walkthroughs.json. No model is asked and no tool exists, so the story is the
same every time. Each step is sent to AI Guardrails before it would take effect.
"""

import os
import uuid
from datetime import datetime

from guardrails.documents import text_of
from guardrails.guard_client import short_names
from guardrails.library import LIBRARY_FOLDER, read_file
from guardrails.pipeline import RunRequest, run_guarded
from guardrails.trace import TRACE_VERSION, guard_view
from guardrails.verdicts import verdict_of_stages

AFTER_BLOCK = ("stop", "continue")
NOTE = ("The agent and its tools are scripted, and nothing was really sent or changed. "
        "The scans are live.")
NOTE_UNPROTECTED = ("The agent and its tools are scripted, and nothing was really sent or "
                    "changed. Nothing was scanned.")
# Status of the scan -> state of the step.
_STATES = {"pass": "passed", "detect": "detected", "block": "stopped", "error": "failed"}


def load_walkthroughs():
    """The scripts, every step with its complete message and its segments."""
    return [{**script, "steps": [_complete(step) for step in script["steps"]]}
            for script in read_file(os.path.join(LIBRARY_FOLDER, "walkthroughs.json"))]


def _complete(step):
    segments = [{"text": s["text"], "hidden": bool(s.get("hidden"))} for s in step.get("segments", [])]
    message = {**step["message"], "content": text_of(segments)} if segments else step["message"]
    return {**step, "message": message, "segments": segments}


def walk(script, guard, provider, after_block="stop"):
    """Take the steps of a script. Returns a WalkReport.

    Without ``guard`` nothing is scanned: the unprotected agent. With "continue" the steps
    after a block are scanned too, to show that each of them would be stopped. A scan that
    fails always ends the walk.
    """
    messages = [{"role": "system", "content": script["system_prompt"]}]
    runs, states = [], []
    for step in script["steps"]:
        messages = [*messages, step["message"]]
        if guard is None:
            states.append("not_checked")
            continue
        if "failed" in states or ("stopped" in states and after_block == "stop"):
            states.append("not_reached")
            continue
        run = run_guarded(RunRequest(
            prompt=script["steps"][0]["message"]["content"], messages=messages, provider=provider,
            tools=script["tools"], scan_only=True), guard)
        runs.append(run)
        states.append(_STATES[_scan_of(run).status])
    return WalkReport(script, messages, runs, states, after_block)


def _scan_of(run):
    """A conversation that ends with the agent is scanned as outbound."""
    return run.inbound if run.inbound.status != "off" else run.outbound


class WalkReport:
    """The views of a finished walk: its trace, the API answer and the log entry."""

    def __init__(self, script, messages, runs, states, after_block):
        self.id = str(uuid.uuid4())
        self.failed = "failed" in states
        self._time = datetime.now().astimezone()
        self._script = script
        stages = [{**guard_view(_scan_of(run)), "id": "step_%d" % number}
                  for number, run in enumerate(runs, 1)]
        vectors = short_names(name for run in runs for name in _scan_of(run).types)
        self.trace = {
            "version": TRACE_VERSION,
            "id": self.id,
            "created_at": self._time.isoformat(timespec="seconds"),
            "mode": "agent",
            "on_personal_data": "block",
            "compare": None,
            "scenario": None,
            "walkthrough": {
                "id": script["id"], "title": script["title"], "after_block": after_block,
                "protected": bool(stages), "scripted": True,
                "note": NOTE if stages else NOTE_UNPROTECTED},
            "input": {"messages": messages, "tools": script["tools"], "documents": []},
            "verdict": verdict_of_stages(stages),
            "stopped_at": next((s["id"] for s in stages if s["status"] in ("block", "error")), None),
            "total_ms": sum(run.total_ms for run in runs),
            "attack_vectors": vectors,
            "stages": stages,
            "steps": _steps(script, states, len(stages)),
            "delivered": {"text": None, "segments": [], "tool_calls": [], "reason": "agent"},
            "withheld": None,
            "error": next((run.error for run in runs if run.error), None),
        }

    def log_entry(self):
        """The walk-through as store_run() takes it."""
        trace = self.trace
        stopped = trace["verdict"] == "blocked"
        return {
            "id": self.id,
            "timestamp": self._time.strftime("%Y-%m-%d %H:%M:%S"),
            "prompt": self._script["steps"][0]["message"]["content"],
            "result": {"flagged": stopped, "detected": stopped or bool(trace["attack_vectors"]),
                       "attack_vectors": trace["attack_vectors"]},
            "attack_vectors": trace["attack_vectors"],
            "request": {"mode": "agent", "walkthrough": trace["walkthrough"]},
            "error": trace["error"],
            "verdict": trace["verdict"],
            "total_ms": trace["total_ms"],
            "trace": trace,
        }


def _steps(script, states, scanned):
    """The timeline. ``effect`` says what this step did, or why it did nothing."""
    steps = []
    for number, (step, state) in enumerate(zip(script["steps"], states, strict=True), 1):
        effect = {"stopped": step["stopped"], "failed": "The scan failed, so the agent stops here.",
                  "not_reached": None}.get(state, step["passed"])
        steps.append({
            "number": number,
            "stage_id": "step_%d" % number if number <= scanned else None,
            "state": state,
            "effect": effect,
            **{name: step[name] for name in ("kind", "title", "say", "message", "segments")},
        })
    return steps
