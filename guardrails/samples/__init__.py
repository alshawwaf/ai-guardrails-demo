"""Example runs for a first look without any key.

They are files, recorded with "python -m guardrails.samples.record". They never appear
in Logs or on the Dashboard, and every trace in them says that it is a sample.
"""

import json
import os
import re

FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")
LABEL = "Sample: not a live scan"
NOTES = {
    "simulated": "The answers of AI Guardrails and of the model were made up for this sample.",
    "recorded": "Recorded earlier from AI Guardrails and a real model.",
}
SUMMARY_FIELDS = ("id", "title", "description", "kind", "scenario_id", "source", "label", "note",
                  "verdicts")


def load_samples():
    """All samples in the order of their number in the file name."""
    samples = []
    for name in sorted(os.listdir(FOLDER)):
        if name.endswith(".json"):
            with open(os.path.join(FOLDER, name), encoding="utf-8") as file:
                samples.append(json.load(file))
    return samples


def find_sample(sample_id):
    """A sample, or None."""
    if not re.fullmatch(r"[a-z0-9-]{1,60}", sample_id):
        return None
    return next((sample for sample in load_samples() if sample["id"] == sample_id), None)


def traces_of(sample):
    """Its traces by side; a run and a walk-through have only one, named "run"."""
    result = sample["result"]
    if sample["kind"] == "comparison":
        return {side: result[side]["trace"] for side in ("unprotected", "protected")}
    return {"run": result["trace"]}
