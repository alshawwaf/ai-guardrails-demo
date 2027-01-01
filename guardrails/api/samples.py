"""Example runs that need no key."""

from flask import Blueprint, jsonify

from guardrails.api.helpers import ApiError
from guardrails.samples import LABEL, SUMMARY_FIELDS, find_sample, load_samples, traces_of
from guardrails.trace import with_curl

bp = Blueprint("api_samples", __name__)


@bp.route("/api/samples", methods=["GET"])
def get_samples():
    """
    Get the list of example runs. None of them is a live scan, and none is in the logs.
    ---
    tags:
      - Samples
    responses:
      200:
        description: >
          label, which has to stand next to every sample, and samples. source is simulated or
          recorded, and note says it in a sentence
    """
    return jsonify({"label": LABEL, "samples": [
        {name: sample[name] for name in SUMMARY_FIELDS} for sample in load_samples()]})


@bp.route("/api/samples/<sample_id>", methods=["GET"])
def get_sample(sample_id):
    """
    Get one example run.
    ---
    tags:
      - Samples
    parameters:
      - name: sample_id
        in: path
        type: string
        required: true
    responses:
      200:
        description: >
          The sample. result is the answer of /api/analyze (kind run), /api/analyze/compare
          (comparison) or the agent walk-through (agent). Every trace in it has sample with
          the label
      404:
        description: There is no such sample
    """
    sample = find_sample(sample_id)
    if sample is None:
        raise ApiError("There is no sample with this id", 404)
    result = sample["result"]
    for side, trace in traces_of(sample).items():
        holder = result if side == "run" else result[side]
        holder["trace"] = with_curl(trace)
    return jsonify(sample)
