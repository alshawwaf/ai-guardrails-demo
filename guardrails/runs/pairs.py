"""The two runs of one comparison."""

from guardrails.models import Log


def other_side(run):
    """The id of the run on the other side of the comparison this run belongs to, or None."""
    pair = ((run.trace_json or {}).get("compare") or {}).get("id")
    if not pair:
        return None
    other = Log.query.filter(
        Log.kind == run.kind,
        Log.prompt == run.prompt,  # before the trace, which is slow to read
        Log.id != run.id,
        Log.trace_json["compare"]["id"].as_string() == pair,
    ).first()
    return other.uuid if other else None
