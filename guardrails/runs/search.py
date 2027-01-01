"""Finding saved runs: the filters and the order that Logs and the exports share."""

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional, Tuple

from sqlalchemy import Text, cast, or_

from guardrails.extensions import db, needs_app_context
from guardrails.models import Log

UNKNOWN = "unknown"  # asks for runs without a verdict
RUNS_IN_A_PART = 200
SORT_COLUMNS = {
    "time": Log.timestamp,
    "duration": Log.total_ms,
    "verdict": Log.verdict,
    "kind": Log.kind,
    "provider": Log.provider,
    "model": Log.model,
    "prompt": Log.prompt,
}


@dataclass(frozen=True)
class RunFilter:
    """Which runs, and in which order. An empty field does not filter."""

    start: Optional[datetime] = None  # first day
    end: Optional[datetime] = None  # last day, included
    text: str = ""
    kinds: Tuple[str, ...] = ()
    verdicts: Tuple[str, ...] = ()
    provider: str = ""
    model: str = ""
    attack_vector: str = ""
    sort: str = "time"
    descending: bool = True


def find_runs(wanted):
    """Query for the runs of a RunFilter."""
    query = Log.query.filter(*_conditions(wanted))
    column = SORT_COLUMNS[wanted.sort]
    if wanted.descending:
        # The id decides between runs of the same second, so no page repeats a run.
        return query.order_by(column.desc().nulls_last(), Log.timestamp.desc(), Log.id.desc())
    return query.order_by(column.asc().nulls_last(), Log.timestamp.asc(), Log.id.asc())


def in_parts(query):
    """The runs of a query from find_runs(), a few at a time.

    Every part is a short query of its own: a slow download must not keep a read lock on
    the database. The order is the one of the query.
    """
    ids = [row.id for row in query.with_entities(Log.id)]
    for start in range(0, len(ids), RUNS_IN_A_PART):
        part = ids[start:start + RUNS_IN_A_PART]
        found = _runs_with(part)
        yield from (found[run_id] for run_id in part if run_id in found)


@needs_app_context  # a download goes on after the request has ended
def _runs_with(ids):
    return {run.id: run for run in Log.query.filter(Log.id.in_(ids))}


def _conditions(wanted):
    if wanted.start:
        yield Log.timestamp >= wanted.start
    if wanted.end:
        yield Log.timestamp < wanted.end + timedelta(days=1)
    if wanted.text:
        yield or_(
            Log.uuid == wanted.text,
            *(column.icontains(wanted.text, autoescape=True)
              for column in (Log.prompt, Log.error, Log.model)),
        )
    if wanted.kinds:
        yield Log.kind.in_(wanted.kinds)
    if wanted.verdicts:
        named = Log.verdict.in_(v for v in wanted.verdicts if v != UNKNOWN)
        yield or_(named, Log.verdict.is_(None)) if UNKNOWN in wanted.verdicts else named
    if wanted.provider:
        yield Log.provider == wanted.provider
    if wanted.model:
        yield Log.model == wanted.model
    if wanted.attack_vector:
        # The column holds a JSON list of names. The quotes keep "hate" from finding "hated".
        quoted = json.dumps(wanted.attack_vector)
        yield cast(Log.attack_vectors, Text).contains(quoted, autoescape=True)


def filter_choices():
    """The values that occur in the saved runs, for the filter menus."""
    vectors = {name for names in db.session.scalars(
        db.select(Log.attack_vectors).where(_has_vectors())) for name in names or []}
    return {
        "kinds": _distinct(Log.kind),
        "verdicts": _distinct(Log.verdict) + ([UNKNOWN] if _any_without_verdict() else []),
        "providers": _distinct(Log.provider),
        "models": _distinct(Log.model),
        "attack_vectors": sorted(vectors, key=str.lower),
    }


def _has_vectors():
    return cast(Log.attack_vectors, Text).like("%\"%")


def _distinct(column):
    return list(db.session.scalars(
        db.select(column).where(column.isnot(None)).distinct().order_by(column)))


def _any_without_verdict():
    return db.session.scalar(db.select(Log.id).where(Log.verdict.is_(None)).limit(1)) is not None
