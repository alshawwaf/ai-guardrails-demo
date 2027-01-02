"""Finding saved runs: the filters and the order that Logs and the exports share."""

import json
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from sqlalchemy import Text, cast, or_

from guardrails.extensions import db, needs_app_context
from guardrails.models import Log

# The time menu of Logs and the ranges of the Dashboard, so a number there leads to as many
# runs here.
TIME_SPANS = {
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}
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

    start: datetime | None = None
    end: datetime | None = None  # the first moment that is left out
    text: str = ""
    kinds: tuple[str, ...] = ()
    verdicts: tuple[str, ...] = ()
    provider: str = ""
    model: str = ""
    attack_vector: str = ""
    sort: str = "time"
    descending: bool = True


def matching_runs(wanted):
    """Query for the runs of a RunFilter, in no order."""
    return Log.query.filter(*_conditions(wanted))


def find_runs(wanted):
    """Query for the runs of a RunFilter."""
    query = matching_runs(wanted)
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
        yield Log.timestamp < wanted.end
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
        quoted = spelling_key(json.dumps(wanted.attack_vector))
        names = db.func.lower(cast(Log.attack_vectors, Text))
        for mark in " _-":
            names = db.func.replace(names, mark, "")
        yield names.contains(quoted, autoescape=True)


def count_choices(wanted):
    """How many runs each verdict and each kind would show. The filter of the same name is
    left out, so the numbers say what another choice there would give."""
    return {
        "verdicts": _count_by(Log.verdict, replace(wanted, verdicts=())),
        "kinds": _count_by(Log.kind, replace(wanted, kinds=())),
    }


def _count_by(column, wanted):
    rows = db.session.execute(
        db.select(column, db.func.count()).where(*_conditions(wanted)).group_by(column))
    return {name or UNKNOWN: count for name, count in rows}


def filter_choices():
    """The values that occur in the saved runs, for the filter menus."""
    found = {name for names in db.session.scalars(
        db.select(Log.attack_vectors).where(has_vectors())) for name in names or []}
    return {
        "kinds": _distinct(Log.kind),
        "verdicts": _distinct(Log.verdict) + ([UNKNOWN] if _any_without_verdict() else []),
        "providers": _distinct(Log.provider),
        "models": _distinct(Log.model),
        "attack_vectors": sorted(one_spelling_each(found).values(), key=str.lower),
    }


def spelling_key(text):
    """The same for "Hate" and "hate", and for "Prompt Injection" and "PromptInjection"."""
    return text.lower().replace(" ", "").replace("_", "").replace("-", "")


def one_spelling_each(names):
    """{spelling_key: name}. Vendors write the name of one detector in different ways. One of them
    stands for all: the one in lower case, as AI Guardrails writes it, when there is one."""
    chosen = {}
    for name in sorted(names, key=lambda name: (not name.islower(), name)):
        chosen.setdefault(spelling_key(name), name)
    return chosen


def has_vectors():
    """True in the database for a run in which a detector fired."""
    return cast(Log.attack_vectors, Text).like("%\"%")


def _distinct(column):
    return list(db.session.scalars(
        db.select(column).where(column.isnot(None)).distinct().order_by(column)))


def _any_without_verdict():
    return db.session.scalar(db.select(Log.id).where(Log.verdict.is_(None)).limit(1)) is not None
