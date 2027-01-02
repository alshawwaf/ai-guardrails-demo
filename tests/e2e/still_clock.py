"""A clock that stands still, so that the pictures of the documents are the same every time."""

from __future__ import annotations

import datetime as real

MOMENT = real.datetime(2026, 1, 12, 14, 5)  # made up; no picture shows the day


class _Kind(type):
    """A datetime made elsewhere is one too."""

    def __instancecheck__(cls, value):
        return isinstance(value, real.datetime)


class StillDatetime(real.datetime, metaclass=_Kind):
    @classmethod
    def now(cls, tz=None):
        return MOMENT.astimezone(tz) if tz else MOMENT
