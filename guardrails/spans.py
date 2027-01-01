"""Where a detector found something in a text, and how that text looks when it is masked.

The documentation of Guard does not say whether its offsets count characters, UTF-16
units or bytes. Guard also sends the matched text, so the offsets are checked against
it. Callers get ready-made pieces of text and never have to count.
"""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Span:
    """A found piece of a text, in Python characters."""

    start: int
    end: int
    type: str


def locate(text, match):
    """The Span of a guard_client.Match, or None when its place is not certain."""
    if not match.text:
        # In plain ASCII all units are the same. Elsewhere the place would be a guess.
        certain = text.isascii() and 0 <= match.start < match.end <= len(text)
        return Span(match.start, match.end, match.type) if certain else None
    for start, end in _readings(text, match.start, match.end):
        if start >= 0 and text[start:end] == match.text:
            return Span(start, end, match.type)
    # The offsets fit nowhere. Of two equal texts, either one could be meant.
    place = text.find(match.text)
    if place < 0 or text.find(match.text, place + 1) >= 0:
        return None
    return Span(place, place + len(match.text), match.type)


def repeats(text, value, kind):
    """Every place where ``value`` stands in a text, in small or capital letters, but not inside a
    longer word."""
    if not value.strip():
        return []
    pattern = re.escape(value)
    before = r"(?<!\w)" if re.match(r"\w", value) else ""
    after = r"(?!\w)" if re.search(r"\w$", value) else ""
    places = re.finditer(before + pattern + after, text, re.IGNORECASE)
    return [Span(m.start(), m.end(), kind) for m in places]


def _readings(text, start, end):
    """The offsets read as characters, as UTF-16 units and as bytes."""
    yield start, end
    for encoding, width in (("utf-16-le", 2), ("utf-8", 1)):
        raw = text.encode(encoding, "surrogatepass")
        if 0 <= start <= end and end * width <= len(raw):
            try:
                before = raw[: start * width].decode(encoding, "surrogatepass")
                inside = raw[start * width : end * width].decode(encoding, "surrogatepass")
            except UnicodeDecodeError:
                continue
            yield len(before), len(before) + len(inside)


def merge(spans: list[Span]) -> list[Span]:
    """Spans in order, overlapping ones joined. The longest one names the joined span."""
    merged: list[Span] = []
    longest = 0
    for span in sorted(spans, key=lambda s: (s.start, -s.end)):
        length = span.end - span.start
        if merged and span.start < merged[-1].end:
            last = merged.pop()
            name = span.type if length > longest else last.type
            merged.append(Span(last.start, max(last.end, span.end), name))
            longest = max(longest, length)
        else:
            merged.append(span)
            longest = length
    return merged


def placeholder(detector_type):
    """ "pii/credit_card" -> "[CREDIT CARD]" """
    return "[%s]" % detector_type.split("/")[-1].replace("_", " ").upper()


def segments(text, spans, mask=False):
    """The text cut into pieces: [{"text", "type", "replacement"}].

    ``type`` is None between two spans. ``replacement`` is what stands in the masked
    text, or None when the piece stays as it is.
    """
    pieces, position = [], 0
    for span in spans:
        if span.start > position:
            pieces.append(_piece(text[position : span.start]))
        pieces.append(_piece(text[span.start : span.end], span.type,
                             placeholder(span.type) if mask else None))
        position = span.end
    if position < len(text):
        pieces.append(_piece(text[position:]))
    return pieces


def _piece(text, kind: str | None = None, replacement: str | None = None):
    return {"text": text, "type": kind, "replacement": replacement}


def masked_text(pieces):
    """The text of segments() with every placeholder in place."""
    return "".join(p["text"] if p["replacement"] is None else p["replacement"] for p in pieces)
