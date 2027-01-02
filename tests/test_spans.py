"""Finding and masking matches, whatever unit their offsets count in."""

import pytest

from guardrails.guard_client import Match
from guardrails.spans import Span, locate, masked_text, merge, repeats, segments

TEXT = "Caf\u00e9 \U0001f600 write to jo@example.com today"
MAIL = "jo@example.com"


def offsets(unit):
    before = TEXT[:TEXT.index(MAIL)]
    size = {"characters": len, "utf-16": lambda t: len(t.encode("utf-16-le")) // 2,
            "bytes": lambda t: len(t.encode("utf-8"))}[unit]
    return size(before), size(before) + size(MAIL)


@pytest.mark.parametrize("unit", ["characters", "utf-16", "bytes"])
def test_a_match_behind_an_emoji_is_found_in_every_unit(unit):
    span = locate(TEXT, Match("pii/email", *offsets(unit), text=MAIL))
    assert TEXT[span.start:span.end] == MAIL


def test_the_matched_text_wins_over_wrong_offsets():
    span = locate(TEXT, Match("pii/email", 900, 950, text=MAIL))
    assert TEXT[span.start:span.end] == MAIL
    assert locate(TEXT, Match("pii/email", 0, 4, text="not in the text")) is None


def test_of_two_equal_texts_only_the_offsets_can_choose():
    assert locate("ab ab ab", Match("pii", 3, 5, text="ab")) == Span(3, 5, "pii")
    assert locate("ab ab ab", Match("pii", 4, 5, text="ab")) is None


def test_repeats_are_whole_words():
    assert repeats("Jo, Join Jo", "Jo", "pii/name") == [Span(0, 2, "pii/name"), Span(9, 11, "pii/name")]
    assert repeats("+1 555, +1 555", "+1 555", "pii") == [Span(0, 6, "pii"), Span(8, 14, "pii")]
    assert repeats("a b", " ", "pii") == []


def test_repeats_in_other_letter_case_count_too():
    assert repeats("JO@example.com", MAIL, "pii/email") == [Span(0, 14, "pii/email")]


def test_without_the_matched_text_only_plain_ascii_is_certain():
    assert locate("call 555", Match("pii", 5, 8)) == Span(5, 8, "pii")
    assert locate(TEXT, Match("pii", 5, 8)) is None
    assert locate("short", Match("pii", 3, 99)) is None
    assert locate("short", Match("pii", -2, 3)) is None


def test_overlapping_spans_become_one_with_the_longest_name():
    spans = [Span(5, 9, "pii/name"), Span(0, 6, "pii/address"), Span(12, 14, "pii/email"),
             Span(13, 14, "pii/name")]
    assert merge(spans) == [Span(0, 9, "pii/address"), Span(12, 14, "pii/email")]


def test_segments_join_to_the_original_and_to_the_masked_text():
    span = locate(TEXT, Match("pii/email", *offsets("bytes"), text=MAIL))
    plain = segments(TEXT, [span])
    assert "".join(p["text"] for p in plain) == TEXT == masked_text(plain)
    assert masked_text(segments(TEXT, [span], mask=True)) == TEXT.replace(MAIL, "[EMAIL]")
    whole = segments("4111", [Span(0, 4, "pii/credit_card")], mask=True)
    assert whole == [{"text": "4111", "type": "pii/credit_card", "replacement": "[CREDIT CARD]"}]
