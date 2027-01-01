"""Saved runs as JSON and CSV files."""

import csv
import io
import json
import textwrap

CSV_HEADER = ("Timestamp", "Prompt", "Status", "Attack Vectors", "Flagged", "Error", "Verdict",
              "Kind", "Provider", "Model", "Time (ms)")
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe_cell(value):
    """Neutralise spreadsheet formula injection: prefix risky cells with a quote.

    A NUL character becomes a replacement mark: Python 3.10 cannot write it to a CSV file.
    """
    if value is None:
        return ""
    text = str(value).replace("\0", "\ufffd")
    if text.startswith(CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def logs_as_json(logs):
    """Yields the parts of a JSON list, so a large export is never in memory as a whole."""
    opening = "[\n"
    for log in logs:
        yield opening + textwrap.indent(json.dumps(log.to_dict(), indent=2), "  ")
        opening = ",\n"
    yield "[]" if opening == "[\n" else "\n]"


_FLAGGED = {"blocked": "Yes", "masked": "Masked", "detected_only": "Detected only"}


def _flagged(log):
    """The column "Flagged". It follows the verdict, so the two never disagree."""
    result = log.result_json or {}
    if log.verdict in _FLAGGED:
        return _FLAGGED[log.verdict]
    if log.verdict is None and result.get("flagged"):
        return "Yes"
    return "Detected only" if result.get("detected") else "No"  # found, and then a step failed


def logs_as_csv(logs):
    """Yields one line per run, after the header."""
    yield _csv_line(CSV_HEADER)
    cell = csv_safe_cell
    for log in logs:
        status = "Error" if log.error else "Success"
        attack_vectors = ", ".join(log.attack_vectors or [])
        error = log.error or ""
        yield _csv_line(
            [
                cell(log.timestamp.strftime("%Y-%m-%d %H:%M:%S")),
                cell(log.prompt),
                cell(status),
                cell(attack_vectors),
                cell(_flagged(log)),
                cell(error),
                cell(log.verdict or "unknown"),
                cell(log.kind),
                cell(log.provider),
                cell(log.model),
                cell(log.total_ms),
            ]
        )


def _csv_line(cells):
    line = io.StringIO()
    csv.writer(line).writerow(cells)
    return line.getvalue()
