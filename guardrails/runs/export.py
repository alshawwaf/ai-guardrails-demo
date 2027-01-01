"""Saved runs as JSON and CSV files."""

import csv
import io
import json

CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe_cell(value):
    """Neutralise spreadsheet formula injection: prefix risky cells with a quote."""
    if value is None:
        return ""
    text = str(value)
    if text.startswith(CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def logs_as_json(logs):
    return json.dumps([log.to_dict() for log in logs], indent=2)


def logs_as_csv(logs):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        ["Timestamp", "Prompt", "Status", "Attack Vectors", "Flagged", "Error", "Verdict",
         "Kind", "Provider", "Model", "Time (ms)"]
    )
    cell = csv_safe_cell
    for log in logs:
        status = "Error" if log.error else "Success"
        result = log.result_json or {}
        if result.get("flagged"):
            flagged = "Yes"
        else:
            flagged = "Detected only" if result.get("detected") else "No"
        attack_vectors = ", ".join(log.attack_vectors or [])
        error = log.error or ""
        writer.writerow(
            [
                cell(log.timestamp.strftime("%Y-%m-%d %H:%M:%S")),
                cell(log.prompt),
                cell(status),
                cell(attack_vectors),
                cell(flagged),
                cell(error),
                cell(log.verdict or "unknown"),
                cell(log.kind),
                cell(log.provider),
                cell(log.model),
                cell(log.total_ms),
            ]
        )
    return buffer.getvalue()
