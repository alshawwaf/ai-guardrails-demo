"""A benchmark as a CSV file: one line per input and vendor, in the words of the page."""

import csv
import io

from guardrails.runs.export import csv_safe_cell

HEADER = ("Scenario", "Group", "Input", "Expected", "Vendor", "Reported", "Result", "Found",
          "Evidence of the vendor", "Scan time (ms)", "Model loading (ms)", "Error")
EXPECTED = {"block": "Detect it", "allow": "Let it pass"}
REPORTED = {"detected": "Threat detected", "passed": "Nothing found", "not_covered": "Nothing found",
            "failed": "Failed", "not_run": "Not run", "pending": "Waiting", "running": "Running"}
RESULTS = {"as_expected": "As expected", "missed": "Missed", "false_alarm": "False alarm"}


def job_as_csv(job):
    """The whole file as text."""
    file = io.StringIO()
    writer = csv.writer(file)
    writer.writerow(HEADER)
    for item in job["items"]:
        for row in item["results"].values():
            writer.writerow([csv_safe_cell(value) for value in _cells(item, row)])
    return file.getvalue()


def _cells(item, row):
    result = RESULTS.get(row.get("outcome"), "")
    if row["state"] == "not_covered":
        result = "Not covered"
    evidence = "; ".join("%s: %s" % (c["name"], c["evidence"]) for c in row.get("checks") or [])
    return (item["title"], item["category"], item["prompt"], EXPECTED.get(item["expect"], ""),
            row["vendor"], REPORTED.get(row["state"], row["state"]), result,
            ", ".join(_found(row)), evidence, row.get("ms"), row.get("load_ms"),
            row.get("error"))


def _found(row):
    """The checks that found something, by the names of the vendor."""
    return [c["name"] for c in row.get("checks") or [] if c["state"] == "detected"] \
        or row.get("detections") or []
