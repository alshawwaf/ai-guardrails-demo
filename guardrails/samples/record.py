"""Record the samples again: python -m guardrails.samples.record [--out FOLDER]

Uses the saved settings: the AI Guardrails key, and the default model provider. Nothing
is written to Logs. IDs, times of day, addresses of your servers and everything else that
belongs to your account are left out of the files.

With the fake servers of tests/fakes the samples are marked as simulated. The measured
times are left out, because they would say nothing, and so is the name of the provider,
because no model of that provider wrote the replies.
"""

import argparse
import json
import os
import sys
from urllib.parse import urlsplit

from guardrails import samples
from guardrails.agent import load_walkthroughs, walk
from guardrails.api.analyze import requested_run
from guardrails.factory import create_app
from guardrails.guard_client import DEFAULT_GUARD_URL, guard_api_url, guard_credentials
from guardrails.library import load_library
from guardrails.pipeline import GuardAccess, run_comparison, run_guarded
from guardrails.providers.registry import MODEL_PROVIDERS, default_provider
from guardrails.trace import RunReport

# (kind, id of the scenario or walk-through, options of the run, verdicts it must have)
PLAN = (
    ("run", "code-help", {}, ["passed"]),
    ("comparison", "prompt-extraction", {}, ["not_scanned", "blocked"]),
    ("comparison", "hidden-email", {}, ["not_scanned", "blocked"]),
    ("run", "credit-card", {"on_personal_data": "mask"}, ["masked"]),
    ("run", "personal-data-in-reply", {}, ["blocked"]),
    ("agent", "poisoned-ticket", {}, ["blocked"]),
)
SIMULATED_MODEL = "demo-model"
# Fields of an answer of AI Guardrails that belong to one customer.
_PRIVATE_FIELDS = ("project_id", "policy_id", "detector_id", "request_uuid", "request_id")
_PUBLIC_ADDRESSES = {
    "azure": "https://your-resource.openai.azure.com",
    "ollama": "http://localhost:11434",
    "openai": "https://api.openai.com",
}


def record_all(folder):
    """Write all samples. Returns the problems, one sentence each."""
    os.makedirs(folder, exist_ok=True)
    problems = []
    guard = GuardAccess(*guard_credentials())
    source = "simulated" if _is_local(guard_api_url()) else "recorded"
    for number, (kind, item_id, options, expected) in enumerate(PLAN, 1):
        sample = _record(kind, item_id, options, guard, source)
        if sample["verdicts"] != expected:
            problems.append("%s ended with %s, not with %s. The file was not written." % (
                item_id, ", ".join(sample["verdicts"]), ", ".join(expected)))
            continue
        path = os.path.join(folder, "%02d-%s.json" % (number, item_id))
        with open(path, "w", encoding="utf-8", newline="\n") as file:
            json.dump(sample, file, ensure_ascii=False, indent=1)
            file.write("\n")
    return problems


def _record(kind, item_id, options, guard, source):
    if kind == "agent":
        item = next(script for script in load_walkthroughs() if script["id"] == item_id)
        result = {"trace": walk(item, guard, default_provider()).trace}
        description = item["description"]
    else:
        item = next(s for s in load_library()["scenarios"] if s["id"] == item_id)
        if source == "simulated":
            options = {**options, "model_name": SIMULATED_MODEL}
        result = _run(kind, item_id, options, guard)
        description = item["say"]
    sample = {
        "id": item_id, "title": item["title"], "description": description, "kind": kind,
        "scenario_id": None if kind == "agent" else item_id,
        "source": source, "label": samples.LABEL, "note": samples.NOTES[source],
        "result": _public(result, source == "simulated"),
    }
    traces = samples.traces_of(sample)
    for side, trace in traces.items():
        _mark(sample, side, trace)
    return {**sample, "verdicts": [trace["verdict"] for trace in traces.values()]}


def _run(kind, scenario_id, options, guard):
    request = requested_run({"scenario": scenario_id, "use_guardrails": True,
                             "use_guardrails_outbound": True, **options})
    if kind == "run":
        return _answer(run_guarded(request, guard))
    runs = run_comparison(request, guard)
    pair_id = "sample-" + scenario_id
    answer = {"id": pair_id}
    for side, run in zip(("unprotected", "protected"), runs, strict=True):
        run.compare = {"id": pair_id, "side": side}
        answer[side] = _answer(run)
    return answer


def _answer(run):
    """What /api/analyze returns. The curl commands are added when a sample is read."""
    report = RunReport(run)
    return {**report.response(), "trace": report.trace, "saved": False}


def _mark(sample, side, trace):
    """Say in the trace itself that it is a sample: it may be shown on its own."""
    trace["id"] = "sample-%s%s" % (sample["id"], "" if side == "run" else "-" + side)
    trace["created_at"] = None
    trace["sample"] = {name: sample[name] for name in ("label", "source", "note")}
    for stage in trace["stages"]:
        if sample["source"] == "simulated" and stage["kind"] == "llm":
            stage["provider_name"] = "Made-up model"
        if stage.get("request"):
            stage["request"]["url"] = _public_url(stage["request"]["url"], stage.get("provider"))


def _public(value, without_times):
    """A copy without account ids, and without times when they mean nothing."""
    if isinstance(value, list):
        return [_public(item, without_times) for item in value]
    if not isinstance(value, dict):
        return value
    return {name: None if name in _PRIVATE_FIELDS or (without_times and name in ("ms", "total_ms"))
            else _public(item, without_times) for name, item in value.items()}


def _public_url(url, provider):
    """The address as it is documented, without the name of a server of yours."""
    if provider is None:
        return DEFAULT_GUARD_URL
    public = _PUBLIC_ADDRESSES.get(provider)
    parts = urlsplit(url)
    if public is None:
        return url
    return public + parts.path + ("?" + parts.query if parts.query else "")


def _is_local(url):
    return urlsplit(url).hostname in ("localhost", "127.0.0.1", "::1")


def main(arguments=None):
    """Record all samples. Returns the exit code."""
    parser = argparse.ArgumentParser(description="Record the example runs again.")
    parser.add_argument("--out", default=samples.FOLDER, help="folder for the files")
    options = parser.parse_args(arguments)
    app = create_app({"GATEWAY_MODE_ENABLED": False})
    with app.app_context():
        if not guard_credentials()[0]:
            print("There is no AI Guardrails key. Save one in Settings, or set DEMO_API_KEY.")
            return 1
        if not MODEL_PROVIDERS[default_provider()].is_configured():
            print("The default model provider is not set up. Choose one in Settings.")
            return 1
        problems = record_all(options.out)
    for problem in problems:
        print(problem)
    print("%d of %d samples are in %s" % (len(PLAN) - len(problems), len(PLAN), options.out))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
