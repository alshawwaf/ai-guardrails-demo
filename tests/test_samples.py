"""The bundled samples: always labelled, never counted, and possible to record again."""

import json

from guardrails import samples
from guardrails.samples.record import PLAN, main, record_all

SAMPLES = samples.load_samples()


def test_the_bundled_samples_are_those_of_the_plan():
    assert [(s["kind"], s["id"], s["verdicts"]) for s in SAMPLES] == [
        (kind, item_id, verdicts) for kind, item_id, _options, verdicts in PLAN]


def test_every_trace_says_that_it_is_a_sample(signed_in):
    listing = signed_in.get("/api/samples").get_json()
    assert listing["label"] == "Sample: not a live scan"
    assert len(listing["samples"]) == len(SAMPLES) and "result" not in listing["samples"][0]
    for entry in listing["samples"]:
        sample = signed_in.get("/api/samples/" + entry["id"]).get_json()
        assert sample["label"] == listing["label"]
        for trace in samples.traces_of(sample).values():
            assert trace["sample"] == {name: sample[name] for name in ("label", "source", "note")}
            assert trace["id"].startswith("sample-") and trace["created_at"] is None
            assert all(s["request"]["curl"] for s in trace["stages"] if s["request"])


def test_samples_are_never_in_the_logs_or_the_numbers(signed_in):
    for entry in signed_in.get("/api/samples").get_json()["samples"]:
        signed_in.get("/api/samples/" + entry["id"])
    assert signed_in.get("/api/logs").get_json()["logs"] == []
    assert signed_in.get("/api/analytics").get_json()["total_runs"] == 0


def test_an_unknown_sample(signed_in):
    for sample_id in ("nope", "..%2f..%2fapp", "CODE"):
        assert signed_in.get("/api/samples/" + sample_id).status_code == 404


def test_made_up_samples_claim_no_time_and_no_account():
    for sample in SAMPLES:
        text = json.dumps(sample)
        assert "127.0.0.1" not in text and "fake-key" not in text and "policy-demo" not in text
        assert "00000000-0000" not in text
        for trace in samples.traces_of(sample).values():
            if sample["source"] == "simulated":
                assert trace["total_ms"] is None and {s["ms"] for s in trace["stages"]} <= {None}
                assert "gpt-" not in text and "claude-" not in text


def test_they_can_be_recorded_again(app, demo_servers, tmp_path):
    with app.app_context():
        assert record_all(str(tmp_path / "out")) == []
    written = [json.loads(path.read_text(encoding="utf-8")) for path in sorted((tmp_path / "out").iterdir())]
    if SAMPLES[0]["source"] == "simulated":
        assert written == SAMPLES  # the files are up to date with the code and the library


def test_an_unexpected_verdict_is_not_written(app, demo_servers, monkeypatch, tmp_path):
    monkeypatch.setenv("DEMO_PROJECT_ID", "project-detect")
    with app.app_context():
        problems = record_all(str(tmp_path / "out"))
    assert len(problems) == len(PLAN) - 1 and "detected_only" in problems[0]
    assert len(list((tmp_path / "out").iterdir())) == 1


def test_recording_needs_a_key(monkeypatch, app, capsys):
    monkeypatch.setattr("guardrails.samples.record.create_app", lambda _config: app)
    assert main([]) == 1 and "no AI Guardrails key" in capsys.readouterr().out
