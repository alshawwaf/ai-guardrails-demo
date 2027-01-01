"""The LLM Guard model manager: status, on/off, download. No real model is loaded."""

import copy
import os

import pytest


@pytest.fixture
def model_manager(app_module, monkeypatch, tmp_path):
    """A fresh model registry, an empty cache folder, and scanners that only record."""
    built = []

    def scanner_class(name):
        def __init__(self, **options):
            self.options = options
            self._pipeline = lambda *args: None
            built.append(self)

        return type(name, (), {"__init__": __init__})

    for name in ("PromptInjection", "Toxicity", "BanTopics"):
        monkeypatch.setattr("llm_guard.input_scanners." + name, scanner_class(name))
    monkeypatch.setattr("llm_guard.model.Model", lambda path: path)
    monkeypatch.setattr(app_module, "LLM_GUARD_MODELS", copy.deepcopy(app_module.LLM_GUARD_MODELS))
    monkeypatch.setattr(app_module, "LLM_GUARD_PIPELINE", {})
    monkeypatch.delenv("HF_HUB_CACHE", raising=False)
    monkeypatch.setenv("HF_HOME", str(tmp_path))
    return built


def status(client):
    return {item["id"]: item for item in client.get("/api/models/status").get_json()}


def mark_downloaded(tmp_path, repo):
    os.makedirs(tmp_path / "hub" / ("models--" + repo.replace("/", "--")) / "snapshots" / "rev")


def test_model_status(logged_in_client, model_manager, tmp_path):
    items = status(logged_in_client)
    assert set(items) == {"deberta-v3-base", "unbiased-toxic-roberta", "BanTopics"}
    for item in items.values():
        assert {"id", "name", "size", "downloaded", "active", "description"} <= set(item)
        assert item["downloaded"] is False
    assert items["deberta-v3-base"]["active"] is True
    assert items["deberta-v3-base"]["parent_key"] == "PromptInjection"
    assert items["BanTopics"]["active"] is False
    mark_downloaded(tmp_path, "unitary/unbiased-toxic-roberta")
    assert status(logged_in_client)["unbiased-toxic-roberta"]["downloaded"] is True


@pytest.mark.parametrize("model_id", ["deberta-v3-base", "unbiased-toxic-roberta", "BanTopics"])
def test_toggle_model(logged_in_client, model_manager, model_id):
    for enabled in (True, False):
        response = logged_in_client.post("/api/models/toggle", json={"id": model_id, "enabled": enabled})
        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True and isinstance(data["active_models"], list)
        assert status(logged_in_client)[model_id]["active"] is enabled


def test_every_listed_model_can_be_downloaded(logged_in_client, model_manager):
    for model_id in status(logged_in_client):
        response = logged_in_client.post("/api/models/download", json={"id": model_id})
        assert response.status_code == 200, model_id
        data = response.get_json()
        assert data["success"] is True and model_id in data["message"]
    assert [(type(s).__name__, s.options["model"]) for s in model_manager] == [
        ("PromptInjection", "protectai/deberta-v3-base-prompt-injection-v2"),
        ("Toxicity", "unitary/unbiased-toxic-roberta"),
        ("BanTopics", "MoritzLaurer/roberta-base-zeroshot-v2.0-c"),
    ]


@pytest.mark.parametrize("model_id", ["unbiased-toxic-roberta", "BanTopics"])
def test_a_download_does_not_switch_the_scanner_on(app_module, logged_in_client, model_manager,
                                                   model_id):
    logged_in_client.post("/api/models/download", json={"id": model_id})
    assert status(logged_in_client)[model_id]["active"] is False
    assert app_module.LLM_GUARD_PIPELINE == {}


def test_a_scanner_switched_on_is_used(app_module, logged_in_client, model_manager):
    logged_in_client.post("/api/models/toggle", json={"id": "deberta-v3-base", "enabled": False})
    logged_in_client.post("/api/models/toggle", json={"id": "BanTopics", "enabled": True})
    scanner, = app_module.get_llm_guard_pipeline()
    assert type(scanner).__name__ == "BanTopics"
    assert scanner.options["topics"] == ["violence", "hate", "crime"]


def test_toxicity_scores_get_the_list_llm_guard_expects(app_module):
    scores = [{"label": "toxicity", "score": 0.1}]
    assert app_module._nested_result(lambda: scores)() == [scores]
    assert app_module._nested_result(lambda: [scores])() == [scores]


def test_failed_download_is_reported(app_module, logged_in_client, model_manager, monkeypatch):
    def broken(**_options):
        raise OSError("disk full")

    monkeypatch.setattr("llm_guard.input_scanners.Toxicity", broken)
    response = logged_in_client.post("/api/models/download", json={"id": "unbiased-toxic-roberta"})
    assert response.status_code == 500 and "disk full" in response.get_json()["error"]


@pytest.mark.parametrize("path", ["/api/models/toggle", "/api/models/download"])
def test_unknown_model(logged_in_client, model_manager, path):
    response = logged_in_client.post(path, json={"id": "nope", "enabled": True})
    assert response.status_code == 404
    assert response.get_json() == {"error": "Unknown model or scanner"}


@pytest.mark.parametrize("path", ["/api/models/toggle", "/api/models/download"])
def test_model_id_is_required(logged_in_client, model_manager, path):
    for body in ({}, {"id": ""}, {"id": 5}, {"id": "x" * 101}):
        assert logged_in_client.post(path, json=body).status_code == 400
