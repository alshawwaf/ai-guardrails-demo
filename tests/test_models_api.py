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
        fake = scanner_class(name)
        monkeypatch.setattr("llm_guard.input_scanners." + name, fake)
        monkeypatch.setattr(app_module, name, fake, raising=False)
    monkeypatch.setattr("llm_guard.model.Model", lambda path: path)
    monkeypatch.setattr(app_module, "Model", lambda path: path, raising=False)
    for name in ("AutoModel", "AutoTokenizer"):
        monkeypatch.setattr("transformers.%s.from_pretrained" % name, lambda *a, **k: None)
    monkeypatch.setattr(app_module, "LLM_GUARD_MODELS", copy.deepcopy(app_module.LLM_GUARD_MODELS))
    monkeypatch.setattr(app_module, "LLM_GUARD_PIPELINE", {})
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


@pytest.mark.parametrize("model_id", ["deberta-v3-base", "BanTopics"])
def test_download_model(logged_in_client, model_manager, model_id):
    response = logged_in_client.post("/api/models/download", json={"id": model_id})
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True and model_id in data["message"]


def test_download_unknown_model(logged_in_client, model_manager):
    response = logged_in_client.post("/api/models/download", json={"id": "nope"})
    assert response.status_code == 404
    assert response.get_json() == {"error": "Unknown model or scanner"}


@pytest.mark.parametrize("path", ["/api/models/toggle", "/api/models/download"])
def test_model_id_is_required(logged_in_client, model_manager, path):
    for body in ({}, {"id": ""}, {"id": 5}, {"id": "x" * 101}):
        assert logged_in_client.post(path, json=body).status_code == 400
