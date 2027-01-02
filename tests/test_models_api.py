"""The LLM Guard models: status, on/off, background download, loading. Nothing real runs."""

import json
import os
import sys
import threading
from types import SimpleNamespace

import pytest

from guardrails.factory import create_app
from guardrails.scanners.llm_guard import catalogue, service, store
from guardrails.scanners.llm_guard.catalogue import SCANNERS, find_scanner

MODEL_IDS = ["deberta-v3-base", "unbiased-toxic-roberta", "BanTopics"]


def put_files(scanner, leave_out=()):
    """The model as huggingface_hub leaves it in the cache."""
    folder = os.path.join(store.cache_dir(), "models--" + scanner.repo.replace("/", "--"),
                          "snapshots", scanner.revision)
    os.makedirs(folder, exist_ok=True)
    for name in set(scanner.required_files) - set(leave_out):
        with open(os.path.join(folder, name), "w", encoding="utf-8") as file:
            file.write("x")


@pytest.fixture
def models(monkeypatch, tmp_path):
    """No model on disk, none loaded, and scanners that only record how they were built."""
    built = []

    def scanner_class(name):
        def __init__(self, **options):
            self.options = options
            built.append((name, options))

        def scan(self, text):
            return text, True, -1.0

        return type(name, (), {"__init__": __init__, "scan": scan})

    for name in SCANNERS:
        monkeypatch.setattr("llm_guard.input_scanners." + name, scanner_class(name))
    monkeypatch.setattr(service, "_loaded", {})
    monkeypatch.setattr(service, "_model", lambda scanner: scanner.repo)
    monkeypatch.setattr(store, "_downloads", {})
    monkeypatch.delenv("HF_HUB_CACHE", raising=False)
    monkeypatch.setenv("HF_HOME", str(tmp_path))
    return built


@pytest.fixture
def hub(monkeypatch, models):
    """A Hugging Face that waits for ``release`` and then delivers, or raises ``error``."""
    fake = SimpleNamespace(calls=[], error=None, release=threading.Event(), leave_out=())

    def snapshot_download(repo, **options):
        fake.calls.append((repo, options))
        assert fake.release.wait(20)
        if fake.error:
            raise fake.error
        put_files(next(s for s in SCANNERS.values() if s.repo == repo), fake.leave_out)

    monkeypatch.setattr("huggingface_hub.snapshot_download", snapshot_download)
    yield fake
    fake.release.set()
    wait_for_downloads()


def wait_for_downloads():
    for thread in threading.enumerate():
        if thread.name.startswith("download-"):
            thread.join(20)
            assert not thread.is_alive()


def status(client):
    return {item["id"]: item for item in client.get("/api/models/status").get_json()}


def scan(client):
    return client.post("/api/scan/llmguard", json={"prompt": "hello"}).get_json()


def switch(client, model_id, enabled):
    return client.post("/api/models/toggle", json={"id": model_id, "enabled": enabled})


# -- Status and switching ---------------------------------------------------------


def test_model_status(signed_in, models):
    items = status(signed_in)
    assert list(items) == MODEL_IDS
    for item in items.values():
        assert {"id", "parent_key", "name", "size", "downloaded", "active", "description"} <= set(item)
        assert item["downloaded"] is False and item["download"]["state"] == "not_downloaded"
    assert [item["active"] for item in items.values()] == [True, False, False]
    assert items["BanTopics"]["size"] == "249 MB"
    put_files(SCANNERS["Toxicity"])
    assert status(signed_in)["unbiased-toxic-roberta"]["downloaded"] is True


@pytest.mark.parametrize("scanner", SCANNERS.values(), ids=list(SCANNERS))
def test_an_interrupted_download_is_not_downloaded(models, scanner):
    for name in scanner.required_files:
        for other in scanner.required_files:
            path = os.path.join(store._folder(scanner), "snapshots", scanner.revision, other)
            if os.path.exists(path):
                os.remove(path)
        put_files(scanner, leave_out=[name])
        assert not store.is_downloaded(scanner), name


@pytest.mark.parametrize("model_id", MODEL_IDS)
def test_toggle_model(signed_in, models, model_id):
    for enabled in (True, False):
        data = switch(signed_in, model_id, enabled).get_json()
        assert data["success"] is True
        assert (find_scanner(model_id).key in data["active_models"]) is enabled
        assert status(signed_in)[model_id]["active"] is enabled


def test_the_choice_survives_a_restart(app, signed_in, models, admin_credentials):
    switch(signed_in, "BanTopics", True)
    switch(signed_in, "deberta-v3-base", False)
    again = create_app({"GATEWAY_MODE_ENABLED": False, "TESTING": True,
                        "SQLALCHEMY_DATABASE_URI": app.config["SQLALCHEMY_DATABASE_URI"]})
    client = again.test_client()
    client.post("/login", data=admin_credentials)
    assert [item["active"] for item in status(client).values()] == [False, False, True]
    switch(client, "BanTopics", False)
    assert not any(item["active"] for item in status(client).values())  # all off stays all off
    assert scan(client)["state"] == "not_set_up"


# -- The cache folder -------------------------------------------------------------


@pytest.mark.parametrize("env, expected", [
    ({"HF_HUB_CACHE": "/models/hub-only", "HF_HOME": "/ignored"}, "/models/hub-only"),
    ({"HF_HOME": "/models"}, "/models/hub"),
    ({"XDG_CACHE_HOME": "/cache"}, "/cache/huggingface/hub"),
    ({}, "~/.cache/huggingface/hub"),
    ({"HF_HOME": "models_cache"}, "{basedir}/models_cache/hub"),
])
def test_one_cache_folder_for_everything(monkeypatch, env, expected):
    for name in ("HF_HUB_CACHE", "HF_HOME", "XDG_CACHE_HOME"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    expected = os.path.expanduser(expected.replace("{basedir}", store.basedir))
    drive = os.path.splitdrive(store.basedir)[0] if expected.startswith("/") else ""
    assert os.path.normpath(store.cache_dir()) == os.path.normpath(drive + expected)


# -- Downloads --------------------------------------------------------------------


def test_a_download_runs_in_the_background(signed_in, hub):
    response = signed_in.post("/api/models/download", json={"id": "BanTopics"})
    assert response.status_code == 202 and response.get_json()["success"] is True
    # A second click while it runs does not start another one.
    assert signed_in.post("/api/models/download", json={"id": "BanTopics"}).status_code == 202
    assert status(signed_in)["BanTopics"]["download"]["state"] == "downloading"
    assert signed_in.get("/health").status_code == 200
    hub.release.set()
    wait_for_downloads()
    (repo, options), = hub.calls
    scanner = SCANNERS["BanTopics"]
    assert repo == scanner.repo and options["revision"] == scanner.revision
    assert options["cache_dir"] == store.cache_dir()
    assert set(scanner.required_files) <= set(options["allow_patterns"])
    item = status(signed_in)["BanTopics"]
    assert item["downloaded"] is True and item["active"] is False  # downloaded, not switched on
    assert signed_in.post("/api/models/download", json={"id": "BanTopics"}).status_code == 200
    assert len(hub.calls) == 1


def test_the_progress_follows_the_files(signed_in, hub, monkeypatch):
    signed_in.post("/api/models/download", json={"id": "BanTopics"})
    monkeypatch.setattr(store, "_bytes_on_disk", lambda scanner: scanner.weights_bytes // 2)
    assert status(signed_in)["BanTopics"]["download"]["progress"] in (49, 50)
    monkeypatch.setattr(store, "_bytes_on_disk", lambda scanner: scanner.weights_bytes * 2)
    assert status(signed_in)["BanTopics"]["download"]["progress"] == 99  # not done yet


@pytest.mark.parametrize("error, leave_out, message", [
    (OSError("disk full"), (), "disk full"), (None, ("config.json",), "files are missing")])
def test_a_failed_download_is_told_and_can_be_repeated(signed_in, hub, error, leave_out, message):
    hub.error, hub.leave_out = error, leave_out
    hub.release.set()
    signed_in.post("/api/models/download", json={"id": "BanTopics"})
    wait_for_downloads()
    download = status(signed_in)["BanTopics"]["download"]
    assert download["state"] == "failed" and message in download["error"]
    hub.error, hub.leave_out = None, ()
    signed_in.post("/api/models/download", json={"id": "BanTopics"})
    wait_for_downloads()
    assert status(signed_in)["BanTopics"]["downloaded"] is True


def test_a_scan_never_downloads(signed_in, hub):
    data = scan(signed_in)
    assert data["state"] == "not_set_up" and "not downloaded" in data["error"]
    assert hub.calls == [] and data["flagged"] is False


@pytest.mark.parametrize("path", ["/api/models/toggle", "/api/models/download"])
def test_unknown_model(signed_in, models, path):
    response = signed_in.post(path, json={"id": "nope", "enabled": True})
    assert response.status_code == 404
    assert response.get_json() == {"error": "Unknown model or scanner"}
    for body in ({}, {"id": ""}, {"id": 5}, {"id": "x" * 101}):
        assert signed_in.post(path, json=body).status_code == 400


# -- Loading ----------------------------------------------------------------------


def test_scanners_that_are_on_are_loaded_once(signed_in, models):
    for scanner in SCANNERS.values():
        put_files(scanner)
    switch(signed_in, "deberta-v3-base", False)
    switch(signed_in, "BanTopics", True)
    for _ in range(2):
        data = scan(signed_in)
        assert data["state"] == "passed" and [c["name"] for c in data["checks"]] == ["Topics"]
    assert models == [("BanTopics", {"model": SCANNERS["BanTopics"].repo, "threshold": 0.6,
                                     "topics": list(catalogue.BANNED_TOPICS)})]
    assert status(signed_in)["BanTopics"]["loaded"] is True
    switch(signed_in, "BanTopics", False)
    assert status(signed_in)["BanTopics"]["loaded"] is False  # its memory is free again


def test_two_scans_at_once_load_a_model_once(models):
    put_files(SCANNERS["PromptInjection"])
    together = threading.Barrier(4, timeout=20)

    def load():
        together.wait()
        service.load_scanners(["PromptInjection"])

    threads = [threading.Thread(target=load) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(20)
    assert len(models) == 1


def test_a_scanner_that_is_switched_off_meanwhile_still_finishes_the_scan(models, monkeypatch):
    class SwitchedOffAtOnce(dict):
        def __setitem__(self, key, value):
            """Loaded, and removed again by switch_scanner in another request."""

    put_files(SCANNERS["PromptInjection"])
    monkeypatch.setattr(service, "_loaded", SwitchedOffAtOnce())
    ready, problems = service.load_scanners(["PromptInjection"])
    assert list(ready) == ["PromptInjection"] and problems == {}


def test_a_missing_model_is_a_failed_check_next_to_one_that_ran(signed_in, models):
    put_files(SCANNERS["PromptInjection"])
    switch(signed_in, "unbiased-toxic-roberta", True)
    data = scan(signed_in)
    assert data["state"] == "failed" and data["checks_failed"] == ["Toxicity"]
    assert data["coverage"]["prompt_attack"] == "clear"
    assert data["coverage"]["harmful_content"] == "failed"


def test_models_keep_the_settings_of_the_library(monkeypatch, tmp_path):
    import dataclasses

    @dataclasses.dataclass
    class Model:
        path: str
        revision: str = None
        kwargs: dict = dataclasses.field(default_factory=dict)
        pipeline_kwargs: dict = dataclasses.field(default_factory=dict)
        tokenizer_kwargs: dict = dataclasses.field(default_factory=dict)

    monkeypatch.setenv("HF_HUB_CACHE", str(tmp_path))
    default = Model("other", "main", {"a": 1}, {"max_length": 512, "truncation": True}, {"b": 2})
    for scanner in SCANNERS.values():
        module, name = scanner.library_default.split(":")
        monkeypatch.setitem(sys.modules, "llm_guard.input_scanners." + module,
                            SimpleNamespace(**{name: default}))
        model = service._model(scanner)
        files = {"cache_dir": str(tmp_path), "local_files_only": True}
        assert (model.path, model.revision) == (scanner.repo, scanner.revision)
        assert model.kwargs == {"a": 1, **files}
        assert model.pipeline_kwargs == {"max_length": 512, "truncation": True}
        assert model.tokenizer_kwargs == {"b": 2, **files, "use_fast": False}
    assert default.kwargs == {"a": 1}


def test_without_llm_guard_the_answers_say_so(signed_in, models, monkeypatch):
    monkeypatch.setitem(sys.modules, "llm_guard", None)
    monkeypatch.setattr(service, "is_installed", lambda: False)
    result = scan(signed_in)
    assert result["error"] == "LLM Guard is not installed on this server"
    assert result["flagged"] is False and result["state"] == "not_set_up"
    response = signed_in.post("/api/models/download", json={"id": "BanTopics"})
    assert response.status_code == 503
    assert response.get_json() == {"error": "LLM Guard is not installed on this server"}


def test_a_damaged_choice_falls_back_to_the_default(app, save_settings):
    with app.app_context():
        for value in ("{", json.dumps({"a": 1})):
            save_settings(LLM_GUARD_SCANNERS=value)
            assert service.active_scanners() == ["PromptInjection"]


def test_a_test_that_reaches_for_a_real_model_fails(signed_in, app, monkeypatch, tmp_path):
    monkeypatch.setenv("HF_HUB_CACHE", str(tmp_path))
    put_files(SCANNERS["PromptInjection"])
    monkeypatch.setattr(service, "_model", lambda scanner: None)
    with pytest.raises(BaseException) as caught:
        scan(signed_in)
    assert type(caught.value).__name__ == "MlStackUsed"
