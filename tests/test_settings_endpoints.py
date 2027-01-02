"""The Settings form cannot send a saved key to another server, and saves only changes."""

import pytest

import secure_settings
from guardrails.models import Settings
from guardrails.providers import azure_openai, ollama
from guardrails.providers.registry import MODEL_PROVIDERS
from guardrails.settings.form import validate_plain_setting
from guardrails.settings.registry import BY_KEY, PROVIDER_IDS, SECRET, SETTINGS
from guardrails.settings.store import get_setting, setting_value

OWN, OTHER = "https://own.openai.azure.com", "https://attacker.example"
SERVICES = [
    ("azure_openai_endpoint", "AZURE_OPENAI_ENDPOINT", "azure_openai_api_key", "AZURE_OPENAI_API_KEY"),
    ("azure_cs_endpoint", "AZURE_CONTENT_SAFETY_ENDPOINT", "azure_cs_key", "AZURE_CONTENT_SAFETY_KEY"),
]


@pytest.fixture(params=SERVICES, ids=["azure openai", "content safety"])
def service(request):
    return request.param


@pytest.fixture
def value_of(app):
    def _value(key):
        with app.app_context():
            return get_setting(key)

    return _value


def test_a_new_server_needs_the_key_again(signed_in, save_settings, value_of, service):
    field, endpoint, key_field, key = service
    save_settings(**{endpoint: OWN, key: "fake-saved-key"})
    for body in ({field: OTHER}, {field: OWN + ":8443"}, {field: OTHER, key_field: "  "}):
        response = signed_in.post("/settings", data=body)
        assert response.status_code == 400
        assert "Enter the" in response.get_data(as_text=True)
    assert value_of(endpoint) == OWN and value_of(key) == "fake-saved-key"
    assert signed_in.post("/settings", data={field: OTHER, key_field: "fake-new"}).status_code == 302
    assert value_of(endpoint) == OTHER and value_of(key) == "fake-new"


def test_taking_the_endpoint_away_first_does_not_help(signed_in, save_settings, value_of, service):
    field, endpoint, _key_field, key = service
    save_settings(**{endpoint: OWN, key: "fake-saved-key"})
    assert signed_in.post("/settings", data={field: ""}).status_code == 302
    assert signed_in.post("/settings", data={field: OTHER}).status_code == 400
    assert not value_of(endpoint)


def test_a_key_of_the_environment_is_protected_too(signed_in, monkeypatch, value_of, service):
    field, endpoint, key_field, key = service
    monkeypatch.setenv(key, "fake-env-key")
    monkeypatch.setenv(endpoint, OWN)
    assert signed_in.post("/settings", data={field: OTHER}).status_code == 400
    # An own key for the other server, and then removing it, would bring the real one back.
    assert signed_in.post("/settings", data={field: OTHER, key_field: "fake-x"}).status_code == 302
    assert signed_in.post("/settings", data={"clear_" + key_field: "1"}).status_code == 400
    assert signed_in.post("/settings", data={"clear_" + key_field: "1", field: ""}).status_code == 302
    assert not value_of(endpoint) and not value_of(key)


def test_the_reason_names_where_the_key_comes_from(signed_in, save_settings, monkeypatch, service):
    field, endpoint, _key_field, key = service
    monkeypatch.setenv(key, "fake-env-key")
    page = signed_in.post("/settings", data={field: OTHER}).get_data(as_text=True)
    assert "from the environment of the server" in page and "saved key" not in page.split("errors")[0]
    save_settings(**{endpoint: OWN, key: "fake-saved-key"})
    assert "than the saved key was entered for" in signed_in.post(
        "/settings", data={field: OTHER}).get_data(as_text=True)


def test_another_path_on_the_same_server_is_fine(signed_in, save_settings, value_of, service):
    field, endpoint, _key_field, key = service
    save_settings(**{endpoint: OWN, key: "fake-saved-key"})
    assert signed_in.post("/settings", data={field: OWN + "/proxy"}).status_code == 302
    assert value_of(endpoint) == OWN + "/proxy"


@pytest.mark.parametrize("address", ["http://10.0.0.5/?", "http://10.0.0.5/#x", "http://u:p@10.0.0.5",
                                     "http://169.254.169.254"])
def test_ollama_address_must_be_a_plain_server(signed_in, value_of, address):
    assert signed_in.post("/settings", data={"ollama_api_url": address}).status_code == 400
    assert value_of("OLLAMA_API_URL") is None


def test_unchanged_fields_are_not_saved(app, signed_in, monkeypatch, value_of):
    """They show the environment and defaults, which must stay in charge."""
    monkeypatch.setenv("DEMO_PROJECT_ID", "project-env")
    monkeypatch.setenv("OLLAMA_API_URL", "http://10.0.0.8:11434")
    form = {"project_id": "project-env", "ollama_api_url": "http://10.0.0.8:11434",
            "ollama_timeout": "120", "azure_openai_deployment": "gpt-4o-mini-2024-07-18",
            "openai_api_key": "fake-key"}
    assert signed_in.post("/settings", data=form).status_code == 302
    for key in ("DEMO_PROJECT_ID", "OLLAMA_API_URL", "OLLAMA_TIMEOUT", "AZURE_OPENAI_DEPLOYMENT"):
        assert value_of(key) is None, key
    assert value_of("OPENAI_API_KEY") == "fake-key"


def test_defaults_shown_in_the_form_are_the_ones_used(app, save_settings, monkeypatch):
    save_settings(AZURE_OPENAI_API_KEY="fake", AZURE_OPENAI_ENDPOINT=OWN)
    monkeypatch.delenv("OLLAMA_API_URL")
    monkeypatch.setenv("OLLAMA_CONTAINER_HOST", "no-such-container.invalid")
    with app.app_context():
        assert azure_openai.is_configured() and azure_openai.list_models() == ["gpt-4o-mini-2024-07-18"]
        assert ollama.resolve_ollama_url() == "http://localhost:11434"


def test_a_missing_container_name_is_not_looked_up_every_time(app, monkeypatch):
    lookups = []

    def slow_lookup(host):
        lookups.append(host)
        raise OSError("no such name")

    monkeypatch.setenv("OLLAMA_API_URL", "http://localhost:11434")
    monkeypatch.delenv("OLLAMA_CONTAINER_HOST")
    monkeypatch.setattr(ollama.socket, "gethostbyname", slow_lookup)
    monkeypatch.setattr(ollama, "HOST_CACHE", {})
    with app.app_context():
        for _ in range(3):
            assert ollama.resolve_ollama_url() == "http://localhost:11434"
        assert len(lookups) == 1
        monkeypatch.setattr(ollama, "HOST_CACHE_SECONDS", -1)  # the minute is over
        monkeypatch.setattr(ollama.socket, "gethostbyname", lambda host: "10.0.0.2")
        assert ollama.resolve_ollama_url() == "http://ollama-cpu:11434"


# ---------------------------------------------------------------------------
# The table of settings drives the lookup, the form, the checks and /api/settings
# ---------------------------------------------------------------------------


def status_of(client, key):
    return next(s for s in client.get("/api/settings").get_json()["settings"] if s["key"] == key)


def test_the_table_is_consistent():
    assert len({s.key for s in SETTINGS}) == len({s.field for s in SETTINGS}) == len(SETTINGS)
    for setting in SETTINGS:
        assert secure_settings.is_secret_key(setting.key) is (setting.kind == SECRET), setting.key
        if setting.default:
            assert validate_plain_setting(setting, setting.default) == (setting.default, None)
        if setting.sends_key:
            assert BY_KEY[setting.sends_key].kind == SECRET
    assert set(PROVIDER_IDS) == set(MODEL_PROVIDERS)


def test_every_setting_can_be_saved_through_the_form(signed_in, value_of):
    samples = {"secret": "fake-key", "text": "some-name", "https_url": "https://azure.example.invalid",
               "http_url": "http://10.0.0.8:11434", "seconds": "45", "provider": "gemini"}
    form = {s.field: samples[s.kind] for s in SETTINGS}
    assert signed_in.post("/settings", data=form).status_code == 302
    for setting in SETTINGS:
        assert value_of(setting.key) == samples[setting.kind], setting.key
        assert status_of(signed_in, setting.key)["source"] == "saved"
    assert "fake-key" not in signed_in.get("/api/settings").get_data(as_text=True)


@pytest.mark.parametrize("key, name", [(s.key, n) for s in SETTINGS for n in s.environment_names])
def test_the_source_of_a_value_is_told(app, signed_in, save_settings, monkeypatch, key, name):
    default = BY_KEY[key].default
    for other in BY_KEY[key].environment_names:
        monkeypatch.delenv(other, raising=False)
    assert status_of(signed_in, key)["source"] == ("default" if default else "")
    monkeypatch.setenv(name, "from-environment")
    assert status_of(signed_in, key)["source"] == "env"
    with app.app_context():
        assert setting_value(key) == "from-environment"
    save_settings(**{key: "from-settings"})
    assert status_of(signed_in, key)["source"] == "saved"
    with app.app_context():
        assert setting_value(key) == "from-settings"


def test_a_value_that_applies_anyway_is_not_kept(app, signed_in, save_settings, monkeypatch, value_of):
    monkeypatch.setenv("OLLAMA_API_URL", "http://10.0.0.8:11434")
    save_settings(OLLAMA_API_URL="http://10.0.0.9:11434", OLLAMA_TIMEOUT="60", DEMO_PROJECT_ID="old")
    form = {"ollama_api_url": "http://10.0.0.8:11434", "ollama_timeout": "120", "project_id": ""}
    assert signed_in.post("/settings", data=form).status_code == 302
    monkeypatch.setenv("OLLAMA_API_URL", "http://10.0.0.10:11434")
    with app.app_context():
        assert setting_value("OLLAMA_API_URL") == "http://10.0.0.10:11434"
        assert Settings.query.count() == 0


def test_a_failed_save_changes_nothing(app, signed_in, save_settings, monkeypatch, value_of):
    save_settings(GEMINI_API_KEY="fake-old-key")

    def broken(*_args):
        raise RuntimeError("no settings key")

    monkeypatch.setattr("secure_settings.sign", broken)  # the endpoint is written last
    form = {"gemini_api_key": "fake-new-key", "clear_openai_api_key": "1", "project_id": "new",
            "azure_cs_endpoint": "https://cs.example.invalid"}
    assert signed_in.post("/settings", data=form).status_code == 500
    assert value_of("GEMINI_API_KEY") == "fake-old-key" and value_of("DEMO_PROJECT_ID") is None


def test_a_new_key_with_its_remove_box_is_refused(signed_in, save_settings, value_of):
    save_settings(OPENAI_API_KEY="fake-old-key")
    response = signed_in.post("/settings", data={"openai_api_key": "fake-new", "clear_openai_api_key": "1"})
    assert response.status_code == 400 and "not both" in response.get_data(as_text=True)
    assert value_of("OPENAI_API_KEY") == "fake-old-key"


def test_an_unknown_default_provider_is_refused_and_reported(signed_in, monkeypatch):
    response = signed_in.post("/settings", data={"default_llm_provider": "nope"})
    assert response.status_code == 400 and "must be one of" in response.get_data(as_text=True)
    monkeypatch.setenv("DEFAULT_LLM_PROVIDER", "nope")
    assert signed_in.get("/api/providers").get_json()["default"]["provider"] == "ollama"
    assert "Default model provider must be one of" in signed_in.get("/settings").get_data(as_text=True)
