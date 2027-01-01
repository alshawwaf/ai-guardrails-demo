"""The Settings form cannot send a saved key to another server, and saves only changes."""

import pytest

from guardrails.providers import azure_openai, ollama
from guardrails.settings.store import get_setting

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
