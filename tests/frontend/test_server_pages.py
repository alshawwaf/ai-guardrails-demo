"""What the sign-in, settings and error templates say, without a browser."""

from __future__ import annotations

import re

import pytest

SECRET_ENV = {"openai": "OPENAI_API_KEY", "azure-openai": "AZURE_OPENAI_API_KEY"}


@pytest.fixture
def settings_page(logged_in_client, clean_settings):
    """settings_page() -> HTML."""
    return lambda: logged_in_client.get("/settings").get_data(as_text=True)


def pane_state(html, service):
    pane = html.split('id="pane-%s"' % service, 1)[1].split("</section>", 1)[0]
    found = re.search(r'class="pill[^"]*" data-state="(\w+)"', pane)
    return found and found.group(1)


# ---- error pages -----------------------------------------------------------------


def test_unknown_page_has_the_header_of_the_app(logged_in_client):
    response = logged_in_client.get("/no-such-page")
    html = response.get_data(as_text=True)
    assert response.status_code == 404 and response.mimetype == "text/html"
    assert "There is no page at this address" in html and 'id="site-nav"' in html
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]


def test_error_page_keeps_the_headers_of_the_error(logged_in_client):
    response = logged_in_client.put("/dashboard")
    assert response.status_code == 405 and "GET" in response.headers["Allow"]


def test_api_and_static_errors_do_not_become_pages(logged_in_client):
    for path in ("/api/no-such-call", "/static/no-such-file.js"):
        response = logged_in_client.get(path)
        assert response.status_code == 404
        assert "site-header" not in response.get_data(as_text=True), path


def test_a_crash_shows_the_error_page(app_module, logged_in_client, monkeypatch):
    def crash(*_args, **_kwargs):
        raise RuntimeError("made-up detail")

    monkeypatch.setitem(app_module.app.view_functions, "pages.dashboard", crash)
    monkeypatch.setitem(app_module.app.config, "PROPAGATE_EXCEPTIONS", False)
    response = logged_in_client.get("/dashboard")
    html = response.get_data(as_text=True)
    assert response.status_code == 500
    assert "The app made a mistake" in html and "made-up detail" not in html


def test_a_crash_of_the_database_still_gets_an_answer(app_module, logged_in_client, monkeypatch):
    def crash(*_args, **_kwargs):
        raise RuntimeError("made-up detail")

    monkeypatch.setattr("guardrails.api.helpers.render_template", crash)
    response = logged_in_client.get("/no-such-page")
    assert response.status_code == 404
    assert "made-up detail" not in response.get_data(as_text=True)


def test_signing_out_is_a_button_of_a_form(logged_in_client):
    html = logged_in_client.get("/settings").get_data(as_text=True)
    form = html.split('action="/logout"', 1)[0].rsplit("<form", 1)[1]
    assert 'method="post"' in form


# ---- sign-in -----------------------------------------------------------------------


def test_failed_sign_in_keeps_the_email_as_text(client):
    response = client.post("/login", data={"email": '"><b>x@example.com', "password": "wrong-password"})
    html = response.get_data(as_text=True)
    assert response.status_code == 401
    assert "<b>x@example.com" not in html and "&lt;b&gt;x@example.com" in html
    assert "wrong-password" not in html


# ---- settings ----------------------------------------------------------------------


def test_settings_without_keys(settings_page):
    html = settings_page()
    assert pane_state(html, "guardrails") == "none"
    assert pane_state(html, "ollama") == "address"  # never shown as ready: nobody asked the server
    assert "Ollama only" in html


def test_a_key_from_the_environment_is_named_as_such(settings_page, monkeypatch):
    monkeypatch.setenv(SECRET_ENV["openai"], "not-a-real-key-ab12")
    html = settings_page()
    assert pane_state(html, "openai") == "set"
    assert "The server environment sets the key <code>****ab12</code>" in html
    assert "not-a-real-key" not in html
    assert 'name="clear_openai_api_key"' not in html


def test_azure_needs_more_than_a_key(settings_page, monkeypatch):
    monkeypatch.setenv(SECRET_ENV["azure-openai"], "not-a-real-key-ab12")
    assert pane_state(settings_page(), "azure-openai") == "partial"
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "http://aoai.example.invalid")  # not https: not used
    assert pane_state(settings_page(), "azure-openai") == "partial"
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "https://aoai.example.invalid")
    assert pane_state(settings_page(), "azure-openai") == "set"


def test_a_refused_save_claims_no_state_it_does_not_know(app_module, logged_in_client, settings_page, monkeypatch):
    monkeypatch.setenv(SECRET_ENV["azure-openai"], "not-a-real-key-ab12")
    form = {"azure_openai_endpoint": "https://aoai.example.invalid", "ollama_timeout": "abc"}
    html = logged_in_client.post("/settings", data=form).get_data(as_text=True)
    assert "Nothing was saved." in html
    assert pane_state(html, "azure-openai") is None


def test_every_service_has_a_place_for_its_test_button(settings_page):
    html = settings_page()
    panes = re.findall(r'id="pane-([\w-]+)"', html)
    assert len(panes) == 8  # seven services and the default model
    assert re.findall(r'class="settings-check" data-check="([\w-]+)"', html) == panes


def submitted(html):
    """The fields a browser sends when nobody changes anything."""
    form = html.split('class="split settings-form"', 1)[1].split("</form>", 1)[0]
    fields = {}
    for tag in re.findall(r"<input[^>]*>", form):
        attributes = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
        if attributes["type"] != "checkbox":
            fields[attributes["name"]] = attributes.get("value", "")
    for name, options in re.findall(r'<select[^>]* name="(\w+)"[^>]*>(.*?)</select>', form, re.S):
        chosen = re.findall(r'<option value="([^"]*)"[^>]* selected>', options)
        assert len(chosen) == 1, name
        fields[name] = chosen[0]
    return fields


@pytest.mark.parametrize("provider", ["", "openai", "OpenAI", "no-such-provider"])
def test_saving_the_page_as_it_is_stores_nothing(app_module, logged_in_client, settings_page, monkeypatch, provider):
    """Otherwise the shown values would win over the environment from then on."""
    monkeypatch.setenv("DEFAULT_LLM_PROVIDER", provider)
    monkeypatch.setenv("OLLAMA_API_URL", "http://10.0.0.8:11434")
    monkeypatch.setenv("OLLAMA_TIMEOUT", "45")
    fields = submitted(settings_page())
    assert {"api_key", "ollama_api_url", "default_llm_provider", "default_llm_model"} <= set(fields)
    assert fields["default_llm_provider"] == (provider or "ollama")
    assert logged_in_client.post("/settings", data=fields).status_code == 302
    with app_module.app.app_context():
        assert app_module.Settings.query.count() == 0


def test_the_benchmark_page_is_named_for_llm_guard(settings_page):
    assert re.search(r'LLM Guard.*href="/benchmarking"', settings_page(), re.S)


# ---- playground -------------------------------------------------------------------


def test_playground_has_its_places_and_one_heading(logged_in_client):
    html = logged_in_client.get("/playground").get_data(as_text=True)
    assert html.count("<h1") == 1 and "<noscript" in html
    for place in ("readiness", "library", "composer", "result"):
        assert 'id="%s"' % place in html
    assert "css/pages/playground.css" in html and "css/legacy" not in html


def test_playground_page_holds_no_settings(logged_in_client, clean_settings, monkeypatch):
    """The page reads them from the API, so a value from the settings cannot become HTML."""
    nasty = "</script><script>alert(1)</script>"
    monkeypatch.setenv("DEFAULT_LLM_MODEL", nasty)
    assert "alert(1)" not in logged_in_client.get("/playground").get_data(as_text=True)
    answer = logged_in_client.get("/api/providers")
    assert answer.mimetype == "application/json"
