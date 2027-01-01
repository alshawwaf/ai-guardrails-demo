"""What the sign-in, settings and error templates say, without a browser."""

from __future__ import annotations

import re

import pytest

SECRET_ENV = {"openai": "OPENAI_API_KEY", "azure-openai": "AZURE_OPENAI_API_KEY"}


@pytest.fixture
def settings_page(app_module, logged_in_client, monkeypatch):
    """settings_page() -> HTML. No model server is asked."""
    monkeypatch.setattr(app_module, "get_gemini_models", lambda: [])
    monkeypatch.setattr(app_module, "get_ollama_models", lambda: [])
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
    assert "script-src 'self'" in response.headers["Content-Security-Policy"]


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

    monkeypatch.setitem(app_module.app.view_functions, "dashboard", crash)
    monkeypatch.setitem(app_module.app.config, "PROPAGATE_EXCEPTIONS", False)
    response = logged_in_client.get("/dashboard")
    html = response.get_data(as_text=True)
    assert response.status_code == 500
    assert "The app made a mistake" in html and "made-up detail" not in html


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
    assert len(panes) == 7
    assert re.findall(r'class="settings-check" data-check="([\w-]+)"', html) == panes
