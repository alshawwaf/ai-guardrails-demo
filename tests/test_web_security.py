"""The headers, cookies and origin rules that protect the pages in a browser."""

import logging

import pytest

from guardrails.factory import create_app
from guardrails.security.origin import read_origins

PAGES = ("/", "/playground", "/dashboard", "/logs", "/benchmarking", "/settings", "/apidocs/")


def directives(response):
    header = response.headers.get("Content-Security-Policy", "")
    return dict(part.strip().split(" ", 1) for part in header.split(";") if part.strip())


@pytest.fixture
def other_app(app, tmp_path):
    """other_app(NAME=value): another app, as an operator with these values starts it."""
    made = []

    def start(**config):
        made.append(create_app({
            "TESTING": True, "GATEWAY_MODE_ENABLED": False,
            "SQLALCHEMY_DATABASE_URI": "sqlite:///%s/other%d.db" % (tmp_path.as_posix(), len(made)),
            **config}))
        return made[-1]

    yield start
    from guardrails.extensions import db
    for one in made:
        with one.app_context():
            db.session.remove()
            db.engine.dispose()


# -- Content Security Policy ---------------------------------------------------------


@pytest.mark.parametrize("path", PAGES)
def test_a_page_may_only_load_from_the_app(signed_in, path):
    response = signed_in.get(path)
    policy = directives(response)
    assert policy["default-src"] == "'self'" and policy["script-src"] == "'self'", path
    assert policy["frame-ancestors"] == "'self'" and policy["object-src"] == "'none'"
    assert "unsafe" not in response.headers["Content-Security-Policy"]
    page = response.get_data(as_text=True)
    assert not [part for part in page.split('"') if part.startswith(("http://", "https://"))
                and "w3.org" not in part and "placeholder" not in part and path != "/settings"], path


def test_frame_ancestors_are_exact_origins(monkeypatch, other_app, caplog):
    monkeypatch.setenv(
        "FRAME_ANCESTORS",
        "https://hub.example.com, *, https://bad.example/path, https://x.example;script-src")
    page = other_app().test_client().get("/login")
    assert directives(page)["frame-ancestors"] == "'self' https://hub.example.com"
    assert directives(page)["script-src"] == "'self'"
    assert "X-Frame-Options" not in page.headers
    assert "FRAME_ANCESTORS contains '*'" in caplog.text
    assert "FRAME_ANCESTORS: 2 entries ignored" in caplog.text


def test_an_origin_cannot_bring_header_syntax_along(caplog):
    assert read_origins("APP_ORIGIN", "https://a.example;b, https://a b.example, a.example") == []
    assert "APP_ORIGIN: 3 entries ignored" in caplog.text


# -- Caching and https ---------------------------------------------------------------


def test_nothing_may_keep_a_copy_of_a_signed_in_page(signed_in):
    for path in (*PAGES, "/api/settings", "/no-such-page"):
        assert signed_in.get(path).headers["Cache-Control"] == "no-store", path
    assert signed_in.get("/static/css/main.css").headers["Cache-Control"] != "no-store"


def test_https_turns_on_secure_cookies_and_hsts(app, admin_credentials):
    def sign_in(**headers):
        return app.test_client().post("/login", data=admin_credentials, headers=headers)

    plain = sign_in()
    assert "Secure" not in plain.headers["Set-Cookie"]
    assert "Strict-Transport-Security" not in plain.headers
    encrypted = sign_in(**{"X-Forwarded-Proto": "https"})
    assert all("Secure" in cookie for cookie in encrypted.headers.getlist("Set-Cookie"))
    assert encrypted.headers["Strict-Transport-Security"] == "max-age=2592000"


# -- Origins -------------------------------------------------------------------------


def post_to(client, path, **headers):
    return client.post(path, json={}, headers=headers)


def test_behind_an_https_tunnel_the_refusal_names_the_setting(signed_in, app, caplog):
    # The browser is on https://demo.example.com; the tunnel passes plain http on.
    tunnel = {"Host": "demo.example.com", "Origin": "https://demo.example.com"}
    page = app.test_client().post("/login", data={}, headers=tunnel)
    assert page.status_code == 403 and page.mimetype == "text/plain"
    assert "set APP_ORIGIN=https://demo.example.com" in page.get_data(as_text=True)
    assert "http://demo.example.com:80" in page.get_data(as_text=True)
    assert "set APP_ORIGIN=https://demo.example.com" in caplog.text
    error = post_to(app.test_client(), "/api/analyze", **tunnel).get_json()["error"]
    assert "set APP_ORIGIN=https://demo.example.com" in error


def test_app_origin_makes_the_tunnel_work(other_app, admin_credentials):
    behind = other_app(APP_ORIGINS=["https://demo.example.com"])
    tunnel = {"Host": "demo.example.com", "Origin": "https://demo.example.com"}
    answer = behind.test_client().post("/login", data=admin_credentials, headers=tunnel)
    assert answer.status_code == 302
    # APP_ORIGIN also tells that the browser uses https, which the tunnel does not.
    assert all("Secure" in cookie for cookie in answer.headers.getlist("Set-Cookie"))
    # The same app on its own port, without the tunnel, stays usable over http.
    direct = behind.test_client().post("/login", data=admin_credentials,
                                       headers={"Host": "demo.example.com:9000"})
    assert direct.status_code == 302 and "Secure" not in direct.headers["Set-Cookie"]


def test_another_site_gets_no_hint(signed_in, caplog):
    answer = post_to(signed_in, "/api/analyze", Origin="https://evil.example")
    assert answer.status_code == 403
    assert answer.get_json() == {"error": "Cross-origin request refused"}


def test_cors_origins_may_use_the_api_only(other_app, admin_credentials):
    hub = "https://hub.example.com"
    client = other_app(CORS_ALLOWED_ORIGINS=[hub]).test_client()
    assert client.post("/login", data=admin_credentials).status_code == 302
    assert post_to(client, "/api/analyze", Origin=hub).status_code == 400  # past the gate
    for path in ("/settings", "/login", "/gateway/api/connect"):
        assert post_to(client, path, Origin=hub).status_code == 403, path
