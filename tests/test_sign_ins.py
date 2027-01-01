"""A sign-in is kept on the server: it can end, and then every copy of its cookie ends."""

import html
import re
import time
from urllib.parse import unquote, urlencode

import pytest

from guardrails.extensions import db
from guardrails.factory import create_app
from guardrails.models import SignIn


def session_cookie(client):
    return client.get_cookie("session").value


def with_cookie(app, value):
    client = app.test_client()
    client.set_cookie("session", value)
    return client


def status(client):
    return client.get("/api/settings").status_code


REAL_TIME = time.time


def move_clock(monkeypatch, seconds):
    """Let the app believe that it is this many seconds later than it really is."""
    monkeypatch.setattr(time, "time", lambda: REAL_TIME() + seconds)


def sign_ins(app):
    with app.app_context():
        return SignIn.query.all()


def test_a_copied_cookie_ends_with_the_sign_out(app, signed_in):
    copy = with_cookie(app, session_cookie(signed_in))
    assert status(copy) == 200
    assert signed_in.post("/logout").status_code == 302
    assert status(copy) == 401 and status(signed_in) == 401
    assert sign_ins(app) == []


def test_signing_out_needs_a_post(signed_in):
    assert signed_in.get("/logout").status_code == 405
    assert status(signed_in) == 200
    other_site = {"Origin": "https://evil.example"}
    assert signed_in.post("/logout", headers=other_site).status_code == 403
    assert status(signed_in) == 200
    assert 'action="/logout"' in signed_in.get("/logs").get_data(as_text=True)


def test_two_browsers_sign_out_on_their_own(app, signed_in, admin_credentials):
    other = app.test_client()
    other.post("/login", data=admin_credentials)
    signed_in.post("/logout")
    assert status(other) == 200


@pytest.mark.parametrize("name, value", [
    ("DEFAULT_ADMIN_PASSWORD", "another-made-up-password"),
    ("DEFAULT_ADMIN_PASSWORD_HASH", "scrypt:32768:8:1$made-up$00"),
    ("DEFAULT_ADMIN_EMAIL", "somebody.else@example.com"),
])
def test_a_changed_account_signs_everybody_out(app, signed_in, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    assert status(signed_in) == 401
    assert sign_ins(app) == []


@pytest.mark.parametrize("page", ["/logs?verdict=blocked&q=a%20b", "/runs/some-id", "/#override", "/settings"])
def test_sign_in_goes_to_the_page_that_was_asked_for(app, admin_credentials, page):
    client = app.test_client()
    asked = client.get(page)
    login = asked.headers.get("Location")
    if "#" in page:  # only the browser knows this part, so the script of the page sends it
        login = "/login?" + urlencode({"ended": "1", "next": page})
    form = client.get(login).get_data(as_text=True)
    assert ("You were signed out." in form) is ("#" in page)
    action = html.unescape(re.search(r'action="([^"]+)"', form).group(1))
    assert client.post(action, data={**admin_credentials, "password": "wrong"}).status_code == 401
    answer = client.post(action, data=admin_credentials)
    assert answer.status_code == 302 and unquote(answer.headers["Location"]) == unquote(page)
    assert unquote(client.get(action).headers["Location"]) == unquote(page)  # signed in already


@pytest.mark.parametrize("target", [
    "https://evil.example/", "//evil.example/logs", "/\\evil.example", "/\t/evil.example", "logs", "",
    "javascript:alert(1)", "/login", "/logout", "/api/logs", "/static/js/core/api.js", "/nothing-here",
    "/logs?" + "x" * 3000])
def test_sign_in_never_leaves_the_pages_of_this_app(app, admin_credentials, target):
    answer = app.test_client().post("/login", query_string={"next": target}, data=admin_credentials)
    assert answer.headers["Location"] == "/playground"


def test_an_idle_sign_in_ends_with_an_explanation(signed_in, monkeypatch):
    move_clock(monkeypatch, 8 * 3600 - 120)
    assert status(signed_in) == 200  # this request starts the idle time again
    move_clock(monkeypatch, 2 * (8 * 3600 - 120))
    assert status(signed_in) == 200
    move_clock(monkeypatch, 24 * 3600 + 60)
    answer = signed_in.get("/logs")
    assert answer.status_code == 302 and answer.headers["Location"] == "/login?next=/logs"
    page = signed_in.get("/login").get_data(as_text=True)
    assert "You were signed out: nothing happened for 8 hours. Sign in again." in page


def test_a_busy_sign_in_ends_too(app, signed_in, monkeypatch):
    for hours in range(7, 72, 7):
        move_clock(monkeypatch, hours * 3600)
        assert status(signed_in) == 200, hours
    move_clock(monkeypatch, 72 * 3600 + 60)
    assert status(signed_in) == 401
    assert sign_ins(app) == []


def test_old_sign_ins_are_removed(app, signed_in, admin_credentials, monkeypatch):
    move_clock(monkeypatch, 9 * 3600)
    app.test_client().post("/login", data=admin_credentials)
    assert len(sign_ins(app)) == 1


def test_a_sign_in_survives_a_restart_and_its_token_is_not_stored(app, signed_in):
    with signed_in.session_transaction() as session:
        token = session["sign_in"]
    uri = app.config["SQLALCHEMY_DATABASE_URI"]
    assert token not in [row.id for row in sign_ins(app)]
    restarted = create_app({"GATEWAY_MODE_ENABLED": False, "SQLALCHEMY_DATABASE_URI": uri})
    assert status(with_cookie(restarted, session_cookie(signed_in))) == 200
    with restarted.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.mark.parametrize("content", [
    {"_user_id": "admin"}, {"_user_id": "admin", "sign_in": "made-up"},
    {"_user_id": "admin", "sign_in": 7}])
def test_a_session_without_a_record_is_not_signed_in(app, content):
    # The first one is the session of an older version of the app.
    client = app.test_client()
    with client.session_transaction() as session:
        session.update(content)
    assert status(client) == 401


def test_the_limits_come_from_the_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("SESSION_IDLE_MINUTES", "30")
    monkeypatch.setenv("SESSION_MAX_HOURS", "0")
    made = create_app({"GATEWAY_MODE_ENABLED": False,
                       "SQLALCHEMY_DATABASE_URI": "sqlite:///" + (tmp_path / "x.db").as_posix()})
    assert made.config["SESSION_IDLE_MINUTES"] == 30 and made.config["SESSION_MAX_HOURS"] == 1
    with made.app_context():
        db.engine.dispose()


def test_an_ended_sign_in_closes_its_management_session(logged_in_client, app_module, monkeypatch):
    dropped = []
    context = app_module.app.extensions["gateway_mode"]
    monkeypatch.setattr(context.store, "drop", lambda owner, reason: dropped.append(owner) or True)
    with logged_in_client.session_transaction() as session:
        session["gw_sid"] = "a-browser"
    move_clock(monkeypatch, 9 * 3600)
    assert status(logged_in_client) == 401
    assert dropped == [("admin", "a-browser")]
