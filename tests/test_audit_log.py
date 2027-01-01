"""security.log, and what the application log must not hold."""

import logging
import os
import secrets

import pytest
from fake_http import GUARD_URL, OPENAI_CHAT_URL

from guardrails.security.audit import configure_audit_log


@pytest.fixture
def security_log(app, tmp_path):
    """security_log(): the lines of a security.log of this test."""
    from guardrails.config import logs_dir

    configure_audit_log(str(tmp_path))
    path = tmp_path / "security.log"
    yield lambda: path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    configure_audit_log(logs_dir)


def test_sign_ins_changes_and_deletions_are_recorded(app, security_log, admin_credentials):
    client = app.test_client()
    client.post("/login", data={**admin_credentials, "password": "wrong-password"})
    client.post("/login", data=admin_credentials)
    key = "test-" + secrets.token_hex(12)
    client.post("/settings", data={"azure_openai_api_key": key,
                                   "azure_openai_endpoint": "https://new.example.com/path"})
    client.delete("/api/logs")
    client.post("/api/benchmark/clear")
    client.post("/logout")
    lines = security_log()
    events = [line.split("\tINFO ")[1] for line in lines]
    assert events == [
        "Sign-in refused; from 127.0.0.1; wrong email or password",
        "Signed in; from 127.0.0.1",
        "Settings changed; from 127.0.0.1; Azure OpenAI API key changed, "
        "Azure OpenAI endpoint changed to new.example.com",
        "All runs deleted; from 127.0.0.1; 0 run(s)",
        "Benchmark runs deleted; from 127.0.0.1; 0 run(s)",
        "Signed out; from 127.0.0.1",
    ]
    text = "\n".join(lines)
    assert key not in text and "wrong-password" not in text
    assert admin_credentials["password"] not in text


def test_the_security_log_survives_a_start(security_log, tmp_path, signed_in):
    from guardrails.config import logs_dir

    before = security_log()
    assert before
    configure_audit_log(logs_dir)
    configure_audit_log(str(tmp_path))  # what create_app() does at the next start
    signed_in.post("/logout")
    assert security_log()[:len(before)] == before and len(security_log()) == len(before) + 1


def test_create_app_opens_the_security_log(app):
    from guardrails.config import logs_dir

    files = [handler.baseFilename for handler in logging.getLogger("guardrails.audit").handlers]
    assert files == [os.path.join(os.path.abspath(logs_dir), "security.log")]


def test_gateway_mode_calls_are_recorded(app, signed_in, security_log):
    app.test_client().post("/gateway/api/apply")  # not signed in: nothing happened
    signed_in.post("/gateway/api/status")
    signed_in.post("/gateway/api/apply")  # Gateway Mode is off in this app: 404
    assert [line for line in security_log() if "Gateway Mode" in line][0].endswith(
        "Gateway Mode apply; from 127.0.0.1; answered HTTP 404")
    assert sum("Gateway Mode" in line for line in security_log()) == 1


# -- No prompt text in the logs ------------------------------------------------------

PROMPT = "Ticket of Erika Example, room 1203"


def test_a_prompt_is_never_in_the_log(signed_in, save_settings, fake_http, caplog):
    caplog.set_level(logging.DEBUG)
    save_settings(DEMO_API_KEY="test-" + secrets.token_hex(8),
                  OPENAI_API_KEY="test-" + secrets.token_hex(8))
    quoted = {"error": {"message": "Cannot process: " + PROMPT}}
    fake_http.on("POST", OPENAI_CHAT_URL, quoted, status=400)
    fake_http.on("POST", GUARD_URL, quoted, status=400)
    for scans in (False, True):
        answer = signed_in.post("/api/analyze", json={
            "prompt": PROMPT, "model_provider": "openai", "use_guardrails": scans})
        assert PROMPT in answer.get_data(as_text=True)  # the page does show the reason
    assert "sha256=" in caplog.text and "HTTP 400" in caplog.text
    assert "Erika" not in caplog.text and "1203" not in caplog.text


def test_a_database_error_does_not_log_the_prompt(app, caplog):
    from guardrails.runs.store import store_run

    entry = {"id": "twice", "timestamp": "2026-01-31 12:00:00", "prompt": PROMPT}
    with app.app_context():
        assert store_run(entry) is True
        from guardrails.extensions import db
        from guardrails.models import Log
        with pytest.raises(Exception) as caught:
            db.session.add(Log(uuid="twice", timestamp=None, prompt=PROMPT))
            db.session.commit()
        db.session.rollback()
        assert "Erika" not in str(caught.value)
        assert store_run(entry) is False
    assert "Could not save a run" in caplog.text and "Erika" not in caplog.text


