"""create_app(): everything that happens when the app starts, in order."""

import os

from flask import Flask
from werkzeug.exceptions import HTTPException

import secure_settings
from gateway_mode import init_gateway_mode, install_sigterm_exit
from guardrails import api, web
from guardrails.api.helpers import (
    ApiError,
    answer_api_error,
    answer_http_error,
    answer_unexpected_error,
)
from guardrails.batch import EXTENSION as BATCHES
from guardrails.batch import Batches
from guardrails.benchmark.jobs import EXTENSION, BenchmarkJobs
from guardrails.config import (
    TRUSTED_PROXY_HOPS,
    basedir,
    database_uri,
    debug_enabled,
    env_flag,
    env_int,
    instance_dir,
    log_path,
    logs_dir,
)
from guardrails.database import (
    enable_sqlite_secure_delete,
    enable_unicode_search,
    ensure_sqlite_parent_dir,
    report_old_database_place,
    restrict_sqlite_file_mode,
)
from guardrails.extensions import bind_app, db, init_swagger, login_manager
from guardrails.limits import limiter
from guardrails.logging_setup import configure_logging
from guardrails.runs.legacy_import import migrate_logs_from_file
from guardrails.runs.store import record_gateway_log
from guardrails.runs.upgrade import upgrade_log_rows, upgrade_logs_table
from guardrails.security.audit import audit_gateway_call, configure_audit_log
from guardrails.security.auth import report_weak_password
from guardrails.security.cookies import SessionCookie
from guardrails.security.gate import enforce_same_origin_and_login
from guardrails.security.headers import add_security_headers
from guardrails.security.keys import prepare_settings_key, session_key
from guardrails.security.origin import configure_cors, read_origins
from guardrails.security.proxy import apply_proxy_fix
from guardrails.settings.store import get_setting
from guardrails.settings.upgrade import migrate_plaintext_secrets


def create_app(config=None):
    """Build and start the app. ``config`` overrides values of app.config.

    Background threads use the app that was created last (extensions.bind_app).
    """
    # Owner-only when created here: it holds the session key, the settings key and
    # the SQLite database (an existing directory's mode is left alone).
    os.makedirs(instance_dir, mode=0o700, exist_ok=True)
    secure_settings.configure(instance_dir)
    configure_logging(log_path)  # before anything can write to the log
    configure_audit_log(logs_dir)

    # root_path: templates, static files and Gateway Mode's data stay at the
    # repository root, next to app.py.
    app = Flask("app", root_path=basedir, instance_path=instance_dir)
    bind_app(app)
    app.config.update(_config_from_environment())
    app.config.update(config or {})
    apply_proxy_fix(app, app.config["TRUSTED_PROXY_HOPS"])
    app.secret_key = session_key()
    app.session_interface = SessionCookie()
    prepare_settings_key()
    report_weak_password()

    _add_gate_and_headers(app)
    limiter.init_app(app)  # after the gate: a refused request does not use up a limit
    init_swagger(app)
    report_old_database_place(app.config["SQLALCHEMY_DATABASE_URI"])
    ensure_sqlite_parent_dir(app.config["SQLALCHEMY_DATABASE_URI"])
    db.init_app(app)
    app.extensions[EXTENSION] = BenchmarkJobs(app)
    app.extensions[BATCHES] = Batches(app)
    _add_routes(app)
    with app.app_context():
        _prepare_database()
    return app


def _config_from_environment():
    cookie_secure = env_flag("SESSION_COOKIE_SECURE", False)
    return {
        "DEBUG": debug_enabled(),
        "TEMPLATES_AUTO_RELOAD": debug_enabled(),
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "SESSION_COOKIE_SECURE": cookie_secure,
        # A sign-in ends after this long without a request, and after this long at most.
        "SESSION_IDLE_MINUTES": env_int("SESSION_IDLE_MINUTES", 480, minimum=5, maximum=10080),
        "SESSION_MAX_HOURS": env_int("SESSION_MAX_HOURS", 72, minimum=1, maximum=720),
        "REMEMBER_COOKIE_HTTPONLY": True,
        "REMEMBER_COOKIE_SAMESITE": "Lax",
        "REMEMBER_COOKIE_SECURE": cookie_secure,
        "MAX_CONTENT_LENGTH": env_int("MAX_CONTENT_LENGTH", 2 * 1024 * 1024, minimum=1024),
        "SQLALCHEMY_DATABASE_URI": database_uri,
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
        # Database errors go to the log, and the values in a statement include prompts.
        "SQLALCHEMY_ENGINE_OPTIONS": {"hide_parameters": True},
        "TRUSTED_PROXY_HOPS": TRUSTED_PROXY_HOPS,
        # The browser-facing origin(s) of this app, e.g. https://demo.example.com, for a
        # reverse proxy that sends neither the original Host port nor X-Forwarded-*.
        # Optional: by default the origin is worked out from each request.
        "APP_ORIGINS": read_origins("APP_ORIGIN", os.getenv("APP_ORIGIN", "")),
        # Other sites that may show the app in a frame.
        "FRAME_ANCESTORS": read_origins("FRAME_ANCESTORS", os.getenv("FRAME_ANCESTORS", "")),
        # Off by default: the console can sign in to any management server the user
        # names, which a shared or public site must not offer.
        "GATEWAY_MODE_ENABLED": env_flag("GATEWAY_MODE_ENABLED", False),
    }


def _add_gate_and_headers(app):
    login_manager.init_app(app)
    # Off unless CORS_ORIGINS lists explicit origins.
    app.config.setdefault(
        "CORS_ALLOWED_ORIGINS", configure_cors(app, os.getenv("CORS_ORIGINS", "")))
    app.before_request(enforce_same_origin_and_login)
    app.after_request(add_security_headers)
    app.after_request(audit_gateway_call)

    @app.context_processor
    def template_helpers():
        return {"gateway_mode_enabled": app.config["GATEWAY_MODE_ENABLED"]}


def _add_routes(app):
    """Every route sits behind the gate, those of Gateway Mode too."""
    app.register_error_handler(ApiError, answer_api_error)
    app.register_error_handler(HTTPException, answer_http_error)
    app.register_error_handler(Exception, answer_unexpected_error)
    for blueprint in web.BLUEPRINTS + api.BLUEPRINTS:
        app.register_blueprint(blueprint)
    if app.config["GATEWAY_MODE_ENABLED"]:
        init_gateway_mode(app, get_setting=get_setting, record_log=record_gateway_log)
    # Python ignores "docker stop" (SIGTERM) when it is process 1, with or without Gateway Mode.
    install_sigterm_exit()


def _prepare_database():
    enable_sqlite_secure_delete()
    enable_unicode_search()
    db.create_all()
    upgrade_logs_table()
    restrict_sqlite_file_mode()
    migrate_plaintext_secrets()
    migrate_logs_from_file()
    upgrade_log_rows()
