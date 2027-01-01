"""The AI Guardrails Playground web app. Its code is moving into the package guardrails/."""

import logging
import os

from flask import (
    Flask,
)

# Before guardrails.config loads .env, so that the Hugging Face libraries read their
# cache folder from the real environment only, as they always did.

# isort: split
import secure_settings
from guardrails import api, web
from guardrails.api.helpers import ApiError, answer_api_error
from guardrails.config import (
    MIN_SECRET_KEY_LENGTH,
    TRUSTED_PROXY_HOPS,
    database_uri,
    debug_enabled,
    env_flag,
    env_int,
    instance_dir,
    logs_dir,
    resolve_secret_key,
    secret_key_problem,
)
from guardrails.database import (
    enable_sqlite_secure_delete,
    ensure_sqlite_parent_dir,
    restrict_sqlite_file_mode,
)
from guardrails.extensions import bind_app, db, limiter, login_manager, swagger
from guardrails.logging_setup import configure_logging, startup_warning
from guardrails.models import Log, Settings  # noqa: F401 - Settings is for the tests
from guardrails.runs.export import csv_safe_cell, logs_as_csv, logs_as_json  # noqa: F401
from guardrails.runs.legacy_import import migrate_logs_from_file
from guardrails.runs.store import (  # noqa: F401 - some names are only for the tests
    _ANALYSIS_LOGS_LOCK,
    analysis_logs,
    benchmark_runs,
    delete_all_runs,
    delete_benchmark_runs,
    delete_run,
    load_recent_logs_from_db,
    logs_between_dates,
    record_gateway_log,
    save_log_to_db,
    store_run,
)
from guardrails.security.gate import enforce_same_origin_and_login
from guardrails.security.headers import add_security_headers, chartjs_src
from guardrails.security.origin import configure_cors, parse_cors_origins
from guardrails.security.proxy import apply_proxy_fix
from guardrails.settings.store import delete_setting, get_setting, set_setting  # noqa: F401
from guardrails.settings.upgrade import migrate_plaintext_secrets

# Owner-only when created here: it holds the session key, the settings key and
# the SQLite database (an existing directory's mode is left alone).
os.makedirs(instance_dir, mode=0o700, exist_ok=True)
secure_settings.configure(instance_dir)

configure_logging(logs_dir)

app = Flask(__name__, instance_path=instance_dir)
bind_app(app)
apply_proxy_fix(app, TRUSTED_PROXY_HOPS)

_env_secret = (os.getenv("FLASK_SECRET_KEY") or "").strip()
app.secret_key, _secret_source = resolve_secret_key(_env_secret, instance_dir)
_secret_problem = secret_key_problem(_env_secret)
if _secret_problem == "placeholder":
    startup_warning(
        "FLASK_SECRET_KEY is set to a published placeholder value and was ignored."
    )
elif _secret_problem == "short":
    startup_warning(
        "FLASK_SECRET_KEY is shorter than %d characters and was ignored (a short key "
        "lets anyone forge a sign-in). Generate one with: "
        "python -c \"import secrets; print(secrets.token_hex(32))\"" % MIN_SECRET_KEY_LENGTH
    )
if _secret_source == "generated":
    startup_warning(
        "FLASK_SECRET_KEY is %s: generated instance/.flask_secret (mode 0600). "
        "Set FLASK_SECRET_KEY in .env to keep sessions valid across hosts."
        % ("not set" if _secret_problem == "unset" else "not usable")
    )
elif _secret_source == "ephemeral":
    startup_warning(
        "FLASK_SECRET_KEY is not set and instance/.flask_secret could not be written: "
        "using a random per-process session key (sign-ins end on restart). Set FLASK_SECRET_KEY."
    )
elif _secret_source == "file":
    logging.info("Using the session key from instance/.flask_secret")

_cookie_secure = env_flag("SESSION_COOKIE_SECURE", False)
app.config.update(
    DEBUG=debug_enabled(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_cookie_secure,
    REMEMBER_COOKIE_HTTPONLY=True,
    REMEMBER_COOKIE_SAMESITE="Lax",
    REMEMBER_COOKIE_SECURE=_cookie_secure,
    MAX_CONTENT_LENGTH=env_int("MAX_CONTENT_LENGTH", 2 * 1024 * 1024, minimum=1024),
)

# Fail fast on a malformed SETTINGS_ENCRYPTION_KEY, and report a generated key.
secure_settings.ensure_key()
if secure_settings.key_source() == "generated":
    startup_warning(
        "SETTINGS_ENCRYPTION_KEY is not set: generated instance/.settings_key (mode 0600). "
        "Back it up; saved API keys cannot be decrypted without it."
    )

# --- Flask-Login Configuration ---
login_manager.init_app(app)


app.config.update(
    TRUSTED_PROXY_HOPS=TRUSTED_PROXY_HOPS,
    # CORS: off unless CORS_ORIGINS lists explicit origins.
    CORS_ALLOWED_ORIGINS=configure_cors(app, os.getenv("CORS_ORIGINS", "")),
    # The browser-facing origin(s) of this app, e.g. https://demo.example.com, for a
    # reverse proxy that sends neither the original Host port nor X-Forwarded-*.
    # Optional: by default the origin is worked out from each request.
    APP_ORIGINS=parse_cors_origins(os.getenv("APP_ORIGIN", "")),
    GATEWAY_MODE_ENABLED=env_flag("GATEWAY_MODE_ENABLED", False),
)
app.before_request(enforce_same_origin_and_login)
app.after_request(add_security_headers)


@app.context_processor
def _template_helpers():
    return {
        "chartjs_src": chartjs_src,
        "gateway_mode_enabled": app.config["GATEWAY_MODE_ENABLED"],
    }


app.config["TEMPLATES_AUTO_RELOAD"] = debug_enabled()

limiter.init_app(app)
swagger.init_app(app)

app.register_error_handler(ApiError, answer_api_error)
for blueprint in web.BLUEPRINTS + api.BLUEPRINTS:
    app.register_blueprint(blueprint)


app.config["SQLALCHEMY_DATABASE_URI"] = database_uri
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
ensure_sqlite_parent_dir(app.config["SQLALCHEMY_DATABASE_URI"])
db.init_app(app)


# --- Gateway Mode (Check Point AI Agent Security demo console) ---
# Off unless GATEWAY_MODE_ENABLED is set: the console can sign in to any
# management server the user names, which a shared or public site must not offer.
# Registered before the DB init below so any tables it declares get created.
# Its routes sit behind the global login gate (enforce_same_origin_and_login).
from gateway_mode import init_gateway_mode, install_sigterm_exit  # noqa: E402

if app.config["GATEWAY_MODE_ENABLED"]:
    init_gateway_mode(app, get_setting=get_setting, record_log=record_gateway_log)
# Python ignores "docker stop" (SIGTERM) when it is process 1, so both modes need this.
install_sigterm_exit()

# Initialize DB
with app.app_context():
    enable_sqlite_secure_delete()
    db.create_all()
    restrict_sqlite_file_mode()
    migrate_plaintext_secrets()
    migrate_logs_from_file()
    load_recent_logs_from_db()


if __name__ == "__main__":
    port = int(os.getenv("APP_PORT", 9000))
    # Without APP_HOST the server only answers on this machine; the container
    # start script sets APP_HOST=0.0.0.0. Werkzeug debug (interactive debugger
    # and reloader) only with FLASK_DEBUG=1/true.
    host = os.getenv("APP_HOST", "127.0.0.1")
    app.run(debug=debug_enabled(), host=host, port=port)
