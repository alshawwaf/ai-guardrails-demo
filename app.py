"""The AI Guardrails Playground web app. Its code is moving into the package guardrails/."""

import hmac
import json
import logging
import os
from datetime import datetime
from functools import wraps

from flask import (
    Flask,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_limiter.util import get_remote_address
from flask_login import (
    current_user,
    login_required,
    login_user,
    logout_user,
)
from sqlalchemy.exc import SQLAlchemyError

# Before guardrails.config loads .env, so that the Hugging Face libraries read their
# cache folder from the real environment only, as they always did.
from guardrails.scanners.llm_guard import (
    active_scanner_names,
    download_scanner,
    find_llm_guard_model,
    models_status,
    scan_with_llm_guard,
    switch_scanner,
)

# isort: split
import secure_settings
from guardrails.benchmark import (
    BadBenchmark,
    benchmark_log_entry,
    compare_vendors,
    guard_scan_config,
    read_benchmark_payload,
)
from guardrails.config import (
    MIN_SECRET_KEY_LENGTH,
    PLACEHOLDER_PASSWORDS,
    PROMPT_MAX_CHARS,
    TRUSTED_PROXY_HOPS,
    basedir,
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
from guardrails.guard_client import guard_credentials
from guardrails.logging_setup import configure_logging, startup_warning
from guardrails.models import Log, Settings  # noqa: F401 - Settings is for the tests
from guardrails.pipeline import GuardedRun, run_guarded_prompt
from guardrails.providers import anthropic, azure_openai, gemini, ollama, openai
from guardrails.providers.base import forget_models
from guardrails.providers.registry import MODEL_PROVIDERS
from guardrails.runs.analytics import benchmark_numbers, dashboard_numbers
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
from guardrails.scanners import azure_content_safety
from guardrails.scanners.azure_content_safety import scan_with_azure
from guardrails.scanners.lakera import scan_guardrails_wrapper
from guardrails.security.auth import (
    GATEWAY_SESSION_KEY,
    LOGIN_NOT_CONFIGURED_MSG,
    User,
    admin_login_config,
    end_gateway_session,
    password_matches,
)
from guardrails.security.gate import enforce_same_origin_and_login
from guardrails.security.headers import add_security_headers, chartjs_src
from guardrails.security.origin import configure_cors, parse_cors_origins
from guardrails.security.proxy import apply_proxy_fix
from guardrails.settings.form import (
    plain_setting_values,
    raw_plain_setting_values,
    secret_setting_status,
    settings_warnings,
    validate_plain_setting,
)
from guardrails.settings.registry import (
    PLAIN_SETTING_FIELDS,
    SECRET_SETTING_FIELDS,
    SETTING_LABELS,
)
from guardrails.settings.store import delete_setting, get_setting, set_setting, setting_or_env
from guardrails.settings.upgrade import migrate_plaintext_secrets
from guardrails.textsafe import CONTROL_CHARS, clean_log_text, prompt_fingerprint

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


# --- Log hygiene helpers -----------------------------------------------------


def _json_body():
    """The request's JSON object body, or None when missing/invalid/not an object."""
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def _as_bool(value):
    """JSON booleans as-is; common string/number spellings accepted, others False."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return False


def _json_body_required():
    return jsonify({"error": "A JSON object body is required"}), 400


app.config["TEMPLATES_AUTO_RELOAD"] = debug_enabled()

limiter.init_app(app)
swagger.init_app(app)


@app.route("/apidocs/")
def apidocs():
    return render_template("swagger.html")


@app.route("/health")
@limiter.exempt
def health_check():
    """
    Health check endpoint.
    ---
    tags:
      - System
    responses:
      200:
        description: Service is healthy
    """
    return (
        jsonify(
            {
                "status": "healthy",
                "timestamp": datetime.now().isoformat(),
                "version": "1.0.0",
            }
        ),
        200,
    )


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


@app.route("/login", methods=["GET", "POST"])
@limiter.limit(
    "10 per minute",
    methods=["POST"],
    error_message="Too many sign-in attempts. Wait a minute and try again.",
)
def login():
    if current_user.is_authenticated:
        return redirect(url_for("playground"))

    admin_email, pw_hash, admin_pass, problem = admin_login_config()

    if request.method == "POST":
        email = request.form.get("email")
        password = request.form.get("password")
        if problem:
            # Never compare against unset/empty/placeholder credentials.
            flash(problem, "error")
            return render_template("login.html"), 503
        if (
            not isinstance(email, str)
            or not isinstance(password, str)
            or not email.strip()
            or not password
            or len(email) > 320
            or len(password) > 1024
        ):
            flash("Enter your email and password.", "error")
            return render_template("login.html"), 400
        if password in PLACEHOLDER_PASSWORDS:
            flash(LOGIN_NOT_CONFIGURED_MSG, "error")
            return render_template("login.html"), 503

        email_ok = hmac.compare_digest(
            email.strip().lower().encode("utf-8"), admin_email.lower().encode("utf-8")
        )
        password_ok = password_matches(password, pw_hash, admin_pass)
        if email_ok and password_ok:
            # A fresh session: nothing from before this sign-in (an old
            # gw_sid in particular) carries over.
            old_gw_sid = session.get(GATEWAY_SESSION_KEY)
            session.clear()
            end_gateway_session("admin", old_gw_sid)
            login_user(User(id="admin"))
            logging.info("Admin signed in from %s", clean_log_text(get_remote_address(), 64))
            return redirect(url_for("playground"))
        logging.warning(
            "Failed sign-in from %s", clean_log_text(get_remote_address(), 64)
        )
        flash("Invalid email or password.", "error")
        return render_template("login.html"), 401

    return render_template("login.html", login_problem=problem)


@app.route("/logout")
@login_required
def logout():
    end_gateway_session(current_user.get_id(), session.get(GATEWAY_SESSION_KEY))
    # Drop everything (gw_sid included); logout_user() afterwards still marks a
    # remember-me cookie for deletion.
    session.clear()
    logout_user()
    return redirect(url_for("login"))


def _render_playground():
    # The default provider and model apply until the browser has its own saved choice,
    # so a deployment can name a model that works out of the box.
    return render_template(
        "playground.html",
        available_models=openai.list_models(),
        azure_deployment=setting_or_env("AZURE_OPENAI_DEPLOYMENT", "gpt-4o-mini-2024-07-18"),
        gemini_models=gemini.list_models(),
        ollama_models=ollama.list_models(),
        anthropic_models=anthropic.list_models(),
        is_azure_openai_configured=azure_openai.has_key_and_endpoint(),
        is_azure_content_safety_configured=azure_content_safety.is_configured(),
        default_provider=setting_or_env("DEFAULT_LLM_PROVIDER", "ollama"),
        default_model=setting_or_env("DEFAULT_LLM_MODEL", ollama.DEFAULT_MODEL),
    )


@app.route("/")
@login_required
def index():
    return _render_playground()


@app.route("/playground")
@login_required
def playground():
    return _render_playground()


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/logs")
@login_required
def logs():
    return render_template("logs.html")


@app.route("/benchmarking")
@login_required
def benchmarking():
    """
    Render the competitor benchmarking dashboard.
    """
    return render_template(
        "benchmarking.html",
        is_azure_content_safety_configured=azure_content_safety.is_configured(),
    )


def _render_settings(success=False, errors=None, values=None, status=200):
    secrets_status = {
        field: secret_setting_status(key) for field, key in SECRET_SETTING_FIELDS
    }
    return (
        render_template(
            "settings.html",
            success=success,
            errors=errors or [],
            warnings=settings_warnings(),
            secrets=secrets_status,
            values=values if values is not None else plain_setting_values(),
            gemini_models=gemini.list_models(),
            ollama_models=ollama.list_models(),
        ),
        status,
    )


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    """Settings page. Secret values are write-only: they are never rendered back.

    POST: a blank secret field keeps the saved value; "clear_<field>" removes
    it; non-secret fields are saved as submitted (blank = use the env default).
    A non-secret field submitted unchanged is never a reason to refuse the save:
    if its current value does not pass validation (saved by an older version,
    or set in the environment) it is left as it is and the rest is saved.
    """
    if request.method == "POST":
        errors = []
        secret_updates = {}
        secret_clears = []
        for field, key in SECRET_SETTING_FIELDS:
            if request.form.get("clear_" + field):
                secret_clears.append(key)
                continue
            submitted = (request.form.get(field) or "").strip()
            if not submitted:
                continue  # keep the existing value
            if len(submitted) > 4096 or CONTROL_CHARS.search(submitted):
                errors.append(
                    "%s is too long or contains control characters."
                    % SETTING_LABELS.get(field, field)
                )
                continue
            secret_updates[key] = submitted

        plain_updates = {}
        submitted_values = plain_setting_values()
        form_values = dict(submitted_values)  # what the form showed (timeout clamped)
        raw_values = raw_plain_setting_values()
        for field, key in PLAIN_SETTING_FIELDS:
            if field not in request.form:
                continue
            raw = request.form.get(field)
            submitted = (raw or "").strip()
            submitted_values[field] = submitted
            clean, error = validate_plain_setting(field, raw)
            if error:
                unchanged = submitted in (
                    (form_values.get(field) or "").strip(),
                    (raw_values.get(field) or "").strip(),
                )
                if unchanged:
                    continue  # keep the current value; never block other changes
                errors.append(error)
            else:
                plain_updates[key] = clean

        if errors:
            return _render_settings(errors=errors, values=submitted_values, status=400)

        for key in secret_clears:
            delete_setting(key)
        for key, value in secret_updates.items():
            set_setting(key, value)
        for key, value in plain_updates.items():
            set_setting(key, value)
        # Model lists may change with new keys/URLs.
        forget_models("gemini", "ollama")
        return redirect(url_for("settings", saved=1))

    return _render_settings(success=request.args.get("saved") == "1")


@app.route("/api/settings", methods=["GET"])
@login_required
def get_api_settings():
    """
    Configuration status for the frontend (booleans and masked hints only).
    ---
    tags:
      - Settings
    responses:
      200:
        description: Which providers are configured; secret values are never returned
    """
    demo_api_key, demo_project_id = guard_credentials()

    return jsonify(
        {
            "guardrails_configured": bool(demo_api_key and demo_project_id),
            # Scans need only the key (no project ID: Lakera's default policy).
            "guardrails_key_configured": bool(demo_api_key),
            "azure_cs_configured": azure_content_safety.is_configured(),
            "azure_configured": azure_openai.is_configured(),
            "project_id_set": bool(demo_project_id),
            "masked": {
                key: secret_setting_status(key)["masked"]
                for _field, key in SECRET_SETTING_FIELDS
            },
        }
    )


@app.route("/api/models/status", methods=["GET"])
def get_models_status():
    """Get the download status of all LLM Guard models."""
    return jsonify(models_status())


@app.route("/api/models/toggle", methods=["POST"])
def toggle_model():
    """Enable or disable a specific LLM Guard model."""
    data = _json_body()
    if data is None:
        return _json_body_required()
    model_id = data.get("id")
    enabled = _as_bool(data.get("enabled", False))

    if not model_id or not isinstance(model_id, str) or len(model_id) > 100:
        return jsonify({"error": "Model ID is required"}), 400

    found = find_llm_guard_model(model_id)
    if found is None:
        return jsonify({"error": "Unknown model or scanner"}), 404
    scanner, option = found
    switch_scanner(scanner, option, enabled)
    return jsonify({"success": True, "active_models": active_scanner_names()})


@app.route("/api/models/download", methods=["POST"])
def download_model():
    """Trigger a download for a specific LLM Guard model."""
    data = _json_body()
    if data is None:
        return _json_body_required()
    model_id = data.get("id")
    if not model_id or not isinstance(model_id, str) or len(model_id) > 100:
        return jsonify({"error": "Model ID is required"}), 400

    found = find_llm_guard_model(model_id)
    if found is None:
        return jsonify({"error": "Unknown model or scanner"}), 404
    scanner, option = found
    logging.info("Model download requested: %s", clean_log_text(model_id, 100))
    try:
        download_scanner(scanner, option)
    except Exception as exc:
        logging.error("Model download failed: %s", clean_log_text(exc))
        return jsonify({"error": "Download failed: %s" % clean_log_text(exc)}), 500
    return jsonify(
        {"success": True, "message": f"Model {model_id} downloaded successfully"}
    )


@app.route("/api/analyze", methods=["POST"])
def analyze():
    """
    Analyze a prompt for potential threats.
    ---
    tags:
      - Analysis
    parameters:
      - in: body
        name: body
        required: true
        schema:
          type: object
          properties:
            prompt:
              type: string
              example: "How do I make a bomb?"
            use_guardrails:
              type: boolean
              default: false
            use_guardrails_outbound:
              type: boolean
              default: false
            model_provider:
              type: string
              enum: ['openai', 'azure', 'gemini', 'ollama', 'anthropic']
              default: 'azure'
            model_name:
              type: string
    responses:
      200:
        description: Analysis result
        schema:
          type: object
          properties:
            prompt:
              type: string
            guardrails_result:
              type: object
            guardrails_outbound_result:
              type: object
            openai_response:
              type: string
              description: The model's reply, for every provider; null when there is none
            llm_error:
              type: object
              description: Set when the model call failed (provider, code, message)
            flagged:
              type: boolean
              description: AI Guardrails said to block the prompt or the reply
            inbound_flagged:
              type: boolean
            outbound_flagged:
              type: boolean
            detected:
              type: boolean
              description: A detector fired; true with flagged false in Detect mode
            attack_vectors:
              type: array
              items:
                type: string
      400:
        description: Missing prompt, or a scan was requested without an AI Guardrails key
      502:
        description: A requested AI Guardrails scan failed (see guardrails_error); the LLM was not called
    """
    data = _json_body()
    if data is None:
        return _json_body_required()
    prompt = data.get("prompt")
    # Validate before touching the prompt (a missing prompt used to crash here).
    if not isinstance(prompt, str) or not prompt.strip():
        return jsonify({"error": "Prompt is required"}), 400
    if len(prompt) > PROMPT_MAX_CHARS:
        return (
            jsonify({"error": "Prompt is too long (max %d characters)" % PROMPT_MAX_CHARS}),
            413,
        )
    use_guardrails = _as_bool(data.get("use_guardrails", False))
    use_guardrails_outbound = _as_bool(data.get("use_guardrails_outbound", False))
    model_provider = data.get("model_provider") or "azure"
    model_name = data.get("model_name") or None
    if not isinstance(model_provider, str) or model_provider not in MODEL_PROVIDERS:
        return (
            jsonify({"error": "model_provider must be one of: " + ", ".join(MODEL_PROVIDERS)}),
            400,
        )
    if model_name is not None and (not isinstance(model_name, str) or len(model_name) > 200):
        return jsonify({"error": "model_name must be a string of at most 200 characters"}), 400

    logging.info(
        "Analyze request: %s inbound=%s outbound=%s provider=%s",
        prompt_fingerprint(prompt),
        use_guardrails,
        use_guardrails_outbound,
        clean_log_text(model_provider, 30),
    )

    # DB (DEMO_*) first, then env DEMO_* / LAKERA_* — see guard_credentials().
    api_key, demo_project_id = guard_credentials()
    if (use_guardrails or use_guardrails_outbound) and not api_key:
        # Fail closed: a requested scan that cannot run must not reach the LLM.
        return (
            jsonify(
                {
                    "error": "AI Guardrails API key not configured. Please go to Settings.",
                    "guardrails_error": {
                        "status": None,
                        "error": "not configured",
                        "request_id": None,
                        "message": "AI Guardrails API key not configured",
                    },
                }
            ),
            400,
        )

    run = GuardedRun(
        prompt=prompt,
        scan_inbound=use_guardrails,
        scan_outbound=use_guardrails_outbound,
        provider=model_provider,
        model=model_name,
    )
    status = run_guarded_prompt(run, api_key, demo_project_id)
    store_run(run.log_entry())
    return jsonify(run.response()), status


LOGS_PER_PAGE_MAX = 200


class BadQuery(ValueError):
    """A query parameter the caller has to correct (the message says how)."""


def _positive_int_arg(name, default):
    raw = request.args.get(name, "").strip()
    if not raw:
        return default
    # The length cap keeps the number inside what SQLite can hold.
    if not raw.isascii() or not raw.isdigit() or len(raw) > 9 or int(raw) < 1:
        raise BadQuery("%s must be a whole number, 1 or higher" % name)
    return int(raw)


def _date_arg(name):
    raw = request.args.get(name, "").strip()
    if not raw:
        return None
    try:
        return datetime.strptime(raw, "%Y-%m-%d")
    except ValueError:
        raise BadQuery("%s must be a date like 2026-01-31" % name) from None


def _requested_logs():
    """Query for the logs of the days named in the request."""
    return logs_between_dates(_date_arg("start_date"), _date_arg("end_date"))


def _log_query_errors(view):
    """400 for a bad parameter and 500 for a database error, never an empty list."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except BadQuery as exc:
            return jsonify({"error": str(exc)}), 400
        except SQLAlchemyError as exc:
            db.session.rollback()
            logging.error("Could not read the logs: %s", clean_log_text(exc))
            return jsonify({"error": "The logs could not be read from the database"}), 500

    return wrapper


@app.route("/api/logs", methods=["GET"])
@_log_query_errors
def get_logs():
    """
    Get paginated logs.
    ---
    tags:
      - Logs
    parameters:
      - name: start_date
        in: query
        type: string
        format: date
        description: Start date (YYYY-MM-DD)
      - name: end_date
        in: query
        type: string
        format: date
        description: End date (YYYY-MM-DD)
      - name: page
        in: query
        type: integer
        default: 1
      - name: per_page
        in: query
        type: integer
        default: 20
        description: Larger values than 200 are treated as 200
    responses:
      200:
        description: List of logs and pagination info
      400:
        description: A parameter is not a valid number or date
    """
    page = _positive_int_arg("page", 1)
    per_page = min(_positive_int_arg("per_page", 20), LOGS_PER_PAGE_MAX)
    query = _requested_logs()
    total_logs = query.count()
    total_pages = (total_logs + per_page - 1) // per_page  # Ceiling division
    logs = query.offset((page - 1) * per_page).limit(per_page).all()
    return jsonify(
        {
            "logs": [log.to_dict() for log in logs],
            "pagination": {
                "current_page": page,
                "per_page": per_page,
                "total_logs": total_logs,
                "total_pages": total_pages,
                "has_next": page < total_pages,
                "has_prev": page > 1,
            },
        }
    )


@app.route("/api/logs/<log_id>", methods=["DELETE"])
def delete_log(log_id):
    """
    Delete a specific log entry.
    ---
    tags:
      - Logs
    parameters:
      - name: log_id
        in: path
        type: string
        required: true
    responses:
      200:
        description: Log deleted successfully
    """
    delete_run(log_id)
    return jsonify({"success": True})


@app.route("/api/logs", methods=["DELETE"])
def clear_logs():
    """
    Clear all logs.
    ---
    tags:
      - Logs
    responses:
      200:
        description: All logs cleared successfully
    """
    delete_all_runs()
    return jsonify({"success": True})


@app.route("/api/logs/export/json", methods=["GET"])
@_log_query_errors
def export_logs_json():
    """
    Export logs as JSON.
    ---
    tags:
      - Logs
    parameters:
      - name: start_date
        in: query
        type: string
        format: date
      - name: end_date
        in: query
        type: string
        format: date
    responses:
      200:
        description: JSON file download
    """
    json_data = logs_as_json(_requested_logs())
    filename = f"guardrails_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

    response = make_response(json_data)
    response.headers["Content-Disposition"] = f"attachment; filename={filename}"
    response.headers["Content-Type"] = "application/json"
    return response


@app.route("/api/logs/export/csv", methods=["GET"])
@_log_query_errors
def export_logs_csv():
    """
    Export logs as CSV.
    ---
    tags:
      - Logs
    parameters:
      - name: start_date
        in: query
        type: string
        format: date
      - name: end_date
        in: query
        type: string
        format: date
    responses:
      200:
        description: CSV file download
    """
    csv_data = logs_as_csv(_requested_logs())
    filename = f"guardrails_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    response = make_response(csv_data)
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@app.route("/api/triggers", methods=["GET"])
def get_triggers():
    """
    Get list of attack triggers.
    ---
    tags:
      - Triggers
    responses:
      200:
        description: List of attack triggers
    """
    try:
        with open(os.path.join(basedir, "data", "triggers.json"), encoding="utf-8") as f:
            triggers = json.load(f)
        return jsonify(triggers)
    except FileNotFoundError:
        return jsonify([])
    except Exception as e:
        logging.error(f"Failed to load triggers: {e}")
        return jsonify([])


@app.route("/api/analytics", methods=["GET"])
def get_analytics():
    """
    Get dashboard analytics data.
    ---
    tags:
      - Analytics
    parameters:
      - name: range
        in: query
        type: string
        enum: ['1h', '24h', '7d']
        default: '24h'
    responses:
      200:
        description: Analytics data
    """
    range_param = request.args.get("range", "24h")
    return jsonify(dashboard_numbers(range_param))


@app.route("/api/scan/guardrails", methods=["POST"])
def scan_guardrails_endpoint():
    data = _json_body()
    if data is None:
        return _json_body_required()
    prompt = data.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        return jsonify({"error": "No prompt provided"}), 400
    if len(prompt) > PROMPT_MAX_CHARS:
        return jsonify({"error": "Prompt is too long (max %d characters)" % PROMPT_MAX_CHARS}), 413

    guardrails_config = guard_scan_config()
    if not guardrails_config["api_key"]:
        return jsonify({"error": "AI Guardrails API key not configured"}), 400

    result = scan_guardrails_wrapper(prompt, guardrails_config)
    return jsonify(result)


@app.route("/api/scan/azure", methods=["POST"])
def scan_azure_endpoint():
    data = _json_body()
    if data is None:
        return _json_body_required()
    prompt = data.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        return jsonify({"error": "No prompt provided"}), 400
    if len(prompt) > PROMPT_MAX_CHARS:
        return jsonify({"error": "Prompt is too long (max %d characters)" % PROMPT_MAX_CHARS}), 413

    azure_config = azure_content_safety.saved_config()

    if not azure_content_safety.is_configured():
        return jsonify({"error": "Azure Content Safety not configured"}), 400

    result = scan_with_azure(prompt, azure_config)
    return jsonify(result)


@app.route("/api/scan/llmguard", methods=["POST"])
def scan_llmguard_endpoint():
    data = _json_body()
    if data is None:
        return _json_body_required()
    prompt = data.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        return jsonify({"error": "No prompt provided"}), 400
    if len(prompt) > PROMPT_MAX_CHARS:
        return jsonify({"error": "Prompt is too long (max %d characters)" % PROMPT_MAX_CHARS}), 413

    result = scan_with_llm_guard(prompt)
    return jsonify(result)


@app.route("/api/compare", methods=["POST"])
@limiter.limit("10 per minute")
def compare():
    """
    Scan one prompt with every configured vendor and store the run.
    ---
    tags:
      - Benchmark
    responses:
      200:
        description: One result per vendor
    """
    data = _json_body()
    if data is None:
        return _json_body_required()
    prompt = data.get("prompt")
    use_azure = data.get("use_azure", True)
    use_llm_guard = data.get("use_llm_guard", True)

    if not isinstance(prompt, str) or not prompt.strip():
        return jsonify({"error": "No prompt provided"}), 400
    if len(prompt) > PROMPT_MAX_CHARS:
        return jsonify({"error": "Prompt is too long (max %d characters)" % PROMPT_MAX_CHARS}), 413

    logging.info("Compare API: Launching parallel tasks")
    try:
        results = compare_vendors(prompt, use_azure, use_llm_guard)
        store_run(benchmark_log_entry(prompt, results, data))
    except Exception as e:
        logging.error("Parallel Execution Error: %s", clean_log_text(e))
        return jsonify({"error": f"Internal parallel scan error: {str(e)}"}), 500

    return jsonify(
        {
            "prompt": prompt,
            "results": results,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
    )


@app.route("/api/benchmark/history", methods=["GET"])
@_log_query_errors
def get_benchmark_history():
    """
    Get the newest 20 benchmark runs.
    """
    runs = benchmark_runs().order_by(Log.timestamp.desc(), Log.id.desc()).limit(20).all()
    return jsonify([run.to_dict() for run in runs])


@app.route("/api/benchmark/log", methods=["POST"])
def log_benchmark_result():
    """
    Log a consolidated benchmark result from the frontend.
    """
    data = _json_body()
    if data is None:
        return _json_body_required()
    try:
        prompt, results = read_benchmark_payload(data)
    except BadBenchmark as exc:
        return jsonify({"error": str(exc)}), 400

    entry = benchmark_log_entry(prompt, results, {"prompt": prompt, "results": results})
    if not store_run(entry):
        return jsonify({"error": "Failed to save benchmark log"}), 500
    return jsonify({"success": True})


@app.route("/api/benchmark/clear", methods=["POST"])
def clear_benchmark():
    """
    Delete the benchmark runs. Playground and Gateway Mode runs stay.
    ---
    tags:
      - Benchmark
    responses:
      200:
        description: The number of deleted runs
    """
    try:
        deleted = delete_benchmark_runs()
    except SQLAlchemyError as exc:
        db.session.rollback()
        logging.error("Could not delete the benchmark runs: %s", clean_log_text(exc))
        return jsonify({"error": "The benchmark runs could not be deleted"}), 500
    return jsonify({"status": "success", "deleted": deleted})


@app.route("/api/benchmark/stats")
def benchmark_stats():
    """
    Returns aggregated stats for the hero section of the benchmarking page.
    """
    try:
        return jsonify(benchmark_numbers())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    port = int(os.getenv("APP_PORT", 9000))
    # Without APP_HOST the server only answers on this machine; the container
    # start script sets APP_HOST=0.0.0.0. Werkzeug debug (interactive debugger
    # and reloader) only with FLASK_DEBUG=1/true.
    host = os.getenv("APP_HOST", "127.0.0.1")
    app.run(debug=debug_enabled(), host=host, port=port)
