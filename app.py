"""The AI Guardrails Playground web app. Its code is moving into the package guardrails/."""

import hmac
import json
import logging
import os
import threading
import time
from datetime import datetime
from functools import wraps
from urllib.parse import urlsplit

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
    UserMixin,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.security import check_password_hash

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

# Paths that answer JSON (401 instead of a redirect to the login page).
API_PATH_PREFIXES = ("/api/", "/gateway/api/")
API_EXACT_PATHS = frozenset({"/api", "/gateway/api", "/apispec_1.json"})
# Endpoints reachable without signing in. Everything else, including 404s and
# blueprint routes registered later (gateway mode), requires a signed-in user.
PUBLIC_ENDPOINTS = frozenset({"login", "static", "health_check"})
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def is_api_path(path):
    path = path or ""
    return path in API_EXACT_PATHS or path.startswith(API_PATH_PREFIXES)


@login_manager.unauthorized_handler
def unauthorized():
    if is_api_path(request.path):
        return jsonify({"error": "Sign in required"}), 401
    return redirect(url_for("login"))


class User(UserMixin):
    def __init__(self, id):
        self.id = id
        self.email = os.getenv("DEFAULT_ADMIN_EMAIL")

    def get_id(self):
        return self.id


@login_manager.user_loader
def load_user(user_id):
    if user_id == "admin":
        return User(id="admin")
    return None


def parse_cors_origins(raw):
    """Explicit http(s) origins from a comma-separated CORS_ORIGINS value.

    "*" and malformed entries are dropped: a wildcard would let any web page
    drive the API from a signed-in browser.
    """
    origins = []
    for item in (raw or "").split(","):
        candidate = item.strip().rstrip("/")
        if not candidate or candidate == "*":
            continue
        try:
            parts = urlsplit(candidate)
            _ = parts.port  # raises ValueError on a bad port
        except ValueError:
            continue
        if (
            parts.scheme.lower() in ("http", "https")
            and parts.hostname
            and not parts.path
            and not parts.query
            and not parts.fragment
            and "*" not in parts.netloc
        ):
            origin = "%s://%s" % (parts.scheme.lower(), parts.netloc.lower())
            if origin not in origins:
                origins.append(origin)
    return origins


def configure_cors(flask_app, raw):
    """Enable flask_cors for /api/* only for explicit origins. Returns the origins used.

    Every /api/* route needs the signed-in session cookie, so the listed origins
    get Access-Control-Allow-Credentials and must call with credentials:'include'.
    The cookie is SameSite=Lax: browsers send it only from same-site origins
    (another subdomain of the same site, another port of the same host), never
    from a cross-site origin, so CORS_ORIGINS cannot open the API to other sites.
    """
    raw = (raw or "").strip()
    entries = [e.strip() for e in raw.split(",") if e.strip()]
    origins = parse_cors_origins(raw)
    if "*" in entries:
        startup_warning(
            "CORS_ORIGINS contains '*', which is not allowed and was ignored. "
            "List explicit origins (for example https://devhub.example.com) to enable CORS for /api/*."
        )
    dropped = [e for e in entries if e != "*" and e.rstrip("/").lower() not in origins]
    if dropped:
        startup_warning(
            "CORS_ORIGINS entries ignored (not an http(s) origin): %d" % len(dropped)
        )
    if origins:
        from flask_cors import CORS  # optional dependency, only needed when enabled

        CORS(
            flask_app,
            resources={r"/api/*": {"origins": origins, "supports_credentials": True}},
        )
        logging.info(
            "CORS_ORIGINS: %d origin(s) may call /api/* with the signed-in user's "
            "session (credentials). The session cookie is SameSite=Lax, so this works "
            "only for same-site origins; cross-site callers get 401.",
            len(origins),
        )
    return origins


# CORS: off unless CORS_ORIGINS lists explicit origins.
CORS_ALLOWED_ORIGINS = configure_cors(app, os.getenv("CORS_ORIGINS", ""))
# The browser-facing origin(s) of this app, e.g. https://demo.example.com, for a
# reverse proxy that sends neither the original Host port nor X-Forwarded-*.
# Optional: by default the origin is worked out from each request.
APP_ORIGINS = parse_cors_origins(os.getenv("APP_ORIGIN", ""))

_DEFAULT_PORTS = {"http": 80, "https": 443}


def _split_netloc(netloc):
    """(host, port or None) from 'host', 'host:port' or '[v6]:port'."""
    try:
        parts = urlsplit("//" + (netloc or ""))
        return (parts.hostname or "").lower(), parts.port
    except ValueError:
        return "", None


def _origin_tuple(value):
    """(scheme, host, port) of an http(s) origin or URL with the port made explicit; else None."""
    try:
        parts = urlsplit((value or "").strip())
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    if scheme not in _DEFAULT_PORTS or not host:
        return None
    return scheme, host, (port if port is not None else _DEFAULT_PORTS[scheme])


def _last_header_value(name):
    values = [v.strip() for v in request.headers.get(name, "").split(",") if v.strip()]
    return values[-1] if values else ""


def request_origin():
    """(scheme, host, port) the browser addressed this request to.

    With TRUSTED_PROXY_HOPS set, ProxyFix has already applied X-Forwarded-*
    to the request. Without it, X-Forwarded-Proto/Host/Port (set by a proxy
    such as nginx or Traefik) are still used here: a browser cannot add them to
    a cross-site request (custom headers need a CORS preflight, which fails),
    so they cannot help a forged request pass; they only describe the proxy's
    public side. Without a port anywhere, the scheme's default port applies.
    """
    scheme = (request.scheme or "http").lower()
    netloc = request.host
    forwarded_port = None
    if not TRUSTED_PROXY_HOPS:
        proto = _last_header_value("X-Forwarded-Proto").lower()
        if proto in _DEFAULT_PORTS:
            scheme = proto
        netloc = _last_header_value("X-Forwarded-Host") or netloc
        port_text = _last_header_value("X-Forwarded-Port")
        if port_text.isdigit() and 0 < int(port_text) < 65536:
            forwarded_port = int(port_text)
    host, port = _split_netloc(netloc)
    if port is None:
        port = forwarded_port or _DEFAULT_PORTS.get(scheme, 80)
    return scheme, host, port


def origin_is_same(value):
    """True if an Origin/Referer URL is exactly this app's origin (or a listed one).

    Scheme, host name and port must all match the request's own origin (see
    request_origin), an APP_ORIGIN entry or a CORS_ORIGINS entry. A page on
    another port or scheme of the same host is another origin and is refused.
    """
    origin = _origin_tuple(value)
    if origin is None:
        return False
    for allowed in list(CORS_ALLOWED_ORIGINS) + list(APP_ORIGINS):
        if origin == _origin_tuple(allowed):
            return True
    return origin == request_origin()


def _origin_label(value):
    """'scheme://host:port' of an Origin/Referer value for a log line (no path or query)."""
    try:
        parts = urlsplit((value or "").strip())
    except ValueError:
        return "invalid"
    if parts.scheme and parts.netloc:
        return "%s://%s" % (parts.scheme, parts.netloc)
    return (value or "").strip()[:40] or "-"


def _cross_origin_refused():
    scheme, host, port = request_origin()
    sent = request.headers.get("Origin") or request.headers.get("Referer") or ""
    logging.warning(
        "Refused cross-origin %s %s (from %s, this app is %s://%s:%s). If this is the "
        "app's own page behind a reverse proxy, set TRUSTED_PROXY_HOPS or APP_ORIGIN.",
        request.method,
        clean_log_text(request.path, 120),
        clean_log_text(_origin_label(sent), 120),
        scheme,
        clean_log_text(host, 120),
        port,
    )
    if is_api_path(request.path):
        return jsonify({"error": "Cross-origin request refused"}), 403
    return "Cross-origin request refused", 403


@app.before_request
def enforce_same_origin_and_login():
    """Global gate: same-origin for state-changing methods, then sign-in."""
    if request.method in STATE_CHANGING_METHODS:
        origin = request.headers.get("Origin")
        if origin is not None:
            if not origin_is_same(origin):
                return _cross_origin_refused()
        else:
            referer = request.headers.get("Referer")
            if referer and not origin_is_same(referer):
                return _cross_origin_refused()

    if request.method == "OPTIONS" and request.headers.get(
        "Access-Control-Request-Method"
    ):
        # CORS preflight: an empty response (no view runs, no data returned).
        return app.make_default_options_response()

    if request.endpoint in PUBLIC_ENDPOINTS:
        return None
    if current_user.is_authenticated:
        return None
    return login_manager.unauthorized()


# Chart.js: a copy at static/vendor/chart.umd.js (served from this origin) is
# used when present; otherwise this one pinned file from jsDelivr. It is loaded
# only on the pages that draw charts, never where keys or passwords are typed
# (Settings, sign-in, Gateway Mode), and the CSP below allows exactly that file.
CHARTJS_CDN_URL = "https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.js"
CHARTJS_VENDOR_PATH = "vendor/chart.umd.js"
CHART_ENDPOINTS = frozenset({"index", "playground", "dashboard", "benchmarking"})
# Swagger UI (/apidocs/) needs its third-party bundle and an inline init script.
CSP_SCRIPT_EXEMPT_ENDPOINTS = frozenset({"apidocs"})


def chartjs_vendored():
    return os.path.isfile(os.path.join(app.static_folder, *CHARTJS_VENDOR_PATH.split("/")))


def chartjs_src():
    """URL of the Chart.js bundle for <script src> (templates/_chartjs.html)."""
    if chartjs_vendored():
        return url_for("static", filename=CHARTJS_VENDOR_PATH)
    return CHARTJS_CDN_URL


@app.context_processor
def _template_helpers():
    return {"chartjs_src": chartjs_src, "gateway_mode_enabled": GATEWAY_MODE_ENABLED}


def content_security_policy(endpoint):
    """CSP for an HTML page: scripts from this origin only (+ Chart.js on chart pages)."""
    directives = [
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'self'",
    ]
    if endpoint not in CSP_SCRIPT_EXEMPT_ENDPOINTS:
        sources = ["'self'"]
        if endpoint in CHART_ENDPOINTS and not chartjs_vendored():
            sources.append(CHARTJS_CDN_URL)
        directives.insert(0, "script-src " + " ".join(sources))
    return "; ".join(directives)


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    if is_api_path(request.path):
        response.headers.setdefault("Cache-Control", "no-store")
    if response.mimetype == "text/html":
        response.headers.setdefault(
            "Content-Security-Policy", content_security_policy(request.endpoint)
        )
    return response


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

GATEWAY_MODE_ENABLED = env_flag("GATEWAY_MODE_ENABLED", False)
if GATEWAY_MODE_ENABLED:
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


# --- Auth Routes ---

LOGIN_NOT_CONFIGURED_MSG = (
    "Set DEFAULT_ADMIN_PASSWORD (or DEFAULT_ADMIN_PASSWORD_HASH) in .env before signing in."
)
LOGIN_NO_EMAIL_MSG = "Set DEFAULT_ADMIN_EMAIL in .env before signing in."


def _env_unquoted(name):
    """Env value with one pair of matching surrounding quotes removed.

    docker compose strips the quotes from NAME='value' in .env, but
    `docker run --env-file` (scripts/lab_run_web.sh) keeps them, which would
    turn a quoted password hash or password into a different value.
    """
    value = os.getenv(name) or ""
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
        return stripped[1:-1]
    return value


def admin_login_config():
    """(email, password_hash, password, problem). problem is None when sign-in can work."""
    email = _env_unquoted("DEFAULT_ADMIN_EMAIL").strip()
    pw_hash = _env_unquoted("DEFAULT_ADMIN_PASSWORD_HASH").strip()
    password = _env_unquoted("DEFAULT_ADMIN_PASSWORD")
    if not email:
        return email, pw_hash, password, LOGIN_NO_EMAIL_MSG
    if not pw_hash and (not password or password in PLACEHOLDER_PASSWORDS):
        return email, pw_hash, password, LOGIN_NOT_CONFIGURED_MSG
    return email, pw_hash, password, None


def _password_matches(submitted, pw_hash, password):
    if pw_hash:
        try:
            return bool(check_password_hash(pw_hash, submitted))
        except (ValueError, TypeError):
            logging.warning("DEFAULT_ADMIN_PASSWORD_HASH is not a valid werkzeug hash")
            return False
    return hmac.compare_digest(
        submitted.encode("utf-8"), password.encode("utf-8")
    )


# Gateway Mode keeps one engine Session (logged in to the Management API, with
# the keys in memory) per (user id, session["gw_sid"]). Signing out ends it and
# signing in starts from a fresh Flask session, so the next person to sign in
# on the same browser never inherits it. A running job (install, rollback) is
# not cut off: the Session is closed as soon as the job ends.
GATEWAY_EXTENSION = "gateway_mode"
GATEWAY_SESSION_KEY = "gw_sid"
SIGNOUT_POLL_SECONDS = 1.0
SIGNOUT_MAX_WAIT_SECONDS = 6 * 60 * 60


def end_gateway_session(user_id, gw_sid, reason="sign-out"):
    """Close the Gateway Mode engine Session of (user_id, gw_sid).

    Returns "dropped", "deferred" (a job is running; closed when it ends),
    or "none" (nothing to close). Never raises.
    """
    ctx = app.extensions.get(GATEWAY_EXTENSION)
    if ctx is None or not isinstance(gw_sid, str) or not gw_sid or user_id is None:
        return "none"
    owner = (str(user_id), gw_sid)

    def busy():
        try:
            return bool(ctx.jobs.is_busy(owner))
        except Exception:  # a broken probe must not cut off a running install
            return True

    def drop():
        try:
            return bool(ctx.store.drop(owner, reason=reason))
        except Exception as exc:
            logging.warning(
                "Could not close the Gateway Mode session at sign-out: %s",
                clean_log_text(exc, 200),
            )
            return False

    if not busy():
        return "dropped" if drop() else "none"

    def wait_then_drop():
        deadline = time.monotonic() + SIGNOUT_MAX_WAIT_SECONDS
        while busy() and time.monotonic() < deadline:
            time.sleep(SIGNOUT_POLL_SECONDS)
        drop()

    threading.Thread(target=wait_then_drop, name="aiguard-signout", daemon=True).start()
    logging.info("Sign-out: the Gateway Mode session closes when its running job ends")
    return "deferred"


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
        password_ok = _password_matches(password, pw_hash, admin_pass)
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
