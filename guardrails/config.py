"""Settings read from the environment (and .env) once, when the app starts.

Importing this module has one side effect: it loads .env, so the values below and
every later os.getenv() see it. Values that may change while the app runs are not
here; they are read where they are used.
"""

import os
import secrets

from dotenv import load_dotenv

import secure_settings

load_dotenv()


def env_text(name, default=""):
    """Text env var without spaces around it. An empty value means not set."""
    return (os.getenv(name) or "").strip() or default


def env_int(name, default, minimum=None, maximum=None):
    """Integer env var with bounds; falls back to default on bad input."""
    raw = os.getenv(name)
    try:
        value = int(str(raw).strip()) if raw not in (None, "") else int(default)
    except (TypeError, ValueError):
        value = int(default)
    if minimum is not None:
        value = max(minimum, value)
    if maximum is not None:
        value = min(maximum, value)
    return value


def env_flag(name, default=False):
    """True for 1, true, yes or on. The default when the variable is unset or empty."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def debug_enabled():
    """Werkzeug debug mode only when FLASK_DEBUG is exactly '1' or 'true'."""
    return (os.getenv("FLASK_DEBUG") or "").strip().lower() in ("1", "true")


basedir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# A relative folder or file is one next to app.py, wherever the app is started from.
# scripts/backup.py follows the same rule.
instance_dir = os.path.abspath(
    os.path.join(basedir, env_text("INSTANCE_DIR", "instance"))
)
logs_dir = os.path.join(basedir, env_text("LOGS_DIR", "logs"))
log_path = os.path.join(logs_dir, env_text("LOG_FILENAME", "application.log"))
db_path = os.path.abspath(
    os.path.join(basedir, env_text("DB_PATH", os.path.join(instance_dir, "demo_logs.db")))
)
# The database address, by default a SQLite file in the instance folder.
database_uri = env_text("DATABASE_URL", "sqlite:///" + db_path)

# Behind a reverse proxy (nginx, Traefik) the client address is in X-Forwarded-For.
# Trust exactly TRUSTED_PROXY_HOPS proxies (opt-in; 0/unset trusts none) so the
# login rate limit and the sign-in log see the real client IP, not the proxy's.
# The same hops also supply the scheme, host and port the browser used
# (X-Forwarded-Proto/Host/Port), which the same-origin check compares exactly.
TRUSTED_PROXY_HOPS = env_int("TRUSTED_PROXY_HOPS", 0, minimum=0, maximum=5)

rate_limit_daily = env_int("RATE_LIMIT_DAILY", 1000000, minimum=1)
rate_limit_hourly = env_int("RATE_LIMIT_HOURLY", 100000, minimum=1)
rate_limit_storage = env_text("RATE_LIMIT_STORAGE", "memory://")

GUARD_TIMEOUT = env_int("GUARD_TIMEOUT", 30, minimum=1, maximum=300)
LLM_TIMEOUT = env_int("LLM_TIMEOUT", 60, minimum=1, maximum=600)
PROMPT_MAX_CHARS = env_int("PROMPT_MAX_CHARS", 100000, minimum=1000)

# Published placeholder values (.env.example, README) that must never be used.
PLACEHOLDER_SECRET_KEYS = frozenset(
    {"dev_secret_key", "change_this_to_a_random_secret_string", "set-me"}
)
PLACEHOLDER_PASSWORDS = frozenset({"change_me_please", "set-me"})
SECRET_KEY_FILENAME = ".flask_secret"
# Sessions are client-side signed cookies: a short key can be guessed offline
# (or online, one signed cookie per guess) and a session forged. 32 characters
# is about 128 bits for a random key; `secrets.token_hex(32)` gives 64.
MIN_SECRET_KEY_LENGTH = 32


def secret_key_problem(env_value):
    """None when FLASK_SECRET_KEY is usable, else 'unset', 'placeholder' or 'short'."""
    value = (env_value or "").strip()
    if not value:
        return "unset"
    if value in PLACEHOLDER_SECRET_KEYS:
        return "placeholder"
    if len(value) < MIN_SECRET_KEY_LENGTH:
        return "short"
    return None


def resolve_secret_key(env_value, instance_path):
    """Return (secret_key, source) with source 'env', 'file' or 'generated'.

    FLASK_SECRET_KEY wins unless it is empty, a published placeholder or
    shorter than MIN_SECRET_KEY_LENGTH; otherwise instance/.flask_secret (32
    random bytes, hex, mode 0600) is read, or created atomically so every
    gunicorn worker ends up with the same key.
    """
    value = (env_value or "").strip()
    if secret_key_problem(value) is None:
        return value, "env"
    try:
        key, created = secure_settings.read_or_create_secret_file(
            os.path.join(instance_path, SECRET_KEY_FILENAME),
            lambda: secrets.token_hex(32),
        )
    except OSError:
        # Read-only instance dir: a per-process random key (sessions end on restart).
        return secrets.token_hex(32), "ephemeral"
    return key, ("generated" if created else "file")
