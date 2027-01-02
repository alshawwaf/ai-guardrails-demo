"""Starts the AI Guardrails Playground: "python app.py" or "gunicorn app:app".

The code is in the package guardrails/. Nothing there may import this module.
"""

from guardrails.config import debug_enabled, env_int, env_text
from guardrails.extensions import db  # noqa: F401
from guardrails.factory import create_app
from guardrails.limits import limiter  # noqa: F401

# Names that tests read from here. Patch a name in the module that uses it instead.
from guardrails.models import Log, Settings  # noqa: F401
from guardrails.runs.store import (  # noqa: F401
    record_gateway_log,
    save_log_to_db,
)
from guardrails.settings.store import delete_setting, get_setting, set_setting  # noqa: F401

app = create_app()

if __name__ == "__main__":
    # Without APP_HOST the server only answers on this machine. Werkzeug's interactive
    # debugger and reloader run only with FLASK_DEBUG=1 or true.
    app.run(
        debug=debug_enabled(),
        host=env_text("APP_HOST", "127.0.0.1"),
        port=env_int("APP_PORT", 9000, minimum=0, maximum=65535),
    )
