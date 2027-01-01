"""Starts the AI Guardrails Playground: "python app.py" or "gunicorn app:app".

The code is in the package guardrails/. Nothing there may import this module.
"""

import os

from guardrails.config import debug_enabled
from guardrails.extensions import db, limiter  # noqa: F401
from guardrails.factory import create_app

# Names that tests read from here. Patch a name in the module that uses it instead.
from guardrails.models import Log, Settings  # noqa: F401
from guardrails.runs.store import (  # noqa: F401
    _ANALYSIS_LOGS_LOCK,
    analysis_logs,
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
        host=os.getenv("APP_HOST", "127.0.0.1"),
        port=int(os.getenv("APP_PORT", 9000)),
    )
