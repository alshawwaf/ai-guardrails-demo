"""The app for the Gateway Mode browser tests: `python tests/e2e/gateway_app.py` in place of
`python app.py`. Its engine sessions talk to the fake servers of gateway_lab.py. The environment
variable GATEWAY_LAB names a JSON file that says where they are; it is read for every new session.
Everything else is the real app."""

from __future__ import annotations

import json
import os
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROVIDERS = ("openai", "anthropic", "gemini")


def create_session(*, home):
    from aiguard.engine import Session

    lab = json.loads(Path(os.environ["GATEWAY_LAB"]).read_text(encoding="utf-8"))
    return Session(
        home=Path(home) / lab["home"],  # the rollback points of one test
        provider_ca_file=lab["ca_file"],
        provider_base_urls=dict.fromkeys(PROVIDERS, lab["provider_url"]),
        lakera_url=lab["lakera_url"],
        task_poll=lab["task_poll"],
        probe_timeout=3.0,
        tls_timeout=5,
        mgmt_timeout=10,
    )


def main():
    sys.path.insert(0, str(ROOT))
    from werkzeug.serving import WSGIRequestHandler

    from gateway_mode import limits, store

    store.session_factory = create_session
    limits.RATE_LIMITS.update(dict.fromkeys(limits.RATE_LIMITS, 10000))  # one user runs all tests
    # Keep connections open: a page loads some 50 files, and Windows runs out of ports otherwise.
    WSGIRequestHandler.protocol_version = "HTTP/1.1"
    runpy.run_path(str(ROOT / "app.py"), run_name="__main__")


if __name__ == "__main__":
    main()
