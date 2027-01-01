"""A browser for the page tests. Skipped when Playwright or a browser is missing."""

from __future__ import annotations

import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "frontend"))


@pytest.fixture(scope="session")
def browser():
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as playwright:
        for channel in ("msedge", "chrome", None):
            try:
                instance = playwright.chromium.launch(channel=channel)
                break
            except sync_api.Error:
                continue
        else:
            pytest.skip("no Chromium browser is installed")
        yield instance
        instance.close()


@pytest.fixture(scope="session")
def gallery_url():
    from gallery_server import GALLERY_PATH, make_server

    server = make_server()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d%s" % (server.server_port, GALLERY_PATH)
    server.shutdown()
    server.server_close()


@pytest.fixture
def open_gallery(browser, gallery_url):
    """open_gallery(width=…, color_scheme=…) -> page. Fails the test on any console error."""
    contexts, problems = [], []

    def _open(width=1366, height=768, **options):
        context = browser.new_context(viewport={"width": width, "height": height}, **options)
        contexts.append(context)
        page = context.new_page()
        page.set_default_timeout(10000)
        page.on("pageerror", lambda error: problems.append(str(error)))
        page.on("console", lambda message: problems.append(message.text) if message.type == "error" else None)
        page.goto(gallery_url)
        page.wait_for_selector("html[data-ready]")
        return page

    yield _open
    for context in contexts:
        context.close()
    assert problems == []
