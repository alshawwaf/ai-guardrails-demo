"""Fixtures for the browser tests.

They run only with RUN_E2E=1. Then a missing Playwright or browser is a failure and not a
skip, so that CI cannot pass without having opened a page.
"""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "frontend")]

if os.getenv("RUN_E2E") == "1":
    import playwright.sync_api  # noqa: F401  test modules skip themselves without it


@pytest.fixture(scope="session")
def browser():
    if os.getenv("RUN_E2E") != "1":
        pytest.skip("browser tests run with RUN_E2E=1")
    from browser import NoBrowser, launch
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        try:
            instance = launch(playwright)
        except NoBrowser as problem:
            pytest.fail(str(problem), pytrace=False)
        yield instance
        instance.close()


@pytest.fixture(scope="session")
def app(browser):  # needs the browser first: without one the app is not started
    from app_process import running_app

    with running_app() as running:
        yield running


@pytest.fixture(scope="session")
def session_state(browser, app):
    from browser import signed_in_state

    return signed_in_state(browser, app)


class Watch:
    """What went wrong in a page: script errors, console errors, requests to another host."""

    def __init__(self, origin):
        self.origin = origin
        self.expected = ()  # parts of the messages a test causes on purpose
        self.errors = []
        self.elsewhere = []

    def attach(self, page):
        page.on("pageerror", lambda error: self.errors.append(str(error)))
        page.on("console", lambda message: self.errors.append(message.text) if message.type == "error" else None)
        page.on("request", self._request)

    def unexpected(self):
        return [text for text in self.errors if not any(part in text for part in self.expected)]

    def _request(self, request):
        if not request.url.startswith((self.origin + "/", "data:", "blob:")):
            self.elsewhere.append(request.url)


@pytest.fixture
def open_page(browser, app, request):
    """open_page(path, signed_in=True, real_files=False, **context options) -> page.

    At the end the test fails on any console error and on any request to another host.
    A test that causes an error on purpose names it in `page.watch.expected`.
    """
    contexts, watches = [], []

    from browser import close, static_from_disk

    def _open(path, signed_in=True, real_files=False, **options):
        options.setdefault("viewport", {"width": 1366, "height": 768})
        if signed_in:
            options["storage_state"] = request.getfixturevalue("session_state")
        context = browser.new_context(**options)
        contexts.append(context)
        if not real_files:
            static_from_disk(context)
        page = context.new_page()
        page.set_default_timeout(15000)
        page.watch = Watch(app.url)
        page.watch.attach(page)
        watches.append(page.watch)
        page.goto(app.url + path)
        page.wait_for_load_state("networkidle")
        return page

    yield _open
    for context in contexts:
        close(context)
    assert [watch.unexpected() for watch in watches if watch.unexpected()] == []
    assert [watch.elsewhere for watch in watches if watch.elsewhere] == []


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
