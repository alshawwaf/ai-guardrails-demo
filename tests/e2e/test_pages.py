"""Every page of the real app in a browser: it starts, stays on this host and fits the screen."""

from __future__ import annotations

import logging
import os
import threading

import pytest

PAGES = {
    "playground": "/",
    "gateway": "/gateway/",
    "benchmarking": "/benchmarking",
    "dashboard": "/dashboard",
    "logs": "/logs",
    "settings": "/settings",
    "apidocs": "/apidocs/",
}


@pytest.fixture(scope="module")
def app_url(app_module):
    from werkzeug.serving import make_server

    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    server = make_server("127.0.0.1", 0, app_module.app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % server.server_port
    server.shutdown()


@pytest.fixture(scope="module")
def signed_in(browser, app_url):
    """The browser's stored session after signing in once through the form."""
    context = browser.new_context()
    page = context.new_page()
    page.goto(app_url + "/login")
    page.fill("#email", os.environ["DEFAULT_ADMIN_EMAIL"])  # made up by tests/conftest.py
    page.fill("#password", os.environ["DEFAULT_ADMIN_PASSWORD"])
    page.click("button[type=submit]")
    page.wait_for_selector("#site-nav")
    state = context.storage_state()
    context.close()
    return state


@pytest.mark.parametrize("name", PAGES)
def test_page_starts(browser, app_url, signed_in, name):
    context = browser.new_context(storage_state=signed_in, viewport={"width": 1366, "height": 768})
    page = context.new_page()
    errors, elsewhere = [], []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda request: elsewhere.append(request.url) if not request.url.startswith((app_url, "data:", "blob:")) else None)
    page.goto(app_url + PAGES[name])
    page.wait_for_timeout(700)
    assert errors == [] and elsewhere == []
    assert page.get_attribute("body", "data-page") == name
    assert page.locator("text=This page did not start").count() == 0
    assert page.locator(".site-header [aria-current=page]").count() == 1
    for width in (1366, 390):
        page.set_viewport_size({"width": width, "height": 800})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
    context.close()


def test_a_page_that_cannot_load_says_so(browser, app_url, signed_in):
    context = browser.new_context(storage_state=signed_in)
    page = context.new_page()
    page.route("**/js/pages/logs.js", lambda route: route.abort())
    page.goto(app_url + "/logs")
    page.wait_for_selector("text=This page did not start")
    context.close()


def test_a_wrong_field_opens_its_settings_pane(browser, app_url, signed_in):
    context = browser.new_context(storage_state=signed_in)
    page = context.new_page()
    page.goto(app_url + "/settings#ollama")
    page.fill("#ollama_timeout", "0")
    page.click("#tab-openai")
    page.click("text=Save changes")
    page.wait_for_selector("#pane-ollama", state="visible")
    assert page.evaluate("location.hash") == "#ollama"
    context.close()
