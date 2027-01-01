"""Shared by the browser tests and capture.py: find a browser, sign in."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHANNELS = ("msedge", "chrome", None)  # None is the Chromium that Playwright installs


def launch(playwright):
    """The first browser that starts, or None."""
    from playwright.sync_api import Error

    for channel in CHANNELS:
        try:
            return playwright.chromium.launch(channel=channel)
        except Error:
            continue
    return None


def static_from_disk(context):
    """Read /static/ from the folder. A page loads some 50 files, the development server closes the
    connection after each, and Windows runs out of ports. test_pages.py loads the real ones."""
    context.route("**/static/**", _from_disk)
    return context


def _from_disk(route):
    path = ROOT / route.request.url.split("?")[0].split("/", 3)[3]
    if path.is_file():
        route.fulfill(path=path)
    else:
        route.continue_()


def sign_in(page, app, password=None):
    page.goto(app.url + "/login")
    page.fill("#email", app.email)
    page.fill("#password", app.password if password is None else password)
    page.click("button[type=submit]")


def signed_in_state(browser, app):
    """The stored session of one sign-in, for new_context(storage_state=…)."""
    context = static_from_disk(browser.new_context())
    page = context.new_page()
    sign_in(page, app)
    page.wait_for_selector("#site-nav", state="attached")
    state = context.storage_state()
    context.close()
    return state


def eventually(page, expression):
    """Wait until a JavaScript expression is true. Not wait_for_function: when its first try
    comes too early it needs eval(), which the content security policy refuses."""
    for _ in range(300):
        if page.evaluate(expression):
            return
        page.wait_for_timeout(50)
    raise AssertionError(expression)
