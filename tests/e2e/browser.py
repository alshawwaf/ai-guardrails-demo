"""Shared by the browser tests and capture.py: find a browser, sign in."""

from __future__ import annotations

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


def sign_in(page, app, password=None):
    page.goto(app.url + "/login")
    page.fill("#email", app.email)
    page.fill("#password", app.password if password is None else password)
    page.click("button[type=submit]")


def signed_in_state(browser, app):
    """The stored session of one sign-in, for new_context(storage_state=…)."""
    context = browser.new_context()
    page = context.new_page()
    sign_in(page, app)
    page.wait_for_selector("#site-nav", state="attached")
    state = context.storage_state()
    context.close()
    return state
