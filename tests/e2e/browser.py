"""Shared by the browser tests and capture.py: find a browser, sign in."""

from __future__ import annotations

CHANNELS = ("msedge", "chrome", None)  # None is the Chromium that Playwright installs


class NoBrowser(Exception):
    """No browser starts. The message says why, for every browser that was tried."""


def launch(playwright):
    """The first browser that starts."""
    from playwright.sync_api import Error

    reasons = []
    for channel in CHANNELS:
        try:
            return playwright.chromium.launch(channel=channel)
        except Error as error:
            reasons.append("%s: %s" % (channel or "Chromium of Playwright", error))
    raise NoBrowser("No browser starts. Install Edge or Chrome, or run `playwright install chromium`.\n"
                    + "\n".join(reasons))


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


def eventually(page, expression):
    """Wait until a JavaScript expression is true. Not wait_for_function: when its first try
    comes too early it needs eval(), which the content security policy refuses."""
    for _ in range(300):
        if page.evaluate(expression):
            return
        page.wait_for_timeout(50)
    raise AssertionError(expression)
