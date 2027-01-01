"""Shared by the browser tests and capture.py: find a browser, sign in."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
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
    close(context)
    return state


def close(context):
    """Close a context whose routes can still be at work. Without this, a request that was on its
    way at the end of one test was an error in the next one."""
    for page in context.pages:
        page.unroute_all(behavior="ignoreErrors")
    context.unroute_all(behavior="ignoreErrors")
    context.close()


def eventually(page, expression):
    """Wait until a JavaScript expression is true. Not wait_for_function: when its first try
    comes too early it needs eval(), which the content security policy refuses."""
    for _ in range(300):
        if page.evaluate(expression):
            return
        page.wait_for_timeout(50)
    raise AssertionError(expression)
