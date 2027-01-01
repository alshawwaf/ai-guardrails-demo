"""Takes screenshots of every page of the app, started only for this.

    python tests/e2e/capture.py OUT                         every view, 1366x768, dark
    python tests/e2e/capture.py OUT --size 390x844 --theme light --view settings --view login

--size, --theme and --view can be given more than once. Files: <view>-<width>-<theme>.png
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from app_process import running_app
from browser import launch, sign_in, signed_in_state

NO_EFFECTS = "*, *::before, *::after { caret-color: transparent !important; }"


def _wrong_password(page, app):
    sign_in(page, app, password="wrong")
    page.wait_for_selector("[role=alert]")


def _open_menu(page, app):
    toggle = page.locator("#site-nav-toggle")
    (toggle if toggle.is_visible() else page.locator("[data-menu]")).click()


def _fill_settings(page, app):
    """Made-up keys: one service complete, one without its address. They are deleted again below."""
    page.fill("#api_key", "not-a-real-key-ab12")
    page.click("#tab-anthropic")
    page.fill("#anthropic_api_key", "not-a-real-key-cd34")
    page.click("#tab-azure-openai")
    page.fill("#azure_openai_api_key", "not-a-real-key-ef56")
    page.click("text=Save changes")
    page.wait_for_selector("text=Settings saved successfully")


def _delete_keys(page, app):
    clear = {"clear_api_key": "1", "clear_anthropic_api_key": "1", "clear_azure_openai_api_key": "1"}
    page.context.request.post(app.url + "/settings", form=clear)


def _refused_settings(page, app):
    page.click("#tab-azure-cs")
    page.fill("#azure_cs_endpoint", "http://cs.example.invalid")
    page.click("text=Save changes")
    page.wait_for_selector("text=Nothing was saved.")


def _open_call(page, app):
    page.click(".opblock-post .opblock-summary-control")
    page.wait_for_selector(".opblock-body")


def _benchmark_library(page, app):
    page.click("#tab-library")


def _benchmark_models(page, app):
    page.click("#open-models")
    page.wait_for_selector(".models__item")


# name: (path, signed in, what to do before the picture, what to do after it)
VIEWS = {
    "login": ("/login", False, None, None),
    "login-error": ("/login", False, _wrong_password, None),
    "error": ("/no-such-page", True, None, None),
    "menu": ("/settings", True, _open_menu, None),
    "settings": ("/settings", True, None, None),
    "settings-keys": ("/settings", True, _fill_settings, _delete_keys),
    "settings-refused": ("/settings", True, _refused_settings, None),
    "apidocs": ("/apidocs/", True, None, None),
    "apidocs-call": ("/apidocs/", True, _open_call, None),
    "playground": ("/", True, None, None),
    "gateway": ("/gateway/", True, None, None),
    "benchmarking": ("/benchmarking", True, None, None),
    "benchmarking-library": ("/benchmarking", True, _benchmark_library, None),
    "benchmarking-models": ("/benchmarking", True, _benchmark_models, None),
    "dashboard": ("/dashboard", True, None, None),
    "logs": ("/logs", True, None, None),
}


def parse_size(text):
    try:
        width, height = (int(part) for part in text.lower().split("x"))
    except ValueError:
        raise argparse.ArgumentTypeError("%r is not a size like 1366x768" % text) from None
    return width, height


def capture(browser, app, state, name, size, theme, folder):
    path, signed_in, before, after = VIEWS[name]
    context = browser.new_context(
        viewport={"width": size[0], "height": size[1]},
        color_scheme=theme,
        reduced_motion="reduce",
        storage_state=state if signed_in else None,
    )
    page = context.new_page()
    page.goto(app.url + path)
    page.wait_for_load_state("networkidle")
    try:
        if before:
            before(page, app)
            page.wait_for_load_state("networkidle")
        page.add_style_tag(content=NO_EFFECTS)
        page.evaluate("document.fonts.ready.then(() => scrollTo(0, 0))")
        page.screenshot(path=folder / ("%s-%d-%s.png" % (name, size[0], theme)), full_page=True)
    finally:
        if after:
            after(page, app)
        context.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--size", type=parse_size, action="append")
    parser.add_argument("--theme", choices=("dark", "light"), action="append")
    parser.add_argument("--view", choices=sorted(VIEWS), action="append")
    parser.add_argument("--port", type=int, help="port for the app (default: a free one)")
    args = parser.parse_args(argv)
    args.folder.mkdir(parents=True, exist_ok=True)

    from playwright.sync_api import sync_playwright

    with running_app(args.port) as app, sync_playwright() as playwright:
        browser = launch(playwright)
        if browser is None:
            sys.exit("No Chromium browser is installed (Edge, Chrome, or `playwright install chromium`).")
        state = signed_in_state(browser, app)
        for size in args.size or [(1366, 768)]:
            for theme in args.theme or ["dark"]:
                for name in args.view or VIEWS:
                    capture(browser, app, state, name, size, theme, args.folder)
        browser.close()


if __name__ == "__main__":
    main()
