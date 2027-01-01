"""Takes screenshots of every page of the app, started only for this.

    python tests/e2e/capture.py OUT                         every view, 1366x768, dark
    python tests/e2e/capture.py OUT --size 390x844 --theme light --view settings --view login

    python tests/e2e/capture.py OUT --fake-servers --view logs-quick-view

--fake-servers answers for AI Guardrails and the models, and fills the logs with runs of every
kind. The views in NEED_RUNS are only taken with it.

--size, --theme and --view can be given more than once. Files: <view>-<width>-<theme>.png
"""

from __future__ import annotations

import argparse
import contextlib
import sys
from pathlib import Path

from app_process import running_app
from browser import launch, sign_in, signed_in_state
from saved_runs import DEMO_ID, add_rows, delete_rows, demo_rows, environment, seed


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


def _test_connections(page, app):
    page.click("text=/^Test both/")
    page.wait_for_selector("text=/^Ready/")


def _detect_mode(page, app):
    page.fill("#project_id", "project-detect")
    page.click("#pane-guardrails >> text=Save and test")
    page.wait_for_selector("text=Works, but blocks nothing")


def _wrong_project(page, app):
    page.fill("#project_id", "project-unknown")
    page.click("#pane-guardrails >> text=Save and test")
    page.wait_for_selector("#pane-guardrails [role=alert]")


def _delete_project(page, app):
    page.context.request.post(app.url + "/settings", form={"project_id": ""})


def _choose_default_model(page, app):
    page.select_option("#default_llm_provider", "openai")
    page.wait_for_load_state("networkidle")
    page.click("#default_llm_model")


def _open_call(page, app):
    page.click(".opblock-post .opblock-summary-control")
    page.wait_for_selector(".opblock-body")


def _open_quick_view(page, app):
    page.locator("tr", has_text="Charge card").locator("[data-action=panel]").click()
    page.wait_for_selector(".run-panel .verdict")


def _ask_before_deleting(page, app):
    page.click("text=Delete these")
    page.wait_for_selector(".dialog--sm")


def _run_a_demo(page, app):
    """The runs of one demo, and the page as its presenter sees it afterwards."""
    add_rows(app, demo_rows())
    page.evaluate("""() => {
        const start = new Date(Date.now() - 25 * 60000).toISOString();
        localStorage.setItem("dashboard_demo_start", start);
    }""")
    page.goto(app.url + "/dashboard")
    page.wait_for_selector(".dash:not([hidden]) canvas")


def _start_a_demo(page, app):
    page.click("text=Start a demo")
    page.wait_for_selector("text=Ready for your demo")


def _delete_demo(page, app):
    delete_rows(app, DEMO_ID)


# name: (path, signed in, what to do before the picture, what to do after it)
VIEWS = {
    "login": ("/login", False, None, None),
    "login-error": ("/login", False, _wrong_password, None),
    "error": ("/no-such-page", True, None, None),
    "menu": ("/settings", True, _open_menu, None),
    "settings": ("/settings", True, None, None),
    "settings-keys": ("/settings", True, _fill_settings, _delete_keys),
    "settings-refused": ("/settings", True, _refused_settings, None),
    "settings-tested": ("/settings", True, _test_connections, None),
    "settings-detect": ("/settings", True, _detect_mode, _delete_project),
    "settings-failed": ("/settings", True, _wrong_project, _delete_project),
    "settings-default-model": ("/settings#default-model", True, _choose_default_model, None),
    "apidocs": ("/apidocs/", True, None, None),
    "apidocs-call": ("/apidocs/", True, _open_call, None),
    "playground": ("/", True, None, None),
    "gateway": ("/gateway/", True, None, None),
    "benchmarking": ("/benchmarking", True, None, None),
    "dashboard": ("/dashboard", True, None, None),
    "dashboard-demo": ("/dashboard", True, _run_a_demo, _delete_demo),
    "dashboard-start": ("/dashboard", True, _start_a_demo, None),
    "logs": ("/logs", True, None, None),
    "logs-filtered": ("/logs?verdict=blocked,masked&range=24h", True, None, None),
    "logs-quick-view": ("/logs", True, _open_quick_view, None),
    "logs-delete": ("/logs?verdict=blocked&range=24h", True, _ask_before_deleting, None),
}
NEED_RUNS = {"settings-tested", "settings-detect", "settings-failed", "settings-default-model",
             "dashboard-demo", "dashboard-start", "logs-filtered", "logs-quick-view", "logs-delete"}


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
    parser.add_argument("--fake-servers", action="store_true", help="real runs without a key")
    args = parser.parse_args(argv)
    views = args.view or [name for name in VIEWS if args.fake_servers or name not in NEED_RUNS]
    if NEED_RUNS & set(views) and not args.fake_servers:
        parser.error("these views need --fake-servers: %s" % ", ".join(sorted(NEED_RUNS & set(views))))
    args.folder.mkdir(parents=True, exist_ok=True)

    from playwright.sync_api import sync_playwright

    servers, settings = environment() if args.fake_servers else (contextlib.nullcontext(), None)
    with servers, running_app(args.port, settings) as app, sync_playwright() as playwright:
        browser = launch(playwright)
        if browser is None:
            sys.exit("No Chromium browser is installed (Edge, Chrome, or `playwright install chromium`).")
        state = signed_in_state(browser, app)
        if args.fake_servers:
            context = browser.new_context(storage_state=state)
            seed(app, context.request)
            context.close()
        for size in args.size or [(1366, 768)]:
            for theme in args.theme or ["dark"]:
                for name in views:
                    capture(browser, app, state, name, size, theme, args.folder)
        browser.close()


if __name__ == "__main__":
    main()
