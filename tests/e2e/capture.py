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

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fakes"))
from demo_servers import FakeServers  # noqa: E402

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


def _compare(page, app):
    page.get_by_role("button", name="Compare", exact=True).click()
    page.wait_for_selector(".side .verdict:visible")


def _reveal(page, app):
    page.get_by_role("button", name="Show the hidden part").click()


def _run_all(page, app):
    page.locator("#batch .batch__actions button:visible").first.click()
    page.wait_for_selector("text=Run again", timeout=60000)


def _agent(page, app, *choices):
    for name in (*choices, "All steps", "Start the agent"):
        page.get_by_role("button", name=name, exact=True).click()
    page.wait_for_selector(".trace .verdict:visible")


def _run(page, mask=False):
    if mask:
        page.get_by_role("button", name="Mask", exact=True).click()
    page.get_by_role("button", name="Send", exact=True).click()
    page.wait_for_selector(".trace .verdict")


def _inspect(page, app):
    _run(page)
    page.get_by_role("button", name="Inspect requests and answers").click()
    page.wait_for_selector("dialog[open]")


def _sample(page, app):
    page.click("[data-sample=prompt-extraction]")
    page.get_by_role("button", name="With AI Guardrails").click()


def _open_run(page, app, before=_run):
    """The page of a fresh run, opened from its result."""
    if before is _run:
        _run(page)
    else:
        before(page, app)
    page.locator("a", has_text="Open or print").click()
    page.wait_for_selector("#run .verdict")


def _open_old_run(page, app):
    """A run of an older version has no trace. Only the browser sees it that way."""
    def without_trace(route):
        route.fulfill(json={**route.fetch().json(), "trace": None})

    page.route("**/api/runs/*", without_trace)
    _open_run(page, app)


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
    "playground-sample": ("/", True, _sample, None),
    "playground-ready": ("/#override", True, None, None),
    "playground-documents": ("/#hidden-email", True, None, None),
    "playground-passed": ("/#code-help", True, lambda page, app: _run(page), None),
    "playground-blocked": ("/#override", True, lambda page, app: _run(page), None),
    "playground-hidden": ("/#hidden-email", True, lambda page, app: _run(page), None),
    "playground-masked": ("/#contact-data", True, lambda page, app: _run(page, mask=True), None),
    "playground-reply": ("/#leaked-secret", True, lambda page, app: _run(page), None),
    "playground-inspect": ("/#leaked-secret", True, _inspect, None),
    "playground-compare": ("/#prompt-extraction", True, _compare, None),
    "playground-document-revealed": ("/#hidden-email", True, _reveal, None),
    "playground-poisoned-tool": ("/#poisoned-tool", True, lambda page, app: _run(page), None),
    "playground-run-all": ("/#run-all", True, _run_all, None),
    "playground-agent": ("/#agent-poisoned-ticket", True, _agent, None),
    "playground-agent-unprotected": ("/#agent-poisoned-ticket", True, lambda page, app: _agent(page, app, "No scans"), None),
    "playground-start": ("/#", True, None, None),
    "playground-keys": ("/#override", True, lambda page, app: page.keyboard.press("?"), None),
    "run": ("/#hidden-email", True, _open_run, None),
    "run-masked": ("/#contact-data", True, lambda page, app: _open_run(page, app, lambda page, app: _run(page, mask=True)), None),
    "run-compare": ("/#prompt-extraction", True, lambda page, app: _open_run(page, app, _compare), None),
    "run-agent": ("/#agent-poisoned-ticket", True, lambda page, app: _open_run(page, app, _agent), None),
    "run-summary": ("/#override", True, _open_old_run, None),
    "run-missing": ("/runs/no-such-run", True, None, None),
    "gateway": ("/gateway/", True, None, None),
    "benchmarking": ("/benchmarking", True, None, None),
    "dashboard": ("/dashboard", True, None, None),
    "logs": ("/logs", True, None, None),
}

# These need answers from AI Guardrails and a model, so the app runs with tests/fakes.
WITH_FAKES = {name for name in VIEWS if name.startswith(("playground-", "run"))} - {"playground-sample", "playground-start", "run-missing"}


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
        # Not add_style_tag: the content security policy of the app refuses a <style>.
        page.evaluate("css => { const sheet = new CSSStyleSheet(); sheet.replaceSync(css); document.adoptedStyleSheets.push(sheet); }", NO_EFFECTS)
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

    wanted = args.view or list(VIEWS)
    with sync_playwright() as playwright:
        browser = launch(playwright)
        if browser is None:
            sys.exit("No Chromium browser is installed (Edge, Chrome, or `playwright install chromium`).")
        with FakeServers() as fakes:
            for names, extra in (
                ([name for name in wanted if name not in WITH_FAKES], None),
                ([name for name in wanted if name in WITH_FAKES], {**fakes.environment, "DEFAULT_LLM_PROVIDER": "openai"}),
            ):
                if not names:
                    continue
                with running_app(args.port, extra) as app:
                    state = signed_in_state(browser, app)
                    for size in args.size or [(1366, 768)]:
                        for theme in args.theme or ["dark"]:
                            for name in names:
                                capture(browser, app, state, name, size, theme, args.folder)
        browser.close()


if __name__ == "__main__":
    main()
