"""Every page of the real app in a browser: it starts, stays on this host and fits the screen."""

from __future__ import annotations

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
# Built on the components. The others still use static/css/legacy.
REBUILT = {"login": "/login", "settings": "/settings", "apidocs": "/apidocs/", "error": "/no-such-page",
           "logs": "/logs", "dashboard": "/dashboard"}


def fits(page):
    return page.evaluate("document.documentElement.scrollWidth <= innerWidth")


@pytest.mark.parametrize("name", PAGES)
def test_page_starts(open_page, name):
    page = open_page(PAGES[name])
    assert page.get_attribute("body", "data-page") == name
    assert page.locator("text=This page did not start").count() == 0
    assert page.locator(".site-header [aria-current=page]").count() == 1
    for width in (1366, 390):
        page.set_viewport_size({"width": width, "height": 800})
        assert fits(page), width


@pytest.mark.parametrize("name", ["login", "settings", "apidocs", "dashboard"])
def test_presentation_mode_fits(open_page, name):
    page = open_page(REBUILT[name], signed_in=name != "login")
    page.click("#present-toggle")
    for width in (1366, 800):
        page.set_viewport_size({"width": width, "height": 768})
        assert fits(page), width


@pytest.mark.parametrize("name", REBUILT)
def test_rebuilt_page_shows_its_heading(open_page, name):
    page = open_page(REBUILT[name], signed_in=name != "login")
    if name == "apidocs":
        page.click(".opblock-post .opblock-summary-control")
        page.wait_for_selector(".opblock-body")
    if name == "error":
        page.watch.expected = ["404"]  # the browser logs the status itself
    assert page.locator("main h1:visible").count() == 1


def test_a_page_that_cannot_load_says_so(open_page):
    page = open_page("/settings")
    page.watch.expected = ["logs.js", "ERR_FAILED"]
    page.route("**/js/pages/logs.js", lambda route: route.abort())
    page.goto(page.url.replace("/settings", "/logs"))
    page.wait_for_selector("text=This page did not start")


@pytest.mark.parametrize("path, bar", [("/", "#batch-progress-bar"), ("/gateway/preflight", "[data-gw=pf-bar]")])
def test_a_progress_bar_starts_empty(open_page, path, bar):
    page = open_page(path)
    assert page.eval_on_selector(bar, "bar => getComputedStyle(bar).width") == "0px"


# ---- playground result --------------------------------------------------------------


def test_a_stopped_reply_is_shown_as_stopped(open_page):
    """The header, the verdict and the last stage have to say the same."""
    page = open_page("/")
    answer = {
        "prompt": "x",
        "flagged": True,
        "guardrails_result": None,
        "guardrails_outbound_result": {"flagged": True, "attack_vectors": ["pii"]},
        "openai_response": None,
        "trace": {
            "verdict": "blocked",
            "stages": [
                {"id": "inbound", "status": "off"},
                {"id": "model", "status": "run"},
                {"id": "outbound", "status": "block"},
            ],
            "delivered": {"reason": "blocked_outbound"},
            "withheld": {"text": "made-up reply", "reason": "blocked_outbound"},
        },
    }
    page.route("**/api/analyze", lambda route: route.fulfill(json=answer))
    page.fill("#prompt", "x")
    page.click("#analyze-btn")
    page.wait_for_selector("#result-modal .verdict")
    assert page.inner_text("#result-modal .verdict__word") == "Blocked"
    assert page.inner_text("#result-modal .status-text") == "Blocked"
    assert "not delivered" in page.inner_text("#result-modal .response-label").lower()
    assert "made-up reply" in page.inner_text("#result-modal .compact-response-box")
    assert page.get_attribute("#result-modal [data-stage=llm]", "data-state") == "done"
    assert page.get_attribute("#result-modal [data-stage=deliver]", "data-state") == "off"


# ---- header -------------------------------------------------------------------


def test_header_menu_with_the_keyboard(open_page):
    page = open_page("/settings")
    button = page.get_by_role("button", name="Setup")
    button.focus()
    page.keyboard.press("Enter")
    assert button.get_attribute("aria-expanded") == "true"
    page.keyboard.press("Escape")
    assert button.get_attribute("aria-expanded") == "false"
    page.keyboard.press("ArrowDown")
    page.keyboard.press("ArrowDown")
    assert page.evaluate("document.activeElement.textContent") == "API docs"
    with page.expect_navigation():
        page.keyboard.press("Enter")
    assert page.url.endswith("/apidocs/")


def test_every_page_is_in_the_menu_on_a_phone(open_page):
    page = open_page("/settings", viewport={"width": 390, "height": 844}, has_touch=True)
    page.tap("#site-nav-toggle")
    for name in ("Playground", "Gateway Mode", "Benchmark", "Dashboard", "Logs", "Settings", "API docs"):
        assert page.locator("#site-nav").get_by_role("link", name=name, exact=True).is_visible(), name
    page.locator("#site-nav").get_by_role("link", name="API docs").tap()
    page.wait_for_url("**/apidocs/")


@pytest.mark.parametrize("path, signed_in", [("/login", False), ("/settings", True), ("/apidocs/", True)])
def test_theme_switch_is_kept(open_page, path, signed_in):
    page = open_page(path, signed_in=signed_in, color_scheme="dark")
    background = "getComputedStyle(document.body).backgroundColor"
    dark = page.evaluate(background)
    page.get_by_role("button", name="Change to light theme").click()
    light = page.evaluate(background)
    assert light != dark
    page.reload()
    assert page.evaluate(background) == light


# ---- sign-in ---------------------------------------------------------------------


def test_sign_in_and_out(open_page, app):
    page = open_page("/settings", signed_in=False)
    assert page.url.endswith("/login")
    page.watch.expected = ["401"]  # the refused sign-in below
    page.keyboard.type(app.email)  # the field has the focus
    page.keyboard.press("Tab")
    page.keyboard.type("wrong")
    page.keyboard.press("Enter")
    page.wait_for_selector("[role=alert]")
    assert page.input_value("#email") == app.email
    page.wait_for_function("document.activeElement.id === 'password'")  # the browser sets it after loading
    page.keyboard.type(app.password)
    page.keyboard.press("Enter")
    page.wait_for_url("**/playground")
    page.wait_for_load_state("networkidle")  # a request that is still on its way would get a 401
    page.get_by_role("button", name="Sign out").click()
    page.wait_for_url("**/login")
    page.goto(app.url + "/settings")
    assert page.url.endswith("/login")


# ---- settings --------------------------------------------------------------------


def test_a_refused_save_shows_why(open_page):
    """Opening the pane again must not scroll the message away."""
    page = open_page("/settings#azure-cs", viewport={"width": 1366, "height": 640})
    page.watch.expected = ["400"]
    page.fill("#azure_cs_endpoint", "http://cs.example.invalid")
    page.click("text=Save changes")
    page.wait_for_selector("text=Nothing was saved.")
    page.wait_for_selector("#pane-azure-cs", state="visible")
    assert page.evaluate("scrollY") == 0
    assert page.inner_text("#settings-changes") == "These changes are not saved yet."


def test_settings_name_the_services_with_changes(open_page):
    page = open_page("/settings")
    page.click("#tab-openai")
    page.fill("#openai_api_key", "not-a-real-key")
    page.click("#tab-ollama")
    page.fill("#ollama_timeout", "33")
    assert page.inner_text("#settings-changes") == "Not saved yet: OpenAI, Ollama."
    page.fill("#ollama_timeout", page.evaluate("document.querySelector('#ollama_timeout').defaultValue"))
    assert page.inner_text("#settings-changes") == "Not saved yet: OpenAI."


def test_settings_save_and_delete_a_key(open_page):
    page = open_page("/settings#anthropic")
    page.fill("#anthropic_api_key", "not-a-real-key-ab12")
    page.click("text=Save changes")
    page.wait_for_selector("text=Settings saved successfully")
    page.wait_for_selector("#pane-anthropic", state="visible")
    assert "****ab12" in page.get_attribute("#anthropic_api_key", "placeholder")
    assert "not-a-real-key" not in page.content()

    page.click("text=Delete the saved key")
    assert page.is_disabled("#anthropic_api_key")
    page.click("text=Save changes")
    page.wait_for_selector("text=Delete the saved key", state="detached")


def test_a_wrong_field_opens_its_settings_pane(open_page):
    page = open_page("/settings#ollama")
    page.fill("#ollama_timeout", "0")
    page.click("#tab-openai")
    page.click("text=Save changes")
    page.wait_for_selector("#pane-ollama", state="visible")
    assert page.evaluate("location.hash") == "#ollama"
