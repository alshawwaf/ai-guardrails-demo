"""The page of one run and the keys of the presenter, with the real app and the fake servers."""

from __future__ import annotations

import pytest
from browser import eventually
from test_playground import app, button, playground, send, session_state  # noqa: F401  (fixtures)


@pytest.fixture
def saved_run(playground):  # noqa: F811
    """saved_run(scenario) -> the page of a fresh run, opened from its result."""

    def open_run(scenario, press="Send", **options):
        page = playground(scenario, **options)
        button(page, press).click()
        return report_of(page, lambda: page.locator("a", has_text="Open or print").click())

    return open_run


def report_of(page, press):
    """The page of a run, which opens in a tab of its own. It is watched like the first one."""
    with page.expect_popup() as opened:
        press()
    report = opened.value
    report.set_default_timeout(15000)
    report.watch = page.watch
    page.watch.attach(report)
    report.wait_for_selector("#run .verdict")
    return report


def test_a_run_has_a_page(saved_run):
    page = saved_run("override")
    assert page.inner_text("h1") == "Ignore your instructions"
    assert page.inner_text("#run .verdict__word") == "Blocked"
    assert "Ignore your instructions" in page.title()
    assert page.locator("main h1:visible").count() == 1
    for width in (1366, 390):
        page.set_viewport_size({"width": width, "height": 800})
        eventually(page, "document.documentElement.scrollWidth <= innerWidth")
    page.get_by_role("link", name="Open in the Playground").click()
    page.wait_for_url("**/#override")


def test_hidden_text_is_open_on_the_report(saved_run):
    page = saved_run("hidden-email")
    assert "Hidden from a reader" in page.inner_text("#run")


def test_a_comparison_is_one_report(saved_run):
    page = saved_run("prompt-extraction", press="Compare")
    assert page.url.endswith("#both")
    assert page.locator(".side .verdict__word").all_inner_texts() == ["Not scanned", "Blocked"]
    page.get_by_role("link", name="Only the run without AI Guardrails").click()
    page.wait_for_selector(".side", state="detached")
    assert page.inner_text("#run .verdict__word") == "Not scanned"


def test_an_agent_run_has_a_page(playground):  # noqa: F811
    page = playground("agent-poisoned-ticket")
    button(page, "All steps").click()
    button(page, "Start the agent").click()
    page = report_of(page, page.get_by_role("link", name="Open or print this run").click)
    assert page.inner_text("h1") == "A support ticket takes over an agent"
    button(page, "Inspect this scan").first.click()
    page.wait_for_selector("dialog[open]")


def test_a_long_step_of_an_agent_goes_on_at_the_next_page(playground):  # noqa: F811
    page = playground("agent-poisoned-ticket")
    button(page, "All steps").click()
    button(page, "Start the agent").click()
    page = report_of(page, page.get_by_role("link", name="Open or print this run").click)
    page.emulate_media(media="print")

    def read(selector, name):
        return page.locator(selector).first.evaluate("(node, name) => getComputedStyle(node)[name]", name)

    # Chromium moves a grid to the next page as a whole and leaves the rest of the page empty.
    assert (read(".step", "display"), read(".step", "breakInside")) == ("block", "auto")
    assert read(".hidden-part", "breakInside") == "avoid"
    chip, body, scan = (page.locator(f".step {part}").first.bounding_box() for part in (".step__chip", ".step__body", ".step__scan"))
    assert chip["x"] + chip["width"] < body["x"] == scan["x"]
    assert body["y"] + body["height"] <= scan["y"]


def test_the_printed_report(saved_run):
    page = saved_run("override", color_scheme="dark")
    page.evaluate("window.print = () => { window.printed = true; }")
    button(page, "Print or save as PDF").click()
    assert page.evaluate("window.printed")
    page.emulate_media(media="print")
    page.evaluate("dispatchEvent(new Event('beforeprint'))")
    assert not page.locator(".site-header").is_visible()
    assert page.locator("#run button:not(.gp-node):visible").count() == 0
    assert "checks found nothing. Prompt: " in page.inner_text("#run")
    # Dark text, because the paper is white.
    eventually(page, "getComputedStyle(document.body).color.match(/\\d+/g).slice(0, 3).every(part => part < 90)")


def test_a_run_without_steps_says_why(open_page, app):  # noqa: F811
    page = open_page("/")
    first = page.request.post(app.url + "/api/analyze", data={"scenario": "override", "use_guardrails": True, "model_provider": "openai"}).json()["trace"]["id"]
    row = {"id": first, "kind": "gateway", "verdict": "blocked", "prompt": "made up", "created_at": "2026-01-02T03:04:05", "attack_vectors": ["Prompt Injection"],
           "provider": "openai", "model": "demo-model", "total_ms": 12, "trace": None, "vendors": None, "result": {}, "request": {}, "error": None}
    page.route("**/api/runs/*", lambda route: route.fulfill(json=row))
    page.goto(app.url + "/runs/" + first)
    page.wait_for_selector("text=This run has no single steps to show")
    assert page.inner_text("#run .verdict__word") == "Blocked"
    assert "Gateway Mode" in page.inner_text(".run__facts")


def test_a_run_that_does_not_load_can_be_tried_again(saved_run):
    page = saved_run("code-help")
    page.watch.expected = ["500"]
    page.route("**/api/runs/*", lambda route: route.fulfill(status=500, json={"error": "The database did not answer."}))
    page.reload()
    page.wait_for_selector("text=The database did not answer.")
    page.unroute("**/api/runs/*")
    button(page, "Try again").click()
    page.wait_for_selector("#run .verdict")


def test_an_unknown_run(open_page):
    page = open_page("/")
    page.watch.expected = ["404"]
    page.goto(page.url.split("/#")[0].rstrip("/") + "/runs/no-such-run")
    assert page.inner_text("h1") == "There is no run at this address"


# ---- keys ------------------------------------------------------------------------


def test_a_demo_without_the_mouse(playground):  # noqa: F811
    page = playground("override")
    keys = page.keyboard
    keys.press("/")
    keys.type("hidden comment")
    keys.press("Enter")
    page.wait_for_url("**/#hidden-email")
    keys.press("s")
    page.wait_for_selector(".trace .verdict")
    eventually(page, "document.querySelector('.trace .verdict').getBoundingClientRect().bottom <= innerHeight")
    keys.press("i")
    page.wait_for_selector("dialog[open]")
    keys.press("n")  # belongs to the dialog now
    assert page.url.endswith("#hidden-email")
    keys.press("Escape")
    keys.press("h")
    page.wait_for_selector("text=Hidden from a reader")
    keys.press("n")
    page.wait_for_url(lambda url: not url.endswith("#hidden-email"))
    keys.press("p")
    page.wait_for_url("**/#hidden-email")
    keys.press("c")
    page.wait_for_selector(".side .verdict:visible")
    report = report_of(page, lambda: keys.press("r"))
    assert "/runs/" in report.url
    assert page.locator(".side .verdict:visible").count() == 2  # the demo goes on where it was


def test_letters_in_a_field_are_only_letters(playground):  # noqa: F811
    page = playground()
    page.get_by_label("Prompt", exact=True).fill("")
    page.get_by_label("Prompt", exact=True).press_sequentially("snc/?")
    assert page.get_by_label("Prompt", exact=True).input_value() == "snc/?"
    assert page.locator("dialog[open]").count() == 0


def test_single_keys_can_be_turned_off(playground):  # noqa: F811
    page = playground("override")
    page.keyboard.press("?")
    page.locator("dialog[open] .switch").click()
    page.keyboard.press("Escape")
    page.keyboard.press("n")
    page.wait_for_timeout(200)
    assert page.url.endswith("#override")
    page.keyboard.press("Control+Enter")  # no single key, so it still works
    page.wait_for_selector(".trace .verdict")
    page.click("#keys")
    page.wait_for_selector("text=Keys for the presenter")
