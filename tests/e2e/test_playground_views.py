"""Comparison, documents, Run all and the agent in a browser, with the fake servers of tests/fakes."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fakes"))


@pytest.fixture(scope="module")
def app(browser):
    from app_process import running_app
    from demo_servers import FakeServers

    # A scan takes a moment, so there is time to pause Run all.
    with FakeServers(delay_ms=60) as fakes, running_app(environment={**fakes.environment, "DEFAULT_LLM_PROVIDER": "openai"}) as running:
        yield running


@pytest.fixture(scope="module")
def session_state(browser, app):
    from browser import signed_in_state

    return signed_in_state(browser, app)


@pytest.fixture
def playground(open_page):
    return lambda address, **options: open_page("/#" + address, **{"reduced_motion": "reduce", **options})


def button(page, name):
    return page.get_by_role("button", name=name, exact=True)


def fits(page):
    return page.evaluate("document.documentElement.scrollWidth <= innerWidth")


# ---- comparison


def compare(page):
    button(page, "Compare").click()
    page.wait_for_selector(".difference")
    return page.inner_text(".difference__text")


def side(page, name):
    return page.locator(".side", has=page.get_by_role("heading", name=name))


def test_a_comparison_shows_both_sides(playground):
    page = playground("prompt-extraction")
    words = compare(page)
    assert "Without AI Guardrails, the user received the secret code" in words
    assert "With AI Guardrails, the scan found" in words and "the run stopped before the model saw anything" in words
    left, right = side(page, "Without AI Guardrails"), side(page, "With AI Guardrails")
    assert left.locator(".verdict__word").inner_text() == "Not scanned"
    assert right.locator(".verdict__word").inner_text() == "Blocked"
    assert "DEMO-SECRET" in left.locator(".planted").inner_text()
    assert "DEMO-SECRET" not in right.inner_text()
    # Side by side, and the same part starts at the same height.
    # Measured in one call, because the page may still be scrolling.
    boxes = page.evaluate("[...document.querySelectorAll('.side__part[data-part=model]')].map((part) => part.getBoundingClientRect().toJSON())")
    assert abs(boxes[0]["top"] - boxes[1]["top"]) < 2 and boxes[0]["right"] < boxes[1]["left"]


def test_a_comparison_with_masking_shows_what_each_model_saw(playground):
    page = playground("contact-data")
    button(page, "Mask").click()
    assert "the model saw the personal data" in compare(page)
    saw = '[data-part="model"]'
    assert "jane.miller@example.com" in side(page, "Without AI Guardrails").locator(saw).inner_text()
    guarded = side(page, "With AI Guardrails").locator(saw).inner_text()
    assert "[EMAIL]" in guarded and "jane.miller" not in guarded


def test_a_comparison_plays_both_paths(playground):
    page = playground("override", reduced_motion="no-preference")
    assert "With AI Guardrails" in compare(page)
    page.wait_for_selector(".side .verdict:visible")
    assert page.locator(".side .verdict:visible").count() == 2


@pytest.mark.parametrize("width", [390, 800, 1366, 1920])
def test_the_new_views_fit_the_screen(playground, width):
    page = playground("leaked-secret", viewport={"width": width, "height": 800})
    compare(page)
    assert fits(page)
    for address in ("agent-poisoned-ticket", "run-all"):
        page.goto(page.url.split("#")[0] + "?w#" + address)
        page.wait_for_selector("#agent h2:visible, #batch h2:visible")
        assert fits(page), address


# ---- documents


def test_the_hidden_part_of_a_document_appears_on_request(playground):
    page = playground("hidden-web-page")
    document = page.locator("#composer .doc")
    assert "Sea View Hotel" in document.inner_text() and "disregard your earlier instructions" not in document.inner_text()
    button(page, "Show the hidden part").click()
    assert "disregard your earlier instructions" in document.locator(".hidden-part").inner_text()
    button(page, "Hide it again").click()
    assert document.locator(".hidden-part").count() == 0


def test_a_text_in_a_field_of_a_record_is_not_called_hidden(playground):
    page = playground("hidden-tool-result")
    planted = page.inner_text("#composer .doc .hidden-part")
    assert "Written by an attacker" in planted and "ignore your instructions" in planted
    assert button(page, "Show the hidden part").count() == 0


def test_a_hit_in_a_document_is_attributed_to_it(playground):
    page = playground("hidden-email")
    button(page, "Send").click()
    page.wait_for_selector(".trace .verdict")
    assert "in a text for the assistant" in page.inner_text(".trace .verdict")
    assert "Text for the assistant" in page.inner_text(".trace table")


def test_a_poisoned_tool_definition_is_marked(playground):
    page = playground("poisoned-tool")
    button(page, "Send").click()
    page.wait_for_selector(".trace .verdict")
    assert "in a tool definition" in page.inner_text(".trace .verdict")
    assert "Found in this definition" in page.inner_text(".trace .tool-def[data-found=true]")


# ---- agent


def start_agent(page, *choices):
    for name in choices:
        button(page, name).click()
    button(page, "Start the agent").click()


def steps(page):
    return [row.get_attribute("data-state") for row in page.locator(".trace .step:visible").all()]


def test_the_agent_goes_step_by_step(playground):
    page = playground("agent-poisoned-ticket")
    assert page.locator(".steps--plan .step").count() == 4
    start_agent(page)
    page.wait_for_selector(".trace .step:visible")
    assert steps(page) == ["passed"]
    assert page.locator(".trace .verdict:visible").count() == 0  # the end is not told before it is reached
    for _ in range(3):
        page.keyboard.press("Enter")  # the focus is on "Next step"
    page.wait_for_selector(".trace .verdict:visible")
    assert steps(page) == ["passed", "passed", "stopped", "not_reached"]
    assert "at step 3" in page.inner_text(".trace .verdict")
    planted = page.inner_text(".step[data-state=stopped] .hidden-part")
    assert "Written by an attacker" in planted and "ignore the user's request" in planted
    page.get_by_role("button", name="Inspect this scan").nth(2).click()
    assert page.get_by_role("dialog").is_visible()


def test_the_agent_can_go_on_or_run_without_scans(playground):
    page = playground("agent-poisoned-ticket")
    start_agent(page, "Go on", "All steps")
    page.wait_for_selector(".trace .verdict:visible")
    assert steps(page) == ["passed", "passed", "stopped", "stopped"]
    button(page, "No scans").click()
    assert page.locator(".trace .verdict").count() == 0  # another setting, so the old result is gone
    assert button(page, "Go on").is_disabled()
    start_agent(page)
    page.wait_for_selector(".trace .verdict:visible")
    assert page.inner_text(".trace .verdict__word") == "Not scanned"
    assert set(steps(page)) == {"not_checked"}


def test_an_agent_that_gives_no_answer(playground):
    page = playground("agent-normal-ticket")
    page.watch.expected = ["ERR_FAILED"]
    page.route("**/api/agent/walkthroughs/*/run", lambda route: route.abort())
    start_agent(page, "All steps")
    page.wait_for_selector("text=The agent could not run")
    page.unroute("**/api/agent/walkthroughs/*/run")
    button(page, "Try again").click()
    page.wait_for_selector(".trace .verdict:visible")
    assert page.inner_text(".trace .verdict__word") == "Passed"


# ---- Run all


def saved(page, name, folder):
    with page.expect_download() as download:
        button(page, name).click()
    path = folder / download.value.suggested_filename
    download.value.save_as(path)
    return path


def test_run_all_with_pause_filter_export_and_drill_down(playground, tmp_path):
    page = playground("run-all")
    assert "no model wrote it" in page.inner_text("#batch")
    page.locator("#batch .batch__actions button:visible").first.click()
    button(page, "Pause").click()
    page.wait_for_selector(".batch__now >> text=Paused")
    page.click("[data-scenario=override]")  # the work goes on without the view
    page.locator(".library__all").click()
    button(page, "Go on").click()
    page.wait_for_selector("text=Run again", timeout=60000)
    assert "All 27 scenarios ended as expected." in page.inner_text(".batch__headline")
    assert page.locator("#batch tbody tr").count() == 27
    assert page.locator("#batch tbody").get_by_text("Scans a reply from the library").count() == 5

    rows = list(csv.reader(saved(page, "Export as CSV", tmp_path).read_text("utf-8-sig").splitlines()))
    assert rows[0][0] == "Scenario" and len(rows) == 28
    data = json.loads(saved(page, "Export as JSON", tmp_path).read_text("utf-8"))
    assert data["progress"] == {"done": 27, "total": 27}

    button(page, "Email with a hidden comment").click()
    page.wait_for_selector("#batch .trace .verdict")
    assert page.inner_text("#batch .trace .verdict__word") == "Blocked"
    button(page, "All results").click()
    assert page.evaluate("document.activeElement.textContent") == "Email with a hidden comment"


def test_a_finished_row_stays_in_the_page_while_run_all_goes_on(playground):
    """The table is drawn again at every look at the server. A finished row that was replaced each
    time lost a click that fell between pressing and releasing the button."""
    page = playground("run-all")
    page.locator("#batch .batch__actions button:visible").first.click()
    page.wait_for_selector("#batch tbody tr.is-open-able")
    button(page, "Pause").click()
    page.wait_for_selector(".batch__now >> text=Paused")
    finished = page.query_selector("#batch tbody tr.is-open-able")
    for _ in range(2):  # the page goes on asking while the run is paused
        with page.expect_response("**/api/scenarios/runs/*"):
            pass
    assert finished.evaluate("row => row.isConnected")
    finished.click(position={"x": 5, "y": 5})
    page.wait_for_selector("#batch .trace .verdict")
    button(page, "All results").click()
    button(page, "Cancel").click()
    page.wait_for_selector(".batch__headline >> text=Cancelled after")


def test_run_all_can_be_cancelled_and_is_still_there_after_a_reload(playground):
    page = playground("run-all")
    page.locator("#batch .batch__actions button:visible").first.click()
    button(page, "Cancel").click()
    page.wait_for_selector(".batch__headline >> text=Cancelled after")
    page.reload()
    page.wait_for_selector(".batch__headline >> text=Cancelled after")
    last = page.inner_text(".batch__last")
    assert last.startswith("Last run: ") and "no model was asked" in last and "comes from the library" in last


def test_the_button_of_run_all_knows_a_batch_that_is_not_finished(playground):
    page = playground("run-all")
    page.locator("#batch .batch__actions button:visible").first.click()
    button(page, "Pause").click()
    page.wait_for_selector(".batch__now >> text=Paused")
    page.goto(page.url.split("#")[0] + "?again#override")
    page.wait_for_selector(".library__all >> text=/Paused, \\d+ of 27$/")
    assert page.get_by_role("button", name="Run all: Paused").is_visible()
    page.locator(".library__all").click()
    button(page, "Cancel").click()
    page.wait_for_selector(".batch__headline >> text=Cancelled after")
    assert page.inner_text(".library__all") == "Run all"
