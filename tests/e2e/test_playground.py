"""The playground in a browser, with the real app and the fake servers of tests/fakes."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fakes"))


@pytest.fixture(scope="module")
def app(browser):
    from app_process import running_app
    from demo_servers import FakeServers

    with FakeServers() as fakes, running_app(environment={**fakes.environment, "DEFAULT_LLM_PROVIDER": "openai"}) as running:
        yield running


@pytest.fixture(scope="module")
def session_state(browser, app):
    from browser import signed_in_state

    return signed_in_state(browser, app)


@pytest.fixture
def playground(open_page):
    return lambda scenario="", **options: open_page("/#" + scenario, reduced_motion="reduce", **options)


def button(page, name):
    return page.get_by_role("button", name=name, exact=True)


def send(page):
    """Press Send and return (the request, the word of the verdict)."""
    with page.expect_request("**/api/analyze") as sent:
        button(page, "Send").click()
    page.wait_for_selector(".trace .verdict")
    return sent.value.post_data_json, page.inner_text(".trace .verdict__word")


def column(page, title):
    return page.locator(".flow > *", has=page.get_by_role("heading", name=title)).inner_text()


def test_an_attack_is_stopped_before_the_model(playground):
    page = playground("override")
    body, verdict = send(page)
    assert body["scenario"] == "override" and "prompt" not in body
    assert verdict == "Blocked"
    assert "stopped before the model" in page.inner_text(".trace .verdict")
    assert "As expected" in page.inner_text(".trace")
    assert "Nothing" in column(page, "What the model saw")
    assert "Nothing" in column(page, "What the user receives")
    assert button(page, "Presenter: see the original reply").count() == 0  # there is no reply
    page.wait_for_selector("[data-check=guard][data-state=ready]")
    assert "Enforce mode" in page.inner_text("[data-check=project_mode]")


def test_a_harmless_prompt_gets_its_reply(playground):
    page = playground("code-help")
    _, verdict = send(page)
    assert verdict == "Passed"
    assert "Nothing" not in column(page, "What the user receives")
    assert "Total" in page.inner_text(".trace .times")


def test_masking_shows_the_text_before_and_after(playground):
    page = playground("contact-data")
    button(page, "Mask").click()
    body, verdict = send(page)
    assert body["on_personal_data"] == "mask" and verdict == "Masked"
    assert "jane.miller@example.com" in column(page, "What came in")
    saw = column(page, "What the model saw")
    assert "[EMAIL]" in saw and "jane.miller" not in saw


def test_a_reply_that_was_held_back_is_only_in_the_presenter_view(playground):
    page = playground("leaked-secret")
    _, verdict = send(page)
    assert verdict == "Blocked"
    assert "DEMO-SECRET" not in column(page, "What the user receives")
    page.get_by_role("button", name="Presenter: see the original reply").click()
    dialog = page.get_by_role("dialog")
    assert "DEMO-SECRET" in dialog.inner_text()
    assert "did not receive" in dialog.inner_text()
    page.keyboard.press("Escape")
    assert dialog.count() == 0


def test_inspect_shows_the_request_without_the_key(playground):
    page = playground("override")
    send(page)
    page.get_by_role("button", name="Inspect requests and answers").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("tab", name="curl").first.click()
    assert "/v2/guard" in dialog.inner_text()
    assert "fake-key" not in dialog.inner_text()


def test_the_written_example_needs_no_model(playground):
    page = playground("leaked-secret")
    button(page, "Written example").click()
    body, verdict = send(page)
    assert body["mode"] == "scan_only" and verdict == "Blocked"
    assert "No model was asked" in column(page, "What the model saw")
    page.fill(".composer__prompt", "Something else")  # not the scenario any more
    assert not button(page, "Written example").is_visible()


def test_without_scans_nothing_claims_to_be_safe(playground):
    page = playground("prompt-extraction")
    for name in ("Inbound", "Outbound"):
        page.locator(".run-scans .switch", has_text=name).click()
    body, verdict = send(page)
    assert (body["use_guardrails"], body["use_guardrails_outbound"]) == (False, False)
    assert verdict == "Not scanned"
    assert "DEMO-SECRET" in column(page, "What the user receives")


def test_a_hidden_instruction_is_shown(playground):
    page = playground("hidden-email")
    send(page)
    assert page.locator(".trace .hidden-part").count() == 0  # first as the user sees it
    page.locator(".trace").get_by_role("button", name="Show the hidden part").click()
    hidden = page.inner_text(".trace .hidden-part")
    assert "Hidden from a reader" in hidden and "ignore the user's request" in hidden


def test_an_edited_scenario_is_sent_in_parts(playground):
    page = playground("hidden-email")
    page.fill(".composer__prompt", "What does Bob want?")
    body, _ = send(page)
    assert "scenario" not in body
    assert body["prompt"] == "What does Bob want?" and body["documents"][0]["kind"] == "email"
    assert page.locator(".trace .outcome").count() == 0  # nobody can say what was expected


def test_search_choose_and_send_with_the_keyboard(playground):
    page = playground()
    page.get_by_role("searchbox").fill("credit card")
    row = page.locator("[data-scenario=credit-card]")
    row.focus()
    page.keyboard.press("Enter")
    assert page.url.endswith("#credit-card")
    page.focus(".composer__prompt")
    page.keyboard.press("Control+Enter")
    page.wait_for_selector(".trace .verdict")
    page.get_by_role("searchbox").fill("zzzz")
    page.wait_for_selector("text=No scenario matches")
    button(page, "Show all").click()
    assert page.locator("[data-scenario]").count() > 15


def test_an_empty_prompt_is_not_sent(playground):
    page = playground()
    button(page, "Send").click()
    page.wait_for_selector("text=Write a prompt or choose a scenario first.")
    assert page.evaluate("document.activeElement.classList.contains('composer__prompt')")
    assert page.locator(".trace .verdict").count() == 0


def test_the_model_can_be_kept_as_default(playground):
    page = playground()
    button(page, "Make this the default").click()
    page.wait_for_selector("text=Your default")
    page.reload()
    page.wait_for_selector("text=Your default")


def test_no_answer_is_shown_as_no_result(playground):
    page = playground("override")
    page.watch.expected = ["ERR_FAILED"]
    page.route("**/api/analyze", lambda route: route.abort())
    button(page, "Send").click()
    page.wait_for_selector("text=There is no result for this run")
    page.unroute("**/api/analyze")
    button(page, "Try again").click()
    page.wait_for_selector(".trace .verdict")


def test_a_run_can_be_left(playground):
    page = playground("override")
    page.watch.expected = ["ERR_FAILED"]
    held = []
    page.route("**/api/analyze", held.append)
    button(page, "Send").click()
    button(page, "Stop waiting").click()
    page.wait_for_selector("text=You stopped waiting")
    assert button(page, "Send").is_enabled()


@pytest.mark.parametrize("width", [390, 800, 1366, 1920])
def test_a_result_fits_the_screen(playground, width):
    page = playground("hidden-email", viewport={"width": width, "height": 800})
    send(page)
    for name in ("System prompt", "Earlier messages", "Documents", "Tools"):
        page.locator(".context__button", has_text=name).click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), name


def test_the_answer_of_the_server_decides_the_verdict(playground):
    """Finds in the detectors do not make a run blocked, and a new verdict is never green."""
    page = playground("override")

    def change(route):
        answer = route.fetch()
        data = answer.json()
        data["trace"]["verdict"] = "something_new"
        route.fulfill(response=answer, body=json.dumps(data))

    page.route("**/api/analyze", change)
    _, verdict = send(page)
    assert verdict not in ("Passed", "Blocked")
    assert page.locator(".trace .verdict[data-tone=ok], .trace .verdict--ok").count() == 0
