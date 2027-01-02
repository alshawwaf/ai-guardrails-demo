"""What the playground does with answers that come late, fail or never come, and how it gets well again."""

from __future__ import annotations

import pytest
from browser import eventually
from test_playground import app, button, playground, send, session_state  # noqa: F401  (fixtures)

GONE = {"status": 404, "json": {"error": "There is no batch with this id"}}


@pytest.mark.parametrize("address", ["/#%", "/#%zz"])
def test_a_broken_address_opens_the_playground(open_page, address):
    page = open_page(address)
    page.wait_for_selector("#composer-title")
    assert page.locator("text=Could not load the Playground").count() == 0


def test_a_mistake_in_the_page_is_not_shown_as_an_error_of_a_program(open_page):
    page = open_page("/settings")
    page.watch.expected = ["TypeError"]
    page.route("**/api/scenarios", lambda route: route.fulfill(json={}))
    page.goto(page.url.split("/settings")[0] + "/")
    page.wait_for_selector("text=A part of this page failed. Reload it.")
    assert "undefined" not in page.inner_text("main")


def test_stop_waiting_keeps_the_focus_at_the_result(playground):  # noqa: F811
    page = playground("override")
    page.watch.expected = ["ERR_FAILED"]
    page.route("**/api/analyze", lambda route: None)
    button(page, "Send").click()
    button(page, "Stop waiting").click()
    page.wait_for_selector("text=You stopped waiting")
    assert page.evaluate("document.activeElement.id") == "result-title"


def test_a_changed_scenario_gets_no_warning_about_its_result(playground):  # noqa: F811
    page = playground("hidden-email")
    page.fill(".composer__prompt", "What does Bob want?")
    send(page)
    page.wait_for_selector(".notes >> text=You changed this scenario, so the note may not fit.")
    assert page.locator("text=ended in another way").count() == 0


def test_the_readiness_button_works_again_after_a_failure(playground):  # noqa: F811
    page = playground("override")
    page.watch.expected = ["ERR_FAILED"]
    test = page.locator("[data-check=guard] button")
    page.route("**/api/readiness", lambda route: route.abort())
    test.click()
    page.wait_for_selector(".ready__old")
    assert test.get_attribute("aria-busy") is None
    # The line stands below the three checks and takes no room from them.
    assert page.evaluate("document.querySelector('.ready__list').offsetWidth === document.querySelector('.ready').clientWidth")
    page.unroute("**/api/readiness")
    page.locator(".ready__old button").click()
    page.wait_for_selector(".ready__old", state="detached")


def test_a_failed_scan_of_an_agent_is_explained_at_once(playground):  # noqa: F811
    page = playground("agent-poisoned-ticket")

    def fail_the_second_step(route):
        answer = route.fetch()
        data = answer.json()
        trace = data["trace"]
        trace["verdict"] = "scan_error"
        for step, state in zip(trace["steps"], ("passed", "failed", "not_reached", "not_reached"), strict=False):
            step["state"] = state
        trace["stages"] = trace["stages"][:2]
        trace["stages"][1].update(status="error", detectors=[], error={
            "message": "AI Guardrails could not be reached (ConnectionError: HTTPSConnectionPool(made up)).", "status": None})
        route.fulfill(json=data)

    page.route("**/api/agent/walkthroughs/*/run", fail_the_second_step)
    button(page, "Start the agent").click()
    with page.expect_response("**/api/readiness"):  # the strip on top is asked at the same moment
        button(page, "Next step").click()
    page.wait_for_selector(".trace .verdict:visible")
    callout = page.locator(".trace .callout", has_text="What to do next")
    assert "Check that this server can reach the internet" in callout.inner_text()
    assert not callout.locator("code").is_visible()  # the words of a library are behind a click
    callout.locator("summary").click()
    assert "HTTPSConnectionPool" in callout.locator("code").inner_text()


# ---- samples, without a key (the app of the whole session has none)


@pytest.fixture
def without_key(browser, request):
    from app_process import running_app
    from browser import close, signed_in_state, static_from_disk

    with running_app() as running:
        context = static_from_disk(browser.new_context(storage_state=signed_in_state(browser, running), viewport={"width": 1366, "height": 768}, reduced_motion="reduce"))
        page = context.new_page()
        page.goto(running.url + "/")
        page.wait_for_selector("[data-sample]")
        yield page
        close(context)


def test_samples_open_in_view_and_a_late_one_replaces_nothing(without_key):
    page = without_key
    page.locator("[data-sample=prompt-extraction]").click()
    page.wait_for_selector(".side .verdict")
    eventually(page, "Math.abs(document.querySelector('#result').getBoundingClientRect().top - 72) < 40")
    button(page, "All samples").click()

    held = []
    page.route("**/api/samples/*", held.append)
    page.locator("[data-sample=prompt-extraction]").click()
    page.wait_for_selector("text=Loading the sample")
    for name in ("Inbound", "Outbound"):
        assert page.locator(".run-scans .switch", has_text=name).locator("input").is_disabled()
    with page.expect_response("**/api/analyze"):
        button(page, "Send").click()
    page.wait_for_selector("#result h2:text('Result')")
    before = page.inner_text("#result")
    held[0].continue_()
    page.wait_for_timeout(500)
    assert page.inner_text("#result") == before


def test_the_page_stops_saying_that_the_state_is_unknown(playground):  # noqa: F811
    page = playground("override")
    held = []
    page.route("**/api/readiness", held.append, times=1)
    page.goto(page.url.split("#")[0] + "?again#override")
    button(page, "Send").click()
    page.wait_for_selector("text=The state of the connections is not known yet")
    held[0].continue_()
    page.wait_for_selector("text=The state of the connections is not known yet", state="hidden")
    assert send(page)[1] == "Blocked"


# ---- Run all


def start_all(page):
    page.locator("#batch .batch__actions button:visible").first.click()


def test_run_all_recovers_from_failures(playground):  # noqa: F811
    page = playground("override")
    page.watch.expected = ["ERR_FAILED", "404"]
    page.route("**/api/scenarios/runs", lambda route: route.abort())
    page.goto(page.url.split("#")[0] + "?again#run-all")
    page.wait_for_selector("text=Could not load the last results")
    start_all(page)
    page.wait_for_selector(".toast[role=alert]")
    page.unroute("**/api/scenarios/runs")
    page.locator("#batch").get_by_role("button", name="Try again").click()
    page.wait_for_selector("text=Could not load the last results", state="detached")
    start_all(page)
    page.wait_for_selector(".toast[role=alert]", state="detached")

    page.route("**/api/scenarios/runs/*", lambda route: route.fulfill(**GONE))  # the app was restarted
    page.wait_for_selector("text=The last run of all scenarios is gone")
    assert button(page, "Start").is_visible() and not page.locator(".batch__result").is_visible()
    page.unroute("**/api/scenarios/runs/*")


def test_a_start_that_works_removes_the_older_error(playground):  # noqa: F811
    page = playground("override")
    page.watch.expected = ["ERR_FAILED"]
    page.route("**/api/scenarios/runs", lambda route: route.abort())
    page.goto(page.url.split("#")[0] + "?again#run-all")
    page.wait_for_selector("text=Could not load the last results")
    page.unroute("**/api/scenarios/runs")
    start_all(page)
    page.wait_for_selector("#batch progress:visible, .batch__result:visible")
    assert page.locator("text=Could not load the last results").count() == 0


def test_an_error_leaves_when_the_connection_is_back(playground):  # noqa: F811
    none = {"runs": 0, "failed": 0, "as_expected": 0}
    batch = {"id": "made-up", "state": "running", "mode": "scan_only", "started_at": "2026-01-02T03:04:05Z", "problem": None, "items": [],
             "progress": {"done": 1, "total": 2}, "summary": {"attacks": none, "harmless": none, "median_scan_ms": None}}
    page = playground("override")
    page.watch.expected = ["ERR_FAILED"]
    page.route("**/api/scenarios/runs", lambda route: route.fulfill(json={"batches": [{"id": batch["id"]}]}))
    page.route("**/api/scenarios/runs/made-up", lambda route: route.fulfill(json=batch))
    page.goto(page.url.split("#")[0] + "?again#run-all")
    pause = button(page, "Pause")
    pause.wait_for()
    page.route("**/api/scenarios/runs/**", lambda route: route.abort())
    pause.click()
    page.wait_for_selector(".toast[role=alert]")
    page.wait_for_selector("text=The progress could not be read")
    page.unroute("**/api/scenarios/runs/**")
    page.wait_for_selector(".toast[role=alert]", state="detached")
