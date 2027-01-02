"""The playground without a key, and with a key and a project that do not work."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fakes"))


def test_samples_without_a_key(open_page):
    """The app of the other tests has no key."""
    page = open_page("/#credit-card")
    page.wait_for_selector("text=There is no key for AI Guardrails yet")
    assert page.locator(".run-scans input:enabled").count() == 0
    page.click("[data-sample=prompt-extraction]")
    page.wait_for_selector(".trace .verdict")
    assert page.url.endswith("#prompt-extraction")  # the notes and the prompt belong to the sample
    assert page.locator(".side .verdict__word").all_inner_texts() == ["Not scanned", "Blocked"]
    assert "Sample: not a live scan" in page.inner_text(".trace")
    page.get_by_role("button", name="All samples").click()
    page.wait_for_selector("[data-sample]")


def show_a_sample(page):
    """After a scan that failed, and for the next scenario, there is still something to show."""
    page.get_by_role("button", name="Show samples").click()
    page.wait_for_selector("text=so a live scan will fail")
    page.click("[data-sample=prompt-extraction]")
    page.wait_for_selector(".side .verdict")
    assert "Sample: not a live scan" in page.inner_text(".trace")
    page.get_by_role("button", name="All samples").click()
    page.click("[data-scenario=override]")
    page.wait_for_selector("text=so a live scan will fail")
    assert page.locator("[data-sample]:visible").count() >= 5
    assert page.get_by_role("button", name="Send", exact=True).is_enabled()


@pytest.mark.parametrize(
    "extra, scans, verdict, link, check",
    [
        ({"DEMO_PROJECT_ID": "project-unknown"}, True, "Scan failed", "/settings#guardrails", "guard"),
        ({"OPENAI_API_KEY": "wrong-key"}, False, "Model error", "/settings#openai", "model"),
    ],
    ids=["project", "model key"],
)
def test_a_failed_run_says_what_to_do(browser, extra, scans, verdict, link, check):
    from app_process import running_app
    from browser import close, signed_in_state, static_from_disk
    from demo_servers import FakeServers

    with FakeServers() as fakes, running_app(environment={**fakes.environment, "DEFAULT_LLM_PROVIDER": "openai", **extra}) as app:
        context = static_from_disk(browser.new_context(storage_state=signed_in_state(browser, app), viewport={"width": 1366, "height": 768}))
        page = context.new_page()
        page.goto(app.url + "/#override")
        page.wait_for_load_state("networkidle")
        if not scans:
            for name in ("Inbound", "Outbound"):
                page.locator(".run-scans .switch", has_text=name).click()
        page.get_by_role("button", name="Send", exact=True).click()
        page.wait_for_selector(".trace .verdict")
        assert page.inner_text(".trace .verdict__word") == verdict
        assert page.locator('.trace a[href="%s"]' % link).count() == 1
        if verdict == "Model error":  # only what was sent is known, not what the model read
            assert "Not known." in page.inner_text(".flow__step[data-step=model]")
        if verdict == "Scan failed":
            show_a_sample(page)
        failed = page.wait_for_selector("[data-check=%s][data-state=failed]" % check)
        # The reason used to be squeezed into a column of single letters.
        assert failed.bounding_box()["height"] < 200
        close(context)


@pytest.mark.parametrize(
    "project, words, filter_name",
    [("project-detect", "21 attacks were found but not stopped", "Found, not stopped"),
     ("project-down", "gave no result", "No result")],
)
def test_run_all_when_the_project_does_not_stop_attacks(browser, project, words, filter_name):
    from app_process import running_app
    from browser import close, signed_in_state, static_from_disk
    from demo_servers import FakeServers

    with FakeServers() as fakes, running_app(environment={**fakes.environment, "DEMO_PROJECT_ID": project}) as app:
        context = static_from_disk(browser.new_context(storage_state=signed_in_state(browser, app), viewport={"width": 1366, "height": 768}, reduced_motion="reduce"))
        page = context.new_page()
        page.goto(app.url + "/#run-all")
        page.get_by_role("button", name="Start", exact=True).click()
        page.wait_for_selector("text=Run again", timeout=60000)
        assert words in page.inner_text(".batch__headline")
        chosen = page.locator(".chip", has_text=filter_name)
        count = int(chosen.locator("b").inner_text())
        chosen.click()
        assert page.locator("#batch tbody tr").count() == count
        assert page.locator("text=Run all stopped early").count() == (project == "project-down")
        if project == "project-down":  # HTTP 503: the key and the project are fine
            assert "Wait a minute, then try again" in page.inner_text("#batch [role=alert]")
            assert page.locator("#batch [role=alert] a").count() == 0

        page.goto(app.url + "/?again#prompt-extraction")
        page.wait_for_selector(".composer [role=switch]:enabled")  # before that nothing is sent
        page.get_by_role("button", name="Compare", exact=True).click()
        page.wait_for_selector(".difference")
        sentence = "nothing was stopped" if project == "project-detect" else "no comparison yet"
        assert sentence in page.inner_text(".difference__text")
        page.wait_for_selector("text=This run ended in another way than the note expects.")
        close(context)


def test_nothing_is_sent_unscanned_while_the_connections_are_not_known(open_page):
    page = open_page("/settings")
    page.watch.expected = ["503"]
    page.route("**/api/readiness", lambda route: route.fulfill(status=503, json={"error": "Busy."}))
    sent = []
    page.on("request", lambda request: sent.append(request.url) if request.url.endswith("/api/analyze") else None)
    page.goto(page.url.split("/settings")[0] + "/#override")
    page.wait_for_selector("text=The state of the connections could not be read.")
    assert page.locator("text=needs a key").count() == 0  # nobody knows that
    page.get_by_role("button", name="Send", exact=True).click()
    page.wait_for_selector("text=The state of the connections is not known yet.")
    assert sent == []
    page.unroute("**/api/readiness")
    # The list of models has a button with this name too, once its server has refused.
    page.locator("#readiness").get_by_role("button", name="Try again").click()
    page.wait_for_selector("[data-check=guard]")


def test_the_new_views_without_a_key(open_page):
    page = open_page("/#run-all")
    page.wait_for_selector("#batch >> text=There is no key for AI Guardrails yet")
    assert page.get_by_role("button", name="Start", exact=True).is_disabled()
    page.click("[data-scenario=agent-poisoned-ticket]")
    assert page.get_by_role("button", name="Every step").is_disabled()
    page.get_by_role("button", name="Start the agent").click()
    page.get_by_role("button", name="Show all steps").click()
    assert page.inner_text("#agent .verdict__word") == "Not scanned"
    page.click("[data-scenario=override]")
    page.get_by_role("button", name="Compare", exact=True).click()
    page.wait_for_selector("text=A comparison needs a key for AI Guardrails.")


def test_a_first_visit_shows_where_to_start(open_page):
    page = open_page("/")
    page.wait_for_selector("text=Start here")
    assert page.locator(".first-step h3").all_inner_texts() == ["Add a key for AI Guardrails", "Add a model", "Test, then send"]
    assert page.locator("main a[href='/settings#guardrails']:visible").count() >= 1
    assert page.locator("[data-sample]:visible").count() >= 5
    start, composer = page.locator("text=Start here"), page.get_by_label("Prompt", exact=True)
    assert start.bounding_box()["y"] < composer.bounding_box()["y"]
    page.click("[data-scenario=override]")
    page.wait_for_selector("text=Start here", state="detached")
    assert composer.input_value() != ""
