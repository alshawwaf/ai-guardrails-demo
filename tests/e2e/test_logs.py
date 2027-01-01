"""The Logs page in a browser, with real runs against the fake servers of tests/fakes."""

from __future__ import annotations

import csv
import json
import re
from datetime import datetime

import pytest

expect = pytest.importorskip("playwright.sync_api").expect

ROWS = ".logs-table tbody tr"


@pytest.fixture(scope="module")
def app(browser):
    """An app of its own, because these tests fill and empty the logs."""
    from app_process import running_app
    from saved_runs import environment

    servers, settings = environment()
    with servers, running_app(environment=settings) as running:
        yield running


@pytest.fixture(scope="module")
def session_state(browser, app):
    from browser import signed_in_state

    return signed_in_state(browser, app)


@pytest.fixture(scope="module")
def saved(browser, app, session_state):
    """How many runs there are. Tests that delete some do it in rows of their own."""
    from saved_runs import seed

    context = browser.new_context(storage_state=session_state)
    yield seed(app, context.request)
    context.close()


@pytest.fixture
def own_rows(app, saved):
    """Three runs that only this test uses."""
    from saved_runs import add_rows

    name = "own-%s" % datetime.now().strftime("%H%M%S%f")
    add_rows(app, [{"prompt": "%s number %d" % (name, n), "verdict": "passed"} for n in range(3)])
    return name


def prompts(page):
    page.wait_for_selector(".logs-table:not([aria-busy])")
    return page.locator(ROWS + " .logs-prompt").all_inner_texts()


def has_rows(page, number):
    expect(page.locator(ROWS)).to_have_count(number)


def count_text(page):
    return page.inner_text(".pagination > span")


# Before "saved" fills the logs: pytest keeps the order of this file.
def test_without_runs_the_page_leads_to_the_playground(open_page):
    page = open_page("/logs")
    assert page.inner_text(".state__title") == "No runs yet"
    assert page.get_by_role("link", name="Open the Playground").get_attribute("href") == "/playground"
    assert not page.locator("#logs-actions").is_visible() and not page.locator(".logs-filters").is_visible()


def test_every_run_has_the_verdict_of_the_server(open_page, app, saved):
    page = open_page("/logs?per_page=100")
    assert count_text(page) == "1 to %d of %d runs" % (saved, saved)
    runs = page.context.request.get(app.url + "/api/logs?per_page=100").json()["logs"]
    shown = page.eval_on_selector_all(ROWS + " .pill", "pills => pills.map((pill) => pill.dataset.verdict)")
    assert shown == [run["verdict"] or "unknown" for run in runs]
    assert {"blocked", "masked", "detected_only", "passed", "not_scanned", "scan_error", "model_error",
            "unknown"} == set(shown)
    link = page.locator(ROWS + " .logs-prompt").first
    assert link.get_attribute("href") == "/runs/" + runs[0]["id"]


def test_every_kind_of_run_opens_from_logs_as_a_page(open_page, app, saved):
    page = open_page("/logs?per_page=100")
    runs = page.context.request.get(app.url + "/api/logs?per_page=100").json()["logs"]
    one_of_each = {(run["kind"], run["verdict"]): run for run in runs}
    assert {kind for kind, _ in one_of_each} == {"playground", "gateway", "benchmark"}
    for run in one_of_each.values():
        page.goto(app.url + "/logs?per_page=100")
        prompts(page)
        link = page.locator("a.logs-prompt[href='/runs/%s']" % run["id"])
        verdict = page.locator(ROWS, has=link).locator(".pill").first.inner_text()
        link.click()
        page.wait_for_url("**/runs/" + run["id"])
        expect(page.locator("#run .verdict__word").first).to_have_text(verdict)


def test_filters_are_in_the_address_and_survive_a_reload(open_page, saved):
    page = open_page("/logs")
    page.click("[data-result=blocked]")
    page.click("[data-result=masked]")
    page.select_option("select[name=kind]", label="Playground")
    page.fill("input[type=search]", "card")
    page.wait_for_url("**/logs?q=card&verdict=blocked,masked&kind=playground")
    has_rows(page, 1)
    assert "Charge card" in prompts(page)[0]
    page.reload()
    page.wait_for_selector(ROWS)
    assert len(prompts(page)) == 1
    assert page.input_value("input[type=search]") == "card"
    assert page.get_attribute("[data-result=masked]", "aria-pressed") == "true"
    page.click("text=Clear filters")
    page.wait_for_url(re.compile(r"/logs$"))
    has_rows(page, 20)
    page.go_back()
    has_rows(page, 1)


def test_an_answer_does_not_take_away_what_is_being_typed(open_page, saved):
    page = open_page("/logs")
    page.route("**/api/logs?*", lambda route: (page.wait_for_timeout(200), route.continue_()))
    page.click("[data-result=blocked]")
    page.locator("input[type=search]").press_sequentially("card 4", delay=60)
    page.wait_for_url("**q=card+4&verdict=blocked")
    assert page.input_value("input[type=search]") == "card 4"
    page.unroute_all(behavior="ignoreErrors")


def test_an_ended_session_goes_to_the_sign_in_page(open_page, saved):
    page = open_page("/logs")
    page.watch.expected = ["401"]
    page.context.clear_cookies()
    page.click("[data-result=blocked]")
    page.wait_for_url("**/login?ended=1&next=*")
    assert "You were signed out" in page.inner_text(".login")


def test_no_match_says_so_and_offers_a_way_out(open_page, saved):
    page = open_page("/logs?q=nothing+has+this+text")
    assert page.inner_text(".state__title") == "No runs match these filters"
    page.locator(".state").get_by_role("button", name="Clear filters").click()
    page.wait_for_selector(ROWS)


def test_sorting_and_paging_are_done_by_the_server(open_page, app, saved):
    page = open_page("/logs")
    page.click("text=Time taken")
    page.wait_for_selector("th[aria-sort=descending]:has-text('Time taken')")
    slowest = page.context.request.get(app.url + "/api/logs?sort=-duration&per_page=1").json()["logs"][0]
    assert prompts(page)[0] == slowest["prompt"]
    page.click("[aria-label='Page 2']")
    page.wait_for_url("**sort=-duration&page=2")
    expect(page.locator(".pagination > span")).to_contain_text("21 to 40")


def test_days_filter_by_the_time_of_this_browser(open_page, app, saved):
    page = open_page("/logs", timezone_id="Pacific/Auckland")
    with page.expect_request(re.compile("start_date=")) as sent:
        page.select_option("select[name=range]", label="Choose days")
    assert re.search(r"start_date=\d{4}-\d\d-\d\dT1[012]%3A00", sent.value.url)
    assert re.search(r"start_date=\d{4}-\d\d-\d\d&", page.url)
    assert page.locator("input[type=date]").count() == 2


@pytest.mark.parametrize("text, verdict, expected", [
    ("Charge card", "Masked", ["[CREDIT CARD]", "In the prompt", "PII: credit card", "Inbound scan"]),
    ("parental leave", "Blocked", ["Nothing. The model wrote a reply", "In the reply"]),
    ("Read ticket", "Blocked", ["Stopped at step 3 of 4", "A support ticket takes over an agent"]),
    ("capital of Canada", "Not scanned", ["This is an answer of the demo model."]),
])
def test_quick_view_says_what_happened(open_page, saved, text, verdict, expected):
    page = open_page("/logs")
    page.locator(ROWS, has_text=text).locator("[data-action=panel]").click()
    page.wait_for_selector(".run-panel .verdict")
    assert page.inner_text(".run-panel .verdict__word") == verdict
    body = page.inner_text(".run-panel__body")
    for part in expected:
        assert part in body, part
    assert "maria.lopez" not in body  # a reply that was stopped is not on this panel
    assert page.get_by_role("link", name="Open the full run").get_attribute("href").startswith("/runs/")


def test_quick_view_with_the_keyboard(open_page, saved):
    page = open_page("/logs")
    page.locator(ROWS).nth(1).locator("[data-action=panel]").focus()
    page.keyboard.press("Enter")
    page.wait_for_selector(".run-panel .verdict")
    key = page.get_attribute(ROWS + "[aria-selected]", "data-key")
    page.get_by_role("button", name="Next run").press("Enter")
    expect(page.locator(ROWS + "[aria-selected]")).not_to_have_attribute("data-key", key)
    now = page.get_attribute(ROWS + "[aria-selected]", "data-key")
    page.keyboard.press("Escape")
    assert not page.locator(".run-panel").is_visible()
    expect(page.locator("tr[data-key='%s'] [data-action=panel]" % now)).to_be_focused()
    assert page.locator(ROWS + "[aria-selected]").count() == 0


def test_new_runs_wait_until_they_are_wanted(open_page, app, saved):
    from saved_runs import add_rows

    page = open_page("/logs")
    before, top = prompts(page), page.locator(ROWS).nth(3).bounding_box()
    add_rows(app, [{"prompt": "came in meanwhile"}])
    page.wait_for_selector(".logs-new")
    assert page.inner_text(".logs-new") == "1 new run"
    assert prompts(page) == before and page.locator(ROWS).nth(3).bounding_box() == top
    page.click(".logs-new")
    page.wait_for_selector("tr.is-new")
    assert prompts(page)[0] == "came in meanwhile" and page.locator("tr.is-new").count() == 1
    assert page.locator(".logs-new").count() == 0


def test_delete_one_run(open_page, own_rows):
    page = open_page("/logs?q=" + own_rows)
    page.locator("[data-action=trash]").first.click()
    dialog = page.get_by_role("dialog", name="Delete this run?")
    assert own_rows in dialog.inner_text()
    dialog.get_by_role("button", name="Cancel").click()
    assert len(prompts(page)) == 3
    page.locator("[data-action=trash]").first.click()
    dialog.get_by_role("button", name="Delete 1 run").click()
    has_rows(page, 2)
    assert page.evaluate("document.activeElement.closest('tr') !== null")


def test_delete_what_the_filters_show(open_page, app, own_rows):
    page = open_page("/logs")
    total = page.context.request.get(app.url + "/api/logs").json()["pagination"]["total_logs"]
    page.goto(app.url + "/logs?q=" + own_rows)
    page.get_by_role("button", name="Delete these 3").click()
    dialog = page.get_by_role("dialog", name="Delete 3 of %d runs?" % total)
    text = dialog.inner_text()
    assert own_rows in text and "3 from the Playground. The other %d stay." % (total - 3) in text
    dialog.get_by_role("button", name="Delete 3 runs").click()
    page.wait_for_selector("text=3 runs deleted.")
    page.wait_for_selector("text=No runs match these filters")
    assert page.context.request.get(app.url + "/api/logs").json()["pagination"]["total_logs"] == total - 3


def test_nothing_is_deleted_when_the_number_has_changed(open_page, app, own_rows):
    from saved_runs import add_rows

    page = open_page("/logs?q=" + own_rows)
    page.watch.expected = ["409"]
    page.get_by_role("button", name="Delete these 3").click()
    button = page.get_by_role("button", name="Delete 3 runs")
    button.wait_for()
    add_rows(app, [{"prompt": own_rows + " a late one"}])
    button.click()
    page.wait_for_selector("text=Nothing was deleted")
    has_rows(page, 4)


def test_the_export_holds_what_the_filters_show(open_page, saved):
    page = open_page("/logs?verdict=masked&q=card")
    page.get_by_role("button", name="Export").click()
    with page.expect_download() as download:
        page.click("text=CSV, for a spreadsheet")
    with open(download.value.path(), encoding="utf-8", newline="") as file:
        rows = list(csv.reader(file))
    assert download.value.suggested_filename.endswith(".csv") and len(rows) == 2
    page.get_by_role("button", name="Export").click()
    with page.expect_download() as download:
        page.click("text=JSON, with every field")
    with open(download.value.path(), encoding="utf-8") as file:
        assert [run["verdict"] for run in json.load(file)] == ["masked"]


def test_a_failed_export_says_so(open_page, saved):
    page = open_page("/logs")
    page.watch.expected = ["429"]
    page.route("**/api/logs/export/**", lambda route: route.fulfill(status=429, json={"error": "Too many exports"}))
    page.get_by_role("button", name="Export").click()
    page.click("text=CSV, for a spreadsheet")
    page.wait_for_selector(".toast[role=alert] >> text=Too many exports")


def test_a_failure_is_not_an_empty_list(open_page, saved):
    page = open_page("/settings")
    page.watch.expected = ["500"]
    answer = {"status": 500, "json": {"error": "The logs could not be read from the database"}}
    page.route(re.compile(r"/api/logs\?"), lambda route: route.fulfill(**answer))
    page.goto(page.url.replace("/settings", "/logs"))
    page.wait_for_selector("text=The logs could not be read from the database")
    assert page.locator("text=No runs yet").count() == 0
    assert page.get_by_role("button", name="Delete all").is_disabled()
    page.unroute(re.compile(r"/api/logs\?"))
    page.get_by_role("button", name="Try again").click()
    page.wait_for_selector(ROWS)


def test_losing_the_app_keeps_the_rows_and_says_since_when(open_page, saved):
    page = open_page("/logs")
    page.watch.expected = ["ERR_FAILED"]
    before = prompts(page)
    page.route("**/api/logs?*", lambda route: route.abort())
    page.wait_for_selector("text=Not up to date since")
    assert prompts(page) == before
    page.unroute("**/api/logs?*")
    page.wait_for_selector("text=Not up to date since", state="detached")


def test_a_request_that_never_ends_makes_the_list_old(open_page, saved):
    page = open_page("/logs")
    page.clock.install()
    page.route("**/api/logs?*", lambda route: None)
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    page.clock.fast_forward(21000)
    page.wait_for_selector("text=Not up to date since")


@pytest.mark.parametrize("width", [390, 800, 1366, 1920])
def test_the_page_fits_with_runs(open_page, saved, width):
    page = open_page("/logs?verdict=blocked", viewport={"width": width, "height": 844})
    for present in (False, True):
        if present and not page.locator("#present-toggle").is_visible():
            continue
        if present:
            page.click("#present-toggle")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        if not (width == 800 and present):  # a projector is wider than that
            assert page.evaluate("(({scrollWidth, clientWidth}) => scrollWidth <= clientWidth)(document.querySelector('.logs-table'))"), present
    page.locator("[data-action=panel]").first.click()
    page.wait_for_selector(".run-panel .verdict")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
