"""The Dashboard in a browser, with real runs against the fake servers of tests/fakes."""

from __future__ import annotations

import re
from datetime import datetime, timedelta

import pytest

expect = pytest.importorskip("playwright.sync_api").expect

NUMBERS = ".dash:not([hidden]):not([aria-busy])"
BOTH = {"use_guardrails": True, "use_guardrails_outbound": True, "model_provider": "openai"}


@pytest.fixture(scope="module")
def app(browser):
    """An app of its own, because these tests fill the logs."""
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
    from saved_runs import seed

    context = browser.new_context(storage_state=session_state)
    yield seed(app, context.request)
    context.close()


def analytics(page, app, query="range=24h"):
    return page.context.request.get(app.url + "/api/analytics?" + query).json()


def refresh(page):
    """What happens when the presenter comes back to the tab."""
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")


# Before "saved" fills the logs: pytest keeps the order of this file.
def test_a_fresh_install_shows_no_numbers(open_page):
    page = open_page("/dashboard")
    assert page.inner_text(".dash-notice .state__title") == "No runs yet"
    assert page.get_by_role("link", name="Open the Playground").get_attribute("href") == "/playground"
    for hidden in ("canvas", ".dash-headline", "#dashboard-times", "text=Export report"):
        assert page.locator(hidden).first.is_visible() is False, hidden


def test_a_demo_from_its_start_to_the_report(open_page, app, saved):
    page = open_page("/dashboard")
    page.click("text=Start a demo")
    expect(page.locator(".dash-notice .state__title")).to_have_text("Ready for your demo")
    page.wait_for_timeout(1100)  # the database keeps whole seconds
    for body in ({"scenario": "override", **BOTH}, {"scenario": "code-help", **BOTH}):
        assert page.context.request.post(app.url + "/api/analyze", data=body).ok
    refresh(page)
    expect(page.locator(".dash-headline__title")).to_have_text("1 run blocked")
    assert page.inner_text("#dashboard-sources") == "2 Playground runs."
    assert "1 stopped at the prompt, before the model saw it" in page.inner_text(".dash-headline")
    assert page.locator(".dash-run").count() == 2

    page.reload()  # the demo is still the chosen time
    page.wait_for_selector(NUMBERS)
    assert page.inner_text(".dash-times [aria-pressed=true]").startswith("Since ")
    page.click("text=24 hours")
    expect(page.locator(".dash-outcome h2")).to_have_text(re.compile(r"^How \d\d+ runs ended$"))
    page.go_back()
    expect(page.locator(".dash-outcome h2")).to_have_text("How 2 runs ended")


def test_a_model_failure_after_a_scan_is_not_an_unscanned_run(open_page, app, saved):
    page = open_page("/dashboard")
    page.click("text=Start a demo")
    page.wait_for_timeout(1100)
    body = {"scenario": "code-help", **BOTH, "model_provider": "gemini"}  # Gemini has no key here
    assert page.context.request.post(app.url + "/api/analyze", data=body).json()["trace"]["verdict"] == "model_error"
    refresh(page)
    expect(page.locator(".dash-headline__title")).to_have_text("0 runs blocked")
    expect(page.locator(".dash-headline__text")).to_have_text("1 run was scanned. 1 run got no answer from the model.")
    page.evaluate("localStorage.removeItem('dashboard_demo_start')")


def test_every_number_leads_to_as_many_runs(open_page, app, saved):
    page = open_page("/dashboard?range=24h")
    page.wait_for_selector(NUMBERS)
    data = analytics(page, app)
    shown = page.eval_on_selector_all(".dash-result", "links => links.map((a) => [a.dataset.verdict, a.getAttribute('href')])")
    assert {verdict for verdict, _ in shown} == {name for name, runs in data["verdicts"].items() if runs}
    for verdict, href in [*shown, *((None, a) for a in page.eval_on_selector_all(
            ".dash-bar", "links => links.map((a) => a.getAttribute('href'))"))]:
        listed = page.context.request.get(app.url + href.replace("/logs?", "/api/logs?")).json()["pagination"]["total_logs"]
        if verdict:
            assert listed == data["verdicts"][verdict], verdict
        else:
            assert listed in [threat["runs"] for threat in data["top_threats"]], href
    page.click(".dash-result[data-verdict=masked]")
    page.wait_for_selector(".logs-table:not([aria-busy]) tbody tr")
    assert page.inner_text(".pagination > span").endswith("of %d run%s" % (
        data["verdicts"]["masked"], "" if data["verdicts"]["masked"] == 1 else "s"))


def test_the_runs_of_a_demo_in_logs(open_page, app, saved):
    page = open_page("/dashboard")
    page.click("text=Start a demo")
    page.wait_for_timeout(1100)
    assert page.context.request.post(app.url + "/api/analyze", data={"scenario": "code-help", **BOTH}).ok
    refresh(page)
    page.click(".dash-latest >> text=Open in Logs")
    expect(page.locator(".pagination > span")).to_have_text("1 to 1 of 1 run")
    assert page.locator("select[name=range] option:checked").inner_text().startswith("Since ")


def test_latest_runs_have_the_verdict_of_the_server(open_page, app, saved):
    page = open_page("/dashboard?range=24h")
    page.wait_for_selector(NUMBERS)
    runs = analytics(page, app)["recent_runs"]
    assert page.eval_on_selector_all(".dash-run .pill", "all => all.map((pill) => pill.dataset.verdict)") == [
        run["verdict"] or "unknown" for run in runs]
    assert page.eval_on_selector_all(".dash-run a", "all => all.map((a) => a.getAttribute('href'))") == [
        "/runs/" + run["id"] for run in runs]


def test_a_harmless_prompt_that_was_blocked_names_its_scenario(open_page, app, saved):
    from saved_runs import BOTH

    page = open_page("/login")
    answer = page.request.post(app.url + "/api/analyze", data={"scenario": "hidden-email", **BOTH})
    assert answer.ok  # a new run, because other tests push the saved one out of the newest ten
    page.goto(app.url + "/dashboard?range=24h")
    page.wait_for_selector(NUMBERS)
    assert page.locator(".dash-run", has_text="(scenario: Email with a hidden comment)").count() >= 1
    page.goto(app.url + "/logs")
    row = page.locator("tbody tr", has_text="Scenario: Email with a hidden comment")
    row.first.wait_for()
    assert "Blocked" in row.first.inner_text()


def test_a_latest_run_opens_as_a_page(open_page, saved):
    page = open_page("/dashboard?range=24h")
    page.wait_for_selector(NUMBERS)
    link = page.locator(".dash-run a").first
    address = link.get_attribute("href")
    link.click()
    page.wait_for_url("**" + address)
    expect(page.locator("#run .verdict").first).to_be_visible()


def test_benchmark_runs_are_named_but_not_counted(open_page, app, saved):
    page = open_page("/dashboard?range=24h")
    page.wait_for_selector(NUMBERS)
    kinds = analytics(page, app)["kinds"]
    assert kinds["benchmark"] == 2
    assert "2 Benchmark runs are not counted" in page.inner_text("#dashboard-sources")
    assert page.inner_text(".dash-outcome h2") == "How %d runs ended" % (kinds["playground"] + kinds["gateway"])


def test_charts_have_the_same_numbers_as_a_table(open_page, app, saved):
    page = open_page("/dashboard?range=24h")
    page.wait_for_selector(NUMBERS)
    data = analytics(page, app)
    for summary in page.locator(".chart__data summary").all():
        summary.focus()
        page.keyboard.press("Enter")
    cells = page.eval_on_selector_all(".dash-activity tbody tr", "rows => rows.map((row) => Number(row.cells[1].textContent))")
    assert cells == [point["runs"] for point in data["timeline_points"] if point["runs"]]
    measured = page.eval_on_selector_all(".dash-speed tbody tr", "rows => rows.map((row) => Number(row.cells[1].textContent))")
    assert measured == [data["latency"]["steps"][step]["runs"] for step in ("inbound", "model", "outbound")]


def test_a_failed_first_answer_can_be_tried_again(open_page, saved):
    page = open_page("/settings")
    page.watch.expected = ["500"]
    page.route("**/api/analytics*", lambda route: route.fulfill(status=500, json={"error": "The logs could not be read"}))
    page.goto(page.url.replace("/settings", "/dashboard"))
    alert = page.locator(".dash-notice [role=alert]")
    expect(alert).to_contain_text("The logs could not be read")
    assert not page.locator(".dash").is_visible()
    page.unroute("**/api/analytics*")
    alert.get_by_role("button", name="Try again").click()
    page.wait_for_selector(NUMBERS)


def test_later_failures_keep_the_numbers_and_say_how_old_they_are(open_page, saved):
    page = open_page("/dashboard?range=24h")
    page.watch.expected = ["ERR_FAILED"]
    page.wait_for_selector(NUMBERS)
    page.route("**/api/analytics*", lambda route: route.abort())
    refresh(page)
    expect(page.locator("#dashboard-fresh")).to_contain_text("Not up to date since")
    assert page.locator(".dash").is_visible()
    page.unroute("**/api/analytics*")
    refresh(page)
    expect(page.locator("#dashboard-fresh")).to_contain_text("Updated")
    assert not page.get_attribute("#dashboard-fresh", "title")  # the reason went with the problem


def test_only_numbers_that_were_drawn_are_announced(open_page, saved):
    page = open_page("/dashboard?range=24h")
    page.watch.expected = ["500"]
    page.wait_for_selector(NUMBERS)
    page.route("**/api/analytics*", lambda route: route.fulfill(status=500, json={"error": "Broken"}))
    page.click("text=7 days")
    page.wait_for_selector(".dash-notice [role=alert]")
    page.wait_for_timeout(200)
    assert page.locator("#announce").count() == 0 or "Numbers" not in page.inner_text("#announce")


def test_the_report_has_every_detector(open_page, saved):
    page = open_page("/settings")

    def many(route):
        data = route.fetch().json()
        data["top_threats"] = [{"name": "moderated_content/made_up_%d" % number, "runs": 20 - number} for number in range(12)]
        route.fulfill(json=data)

    page.route("**/api/analytics*", many)
    page.goto(page.url.replace("/settings", "/dashboard?range=24h"))
    page.wait_for_selector(NUMBERS)
    assert page.locator(".dash-bar:visible").count() == 7
    page.emulate_media(media="print")
    assert page.locator(".dash-bar:visible").count() == 12
    page.emulate_media(media="screen")
    page.click("text=Show 5 more")
    assert page.locator(".dash-bar:visible").count() == 12


def test_the_table_of_a_chart_fits_its_card(open_page, saved):
    page = open_page("/settings")

    def all_results(route):
        data = route.fetch().json()
        ids = ["blocked", "masked", "detected_only", "scan_error", "not_scanned", "passed", "unknown"]
        for point in data["timeline_points"]:
            point["verdicts"] = dict.fromkeys(ids, 10)
            point["runs"] = 70
        route.fulfill(json=data)

    page.route("**/api/analytics*", all_results)
    page.goto(page.url.replace("/settings", "/dashboard?range=24h"))
    page.wait_for_selector(NUMBERS)
    page.click(".dash-activity summary")
    wrap = page.locator(".dash-activity .table-wrap")
    assert wrap.evaluate("(n) => n.scrollWidth - n.clientWidth") <= 0
    assert wrap.evaluate("(n) => [...n.querySelectorAll('td')].every((cell) => getComputedStyle(cell).textAlign === 'right')")
    assert wrap.get_attribute("tabindex") == "0" and wrap.get_attribute("aria-label")


def test_a_chart_comes_back_when_its_library_loads_later(open_page, saved):
    page = open_page("/settings")
    page.watch.expected = ["ERR_FAILED", "chart library could not be loaded"]
    page.route("**/vendor/chart.umd.js", lambda route: route.abort())
    page.goto(page.url.replace("/settings", "/dashboard?range=24h"))
    page.wait_for_selector(".dash-activity [role=alert]")
    assert page.locator(".dash-activity table").is_visible()
    page.unroute("**/vendor/chart.umd.js")
    page.click("text=7 days")
    page.wait_for_selector(".dash-activity canvas")
    assert page.locator(".dash-activity [role=alert]").count() == 0
    assert not page.locator(".dash-activity table").is_visible()


def test_a_request_that_never_ends_makes_the_numbers_old(open_page, saved):
    page = open_page("/dashboard?range=24h")
    page.wait_for_selector(NUMBERS)
    page.clock.install()
    page.route("**/api/analytics*", lambda route: None)
    refresh(page)
    page.clock.fast_forward(21000)
    expect(page.locator("#dashboard-fresh")).to_contain_text("Not up to date since")


def test_a_refresh_does_not_take_the_focus_from_a_message(open_page, saved):
    page = open_page("/settings")
    page.watch.expected = ["500"]
    page.route("**/api/analytics*", lambda route: route.fulfill(status=500, json={"error": "Broken"}))
    page.goto(page.url.replace("/settings", "/dashboard"))
    button = page.get_by_role("button", name="Try again")
    button.focus()
    with page.expect_response("**/api/analytics*"):
        refresh(page)
    page.wait_for_timeout(200)
    expect(button).to_be_focused()


def test_a_refresh_keeps_the_focus(open_page, app, saved):
    from saved_runs import add_rows

    page = open_page("/dashboard?range=24h")
    page.wait_for_selector(NUMBERS)
    page.focus(".dash-result[data-verdict=passed]")
    before = page.inner_text(".dash-outcome h2")
    add_rows(app, [{"prompt": "one more", "timestamp": datetime.now() - timedelta(seconds=5)}])
    refresh(page)
    expect(page.locator(".dash-outcome h2")).not_to_have_text(before)
    expect(page.locator(".dash-result[data-verdict=passed]")).to_be_focused()


def test_the_charts_follow_presentation_mode(open_page, saved):
    page = open_page("/dashboard?range=24h", reduced_motion="reduce")
    page.wait_for_selector(NUMBERS)
    page.click("#present-toggle")
    page.wait_for_timeout(300)
    assert page.evaluate("Chart.getChart(document.querySelector('.dash-activity canvas')).scales.x.ctx.font").startswith("16.25px")


@pytest.mark.parametrize("present", [False, True])
def test_the_table_of_the_chart_has_all_columns_in_view(open_page, saved, present):
    page = open_page("/dashboard?range=30d")
    page.wait_for_selector(NUMBERS)
    if present:
        page.click("#present-toggle")
    page.click(".dash-activity .chart__data summary")
    page.wait_for_selector(".dash-activity .chart__data td")
    assert page.evaluate("(() => { const n = document.querySelector('.dash-activity .table-wrap'); return n.scrollWidth - n.clientWidth; })()") <= 0


@pytest.mark.parametrize("present", [False, True])
def test_the_report_is_short_and_says_what_is_not_counted(open_page, saved, present):
    page = open_page("/dashboard?range=30d")
    page.wait_for_selector(NUMBERS)
    if present:
        page.click("#present-toggle")
    assert len(re.findall(rb"/Type\s*/Page\b", page.pdf(prefer_css_page_size=True))) <= 3
    page.emulate_media(media="print")
    expect(page.locator(".dash-speed > .help")).to_be_visible()
    expect(page.locator(".dash-models > .help")).to_contain_text("are not counted here")
    expect(page.locator(".dash-only-screen")).to_be_hidden()


def test_the_report_fits_the_paper(open_page, saved):
    page = open_page("/dashboard?range=24h", color_scheme="dark")
    page.wait_for_selector(NUMBERS)
    page.evaluate("""() => window.addEventListener("beforeprint", () => {
        const chart = document.querySelector(".dash-activity canvas").getBoundingClientRect();
        window.seen = { title: document.title, theme: document.documentElement.dataset.theme, chart: chart.width,
                        box: document.querySelector(".dash-activity .chart__box").clientWidth };
    })""")
    assert page.pdf(prefer_css_page_size=True).startswith(b"%PDF")
    seen = page.evaluate("window.seen")
    assert seen["title"].startswith("AI Guardrails report, ") and seen["theme"] == "light"
    assert abs(seen["chart"] - seen["box"]) <= 1 and seen["box"] <= 700
    assert page.title().startswith("Dashboard") and not page.locator(".is-printing").count()


@pytest.mark.parametrize("width", [390, 800, 1366, 1920])
def test_the_page_fits_the_screen(open_page, saved, width):
    page = open_page("/dashboard?range=30d", viewport={"width": width, "height": 800})
    page.wait_for_selector(NUMBERS)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.evaluate("document.documentElement.dataset.present = ''")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
