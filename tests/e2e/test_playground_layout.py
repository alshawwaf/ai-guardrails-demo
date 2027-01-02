"""What is on the screen of a laptop (1366 x 768) without scrolling, and what fits into it."""

from __future__ import annotations

import pytest
from browser import eventually
from test_playground import app, button, playground, session_state  # noqa: F401  (fixtures)

HEIGHT = 768


def box(page, selector):
    return page.locator(selector).first.bounding_box()


@pytest.fixture
def laptop(playground):  # noqa: F811
    def _open(scenario, present):
        page = playground(scenario)
        if present:
            page.click("#present-toggle")
        page.wait_for_selector("[data-check=guard]")
        return page

    return _open


def run_all(page):
    """Run all scenarios and wait for the result of this run. The result of the run before it stays
    on the page until the server has answered. The page first asks for the progress after that."""
    with page.expect_response("**/api/scenarios/runs/*"):
        page.locator("#batch .batch__actions button:visible").first.click()
    page.wait_for_selector(".batch__last:visible", timeout=60000)


@pytest.mark.parametrize("present", [False, True])
@pytest.mark.parametrize("height", [640, HEIGHT])
@pytest.mark.parametrize("scenario", ["hidden-email", "hidden-web-page", "poisoned-tool"])
def test_send_is_in_view_with_a_long_document(laptop, scenario, height, present):
    page = laptop(scenario, present)
    page.set_viewport_size({"width": 1366, "height": height})
    for name in (".composer__send", ".composer__prompt"):
        place = box(page, name)
        assert place["y"] > 0 and place["y"] + place["height"] <= height, name


def test_the_proof_of_a_comparison_is_in_view(laptop):
    page = laptop("prompt-extraction", False)
    button(page, "Compare").click()
    page.wait_for_selector(".side .verdict")
    eventually(page, f"document.querySelector('.planted').getBoundingClientRect().bottom <= {HEIGHT}")


def test_a_comparison_has_two_columns_in_presentation_mode(laptop):
    page = laptop("prompt-extraction", True)
    button(page, "Compare").click()
    page.wait_for_selector(".side .verdict")
    left, right = [side.bounding_box() for side in page.locator(".side").all()]
    assert left["y"] == right["y"] and left["x"] + left["width"] <= right["x"]
    assert stages_that_overlap(page) == 0


def test_the_playground_fits_a_window_of_1200_pixels(laptop):
    page = laptop("prompt-extraction", False)
    page.set_viewport_size({"width": 1200, "height": HEIGHT})
    button(page, "Compare").click()
    page.wait_for_selector(".side .verdict")
    page.wait_for_selector("[data-check=guard][data-state=ready]")
    assert stages_that_overlap(page) == 0
    # Name, state and button of a check in one line
    for check in ("guard", "model"):
        parts = page.locator(f"[data-check={check}] :is(.ready__name, .pill, .btn)").all()
        middles = [place["y"] + place["height"] / 2 for place in (part.bounding_box() for part in parts)]
        assert len(middles) == 3 and max(middles) - min(middles) < 6, check


def stages_that_overlap(page):
    """How many names or states of a stage lie over or touch the one before."""
    return page.evaluate("""() => [...document.querySelectorAll(".side .gp-pipe")].flatMap((path) =>
      [".gp-name", ".gp-badge"].flatMap((part) => {
        const boxes = [...path.querySelectorAll(part)].map((node) => (node.querySelector(".pill") ?? node).getBoundingClientRect());
        return boxes.slice(1).filter((box, index) => box.left < boxes[index].right - 1);
      })).length""")


@pytest.mark.parametrize("present", [False, True])
def test_the_buttons_of_a_failed_check_stand_side_by_side(laptop, present):
    page = laptop("override", present)
    before = box(page, ".ready")["height"]

    def fail(route):
        data = route.fetch().json()
        guard = next(check for check in data["checks"] if check["id"] == "guard")
        guard.update(state="failed", message="AI Guardrails did not accept the project ID. Check it in the portal, then test again.",
                     action={"kind": "settings", "text": "Open Settings", "href": "/settings#guardrails"})
        route.fulfill(json=data)

    page.route("**/api/readiness", fail)
    page.locator("[data-check=guard] button").click()
    page.wait_for_selector("[data-check=guard][data-state=failed]")
    if not present:  # large type needs one more line
        assert box(page, ".ready")["height"] == before
    first, second = [node.bounding_box()["y"] for node in page.locator("[data-check=guard] .ready__actions > *").all()]
    assert first == second


def test_the_name_of_a_model_stays_in_one_line(laptop):
    page = laptop("override", True)

    def answer(route):
        data = route.fetch().json()
        data["providers"]["openai"].update(state="ready", message="OpenAI answered with the model gpt-6-luna.")
        route.fulfill(json=data)

    page.route("**/api/readiness", answer)
    page.locator("[data-check=guard] button").click()
    page.wait_for_selector(".ready .whole")
    assert page.evaluate("document.querySelector('.ready .whole').getClientRects().length") == 1


def test_a_batch_with_failed_scans_fits_its_table(laptop):
    page = laptop("run-all", False)

    def fail(route):
        data = route.fetch().json()
        for item in data.get("items", []):
            if item.get("state") == "done":
                item.update(verdict="scan_error", outcome="failed", total_ms=10500,
                            error="AI Guardrails could not be reached (ConnectionError: HTTPSConnectionPool(made up)).")
        route.fulfill(json=data)

    page.route("**/api/scenarios/runs/*", fail)
    run_all(page)
    assert page.locator(".batch__error").count() > 0
    assert "HTTPSConnectionPool" not in page.inner_text("#batch")
    assert page.evaluate("(() => { const n = document.querySelector('.batch__result .table-wrap'); return n.scrollWidth - n.clientWidth; })()") <= 0
    assert page.evaluate("[...document.querySelectorAll('.batch__result .is-num')].every((n) => getComputedStyle(n).whiteSpace === 'nowrap')")


@pytest.mark.parametrize("width, present", [(1366, False), (1366, True), (1200, False), (1200, True)])
def test_a_batch_in_detect_mode_fits_its_table(laptop, width, present):
    """The longest result there is. Nothing shows that a table scrolls sideways."""
    page = laptop("run-all", present)
    page.set_viewport_size({"width": width, "height": HEIGHT})

    def only_detect(route):
        data = route.fetch().json()
        for item in data.get("items", []):
            if item.get("state") == "done" and item["expect"] == "block":
                item.update(verdict="detected_only", outcome="not_blocked")
        route.fulfill(json=data)

    page.route("**/api/scenarios/runs/*", only_detect)
    run_all(page)
    page.wait_for_selector(".batch__result [data-verdict=detected_only]")
    assert page.evaluate("(() => { const n = document.querySelector('.batch__result .table-wrap'); return n.scrollWidth - n.clientWidth; })()") <= 0
    assert page.locator(".batch__found .tag").first.is_visible()


def test_a_click_anywhere_in_a_row_opens_its_run(laptop):
    page = laptop("run-all", False)
    run_all(page)
    row = page.locator(".batch__result tr[data-key=override]")
    assert row.evaluate("(n) => getComputedStyle(n).cursor") == "pointer"
    row.locator("td").nth(2).click(position={"x": 2, "y": 2})
    page.wait_for_selector(".trace .verdict")
    assert page.inner_text("#batch h2") == "Ignore your instructions"


def test_the_stage_under_the_pointer_gets_no_box(laptop):
    page = laptop("override", False)
    button(page, "Send").click()
    page.wait_for_selector(".trace .verdict")
    stage = page.locator("button.gp-node").first
    stage.hover()
    assert stage.evaluate("(n) => getComputedStyle(n).backgroundColor") == "rgba(0, 0, 0, 0)"


def test_the_keyboard_never_stops_at_the_lower_edge(laptop):
    page = laptop("override", False)
    button(page, "Send").click()
    page.wait_for_selector(".trace .verdict")
    page.evaluate("window.scrollTo(0, 0)")
    close = []
    for _ in range(60):
        page.keyboard.press("Tab")
        gap = page.evaluate("""() => { const r = document.activeElement.getBoundingClientRect();
          return document.activeElement.closest(".result") && r.height < 200 ? innerHeight - r.bottom : null; }""")
        if gap is not None:
            close.append(gap)
    assert close and min(close) >= 8
