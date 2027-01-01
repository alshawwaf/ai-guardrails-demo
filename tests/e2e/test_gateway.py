"""Gateway Mode in a browser against fake servers: the main flow, one failure on every step, and
what the pages do when the connection to the console is lost."""

from __future__ import annotations

import re

import gateway_lab
import pytest
from browser import signed_in_state

LOST = ["ERR_FAILED", "Failed to load resource"]
RESULT = "[data-gw=inst-result]"
STEPS = {"preflight": "Connect first", "configure": "Connect first", "install": "Connect first",
         "demo": "Not connected to a management server", "diagnostics": "No errors in this session"}


@pytest.fixture(scope="module")
def lab(browser):  # needs the browser first: without one the app is not started
    with gateway_lab.running_lab() as running:
        running.reset()
        yield running


@pytest.fixture(scope="module")
def app(lab):
    return lab.app


@pytest.fixture(scope="module")
def session_state(browser, app):
    return signed_in_state(browser, app)


@pytest.fixture
def gateway_page(lab, open_page):
    """gateway_page(**what the fake management server does) -> page, not connected."""

    def _open(**fakes):
        lab.reset(**fakes)
        return open_page("/gateway/connect")

    return _open


def go(page, lab, step):
    page.goto("%s/gateway/%s" % (lab.app.url, step))
    page.wait_for_load_state("networkidle")


def see(page, text, inside="main"):
    page.locator(inside).get_by_text(text).first.wait_for()


def posts(page):
    """The paths this page sends a change to, from now on."""
    sent = []
    page.on("request", lambda request: sent.append(request.url.rsplit("/api/", 1)[-1]) if request.method == "POST" else None)
    return sent


# ------------------------------------------------------------------ the main flow


def test_from_connect_to_rollback(gateway_page, lab):
    page = gateway_page()
    gateway_lab.install(page, lab)
    see(page, "Published and installed")
    see(page, "Enforcement confirmed")
    assert lab.mgmt.state.install_count == 1

    page.click("text=Start the demo")
    page.click("[data-scene] >> nth=1")
    page.click("#gw-scene-run")
    page.wait_for_selector("[data-gw=scene-progress] details")
    page.locator("[data-gw=history] .pill", has_text="Blocked").first.wait_for()

    go(page, lab, "install")
    page.click("[data-gw=rb-list] button")
    dialog = page.locator("dialog")
    see(page, 'Delete threat rule "AI Guard Demo"', "dialog")
    start = dialog.get_by_role("button", name="Roll back", exact=True)
    assert start.is_disabled()
    dialog.locator(".gw-consent input").check()
    start.click()
    see(page, "Rolled back", "dialog .callout")
    page.keyboard.press("Escape")
    see(page, "No plan to approve")
    assert lab.mgmt.state.install_count == 2


@pytest.mark.parametrize("step", STEPS)
def test_without_a_connection_each_step_says_what_it_needs(gateway_page, lab, step):
    page = gateway_page()
    go(page, lab, step)
    see(page, STEPS[step])
    assert page.locator("main").get_by_text("Loading").count() == 0


def test_opening_the_demo_contacts_nobody(gateway_page, lab):
    page = gateway_page()
    gateway_lab.connect(page, lab)
    connections, sent = len(lab.provider.requests), posts(page)
    go(page, lab, "demo")
    page.wait_for_selector("[data-scene]")
    page.wait_for_timeout(500)
    assert sent == []
    assert len(lab.provider.requests) == connections


def test_a_new_demo_removes_the_results(gateway_page, lab):
    page = gateway_page()
    gateway_lab.connect(page, lab)
    go(page, lab, "demo")
    page.fill("#gw-prompt-text", "Write a haiku about firewalls")
    page.click("#gw-send")
    page.wait_for_selector("[data-gw=history] td")
    page.click("#gw-new-demo")
    see(page, "stay in the Logs", "dialog")
    page.locator("dialog").get_by_role("button", name="Start a new demo").click()
    see(page, "No prompts yet")
    page.reload()
    see(page, "No prompts yet")


def test_the_server_type_with_the_arrow_keys(gateway_page):
    page = gateway_page()
    page.focus("[data-server-type=SMS]")
    page.keyboard.press("ArrowRight")
    assert page.get_attribute("[data-server-type=MDS]", "aria-checked") == "true"
    assert page.evaluate("document.activeElement.dataset.serverType") == "MDS"
    assert page.is_visible("#gw-domain")


def test_the_current_step_is_in_view_on_a_phone(lab, open_page):
    page = open_page("/gateway/diagnostics", viewport={"width": 390, "height": 844})
    box = page.locator("[data-step-link=diagnostics]").bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= 390


# ------------------------------------------------------------------ one failure on every step


def test_connect_refused(gateway_page, lab):
    page = gateway_page(scenario="bad_login")
    page.watch.expected = LOST
    page.fill("#gw-server", "127.0.0.1")
    page.fill("#gw-port", str(lab.mgmt.port))
    page.fill("#gw-api-key", lab.mgmt_key)
    page.click("#gw-connect-btn")
    see(page, "Wrong API key or username/password")
    see(page, "Nothing was changed")
    assert page.is_enabled("#gw-connect-btn")


def test_a_wrong_advanced_field_is_shown(gateway_page):
    page = gateway_page()
    page.watch.expected = LOST
    page.fill("#gw-server", "127.0.0.1")
    page.fill("#gw-api-key", "not-a-real-key")
    page.click("[data-gw=advanced] summary")
    page.fill("#gw-local-ip", "not an address")
    page.click("[data-gw=advanced] summary")
    page.click("#gw-connect-btn")
    page.wait_for_selector("#gw-local-ip[aria-invalid=true]")
    assert page.is_visible("#gw-local-ip")


def test_a_failed_https_fix_ends_and_needs_a_new_plan(gateway_page, lab):
    page = gateway_page(scenario="publish_fails")
    lab.mgmt.gateway(gateway_lab.GATEWAY)["enable-https-inspection"] = False
    gateway_lab.run_preflight(page, lab)
    see(page, "1 thing blocks the demo")
    page.click("[data-action=https_fix]")
    gateway_lab.approve(page)
    fix = page.locator("[data-gw=pf-fix]")
    fix.locator(".callout.tone-bad").wait_for()
    assert fix.locator("[aria-busy=true]").count() == 0
    assert fix.locator(".gw-consent").count() == 0
    fix.get_by_role("button", name="Build a new plan").click()
    fix.locator(".gw-consent").wait_for()


def test_a_wrong_guard_key_builds_no_plan(gateway_page, lab):
    page = gateway_page(scenario="bad_ai_key")
    page.watch.expected = LOST
    gateway_lab.run_preflight(page, lab)
    go(page, lab, "configure")
    page.fill("#gw-lakera-key", "0" * 64)
    page.fill("#gw-project-id", lab.lakera.project_id)
    page.click("#gw-plan-build")
    page.wait_for_selector("[data-gw=key-error] .callout, [data-gw=plan-error] .callout")
    assert not page.is_visible("#gw-plan-review")


def test_editing_the_key_makes_the_plan_out_of_date(gateway_page, lab):
    page = gateway_page()
    gateway_lab.build_plan(page, lab)
    page.type("#gw-project-id", "x")
    see(page, "This plan is out of date")
    assert page.get_attribute("#gw-plan-review", "href") is None


def test_a_failed_installation_says_what_was_changed(gateway_page, lab):
    page = gateway_page(scenario="install_fails")
    gateway_lab.install(page, lab)
    for _ in range(2):  # and the same after a reload
        see(page, "The installation stopped")
        see(page, "Nothing was installed on HQ-GW", RESULT)
        see(page, "Threat Prevention not installed", RESULT)
        see(page, "Published, not installed", "[data-gw=rb-list]")
        assert not page.is_visible(".gw-consent")
        page.reload()
    go(page, lab, "diagnostics")
    see(page, re.compile(r"Install policy .* failed"))
    see(page, re.compile(r"\d\d:\d\d:\d\d"), "[data-gw=diag-error]")
    see(page, "Not read again since the last change")


def test_enforcement_without_proof_is_not_confirmed(gateway_page, lab):
    page = gateway_page(rules=[])
    gateway_lab.install(page, lab)
    see(page, "Enforcement not confirmed")
    assert "BLOCKED" not in page.inner_text(RESULT)


# ------------------------------------------------------------------ lost connections


def lose_first(page, pattern, times):
    """The first `times` requests to this address fail as if the app was restarting."""
    left = [times]

    def handle(route):
        left[0] -= 1
        if left[0] >= 0:
            route.abort()
        else:
            route.continue_()

    page.watch.expected = LOST
    page.route(pattern, handle)


def test_preflight_goes_on_after_a_lost_connection(gateway_page, lab):
    page = gateway_page()
    gateway_lab.connect(page, lab)
    lose_first(page, "**/gateway/api/jobs/*", 2)
    page.click("#gw-run-preflight")
    see(page, "Connection lost. Trying again")
    page.wait_for_selector("[data-gw=pf-verdict] .verdict")


def test_an_approval_that_arrived_without_an_answer_is_followed(gateway_page, lab):
    page = gateway_page(task_poll=0.4)
    gateway_lab.build_plan(page, lab)
    page.click("#gw-plan-review")
    page.watch.expected = LOST

    def deliver_and_hang_up(route):
        route.fetch()
        route.abort()

    page.route("**/gateway/api/apply", deliver_and_hang_up)
    gateway_lab.approve(page)
    see(page, "Published and installed")
    assert lab.mgmt.state.publish_count == 1


def test_approve_stays_off_until_the_state_is_known(gateway_page, lab):
    page = gateway_page()
    gateway_lab.build_plan(page, lab)
    page.click("#gw-plan-review")
    page.wait_for_selector(".gw-consent")
    is_down = [True]
    page.watch.expected = LOST
    page.route("**/gateway/api/apply", lambda route: route.abort())
    page.route("**/gateway/api/status", lambda route: route.abort() if is_down[0] else route.continue_())
    gateway_lab.approve(page)
    page.wait_for_timeout(1500)
    button = page.locator("form:has(.gw-consent) button[type=submit]")
    assert button.is_disabled()
    is_down[0] = False
    see(page, "The console did not answer", "[data-gw=inst-approval]")
    see(page, "The request may have arrived", "[data-gw=inst-approval]")
    assert button.is_enabled()
    assert lab.mgmt.state.publish_count == 0


def test_an_installation_is_shown_again_after_a_reload(gateway_page, lab):
    page = gateway_page(task_poll=1.0)
    gateway_lab.build_plan(page, lab)
    page.click("#gw-plan-review")
    gateway_lab.approve(page)
    page.wait_for_selector("[data-gw=inst-steps] progress")
    page.reload()
    page.wait_for_selector("[data-gw=inst-steps] progress")
    assert not page.is_visible(".gw-consent")
    see(page, "Published and installed")


def test_a_rollback_is_shown_again_after_a_reload(gateway_page, lab):
    page = gateway_page(task_poll=0.8)
    gateway_lab.install(page, lab)
    page.click("[data-gw=rb-list] button")
    page.locator("dialog .gw-consent input").check()
    page.click("dialog .btn--danger-solid")
    page.wait_for_selector("dialog progress")
    page.reload()
    page.wait_for_selector("[data-gw=rb-progress] progress")
    see(page, "Rolled back", "[data-gw=rb-progress] .callout")
    see(page, "No plan to approve")
