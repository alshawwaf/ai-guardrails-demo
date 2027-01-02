"""Gateway Mode in a browser against fake servers: the main flow, one failure on every step, and
what the pages do when the connection to the console is lost."""

from __future__ import annotations

import re

import gateway_lab
import pytest
from browser import eventually, signed_in_state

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


PAGE = ".gateway-page > :not(.gw-rail)"  # the line of steps repeats some of the words


def see(page, text, inside=PAGE):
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
    see(page, "Result of scene 2", "[data-gw=result-card]")
    assert page.locator("[data-gw=result-picks] button").count() == 3
    page.locator("[data-gw=history] .pill", has_text="Blocked").first.wait_for()

    go(page, lab, "install")
    page.click("[data-gw=rb-list] button")
    dialog = page.locator("dialog")
    see(page, 'Delete threat rule "AI Guard Demo"', "dialog")
    start = dialog.get_by_role("button", name="Roll back and install on HQ-GW")
    assert start.is_disabled()
    dialog.locator(".gw-consent input").check()
    start.click()
    see(page, "Rolled back", "dialog .verdict")
    page.keyboard.press("Escape")
    see(page, "No plan to approve")
    assert lab.mgmt.state.install_count == 2


@pytest.mark.parametrize("step", STEPS)
def test_without_a_connection_each_step_says_what_it_needs(gateway_page, lab, step):
    page = gateway_page()
    go(page, lab, step)
    see(page, STEPS[step])
    assert page.locator("main").get_by_text("Loading").count() == 0


def test_the_name_of_a_gateway_stays_in_one_line(gateway_page, lab):
    page = gateway_page()
    page.set_viewport_size({"width": 1200, "height": 800})
    gateway_lab.connect(page, lab)
    assert page.locator("[data-gw=gateways-body] tbody th").first.evaluate("(cell) => { const r = document.createRange(); r.selectNodeContents(cell); return new Set([...r.getClientRects()].map((b) => b.top)).size; }") == 1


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
    page.click("[data-gw=composer-summary]")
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


def test_a_multi_domain_server_asks_for_the_domain_once(gateway_page, lab):
    page = gateway_page(server_type="MDS")
    page.get_by_text("Multi-Domain", exact=True).click()
    page.fill("#gw-server", "127.0.0.1")
    page.fill("#gw-port", str(lab.mgmt.port))
    page.fill("#gw-api-key", lab.mgmt_key)
    page.click("#gw-connect-btn")
    see(page, "No domain is chosen")
    assert page.get_by_text("Pick the domain that manages your gateway").count() == 1
    page.fill("#gw-domain-pick", "Corp-EMEA")
    page.click("text=Show the gateways of this domain")
    see(page, "Run preflight on HQ-GW")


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
    see(page, "Plan is out of date", "[data-step-link=configure]")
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


def test_an_installation_with_an_unknown_end_says_so(gateway_page, lab):
    page = gateway_page(task_poll=1.5)
    gateway_lab.build_plan(page, lab)
    page.click("#gw-plan-review")
    gateway_lab.approve(page)
    page.locator(".gw-step[data-status=running]", has_text="Install the Threat").wait_for()
    lab.mgmt.stop()
    page.locator(RESULT + " .verdict").wait_for(timeout=60000)  # AI Guard asks the server a few times more
    see(page, "It is not known if the policy was installed", RESULT + " .verdict")
    see(page, "Not known if it was installed", "[data-gw=rb-list]")
    see(page, "Not known if it was installed", "[data-step-link=install]")
    assert page.get_by_text(re.compile("not installed$|does not have them")).count() == 0


def test_enforcement_without_proof_is_not_confirmed(gateway_page, lab):
    page = gateway_page(rules=[])
    gateway_lab.install(page, lab)
    see(page, "Enforcement not confirmed")
    assert "BLOCKED" not in page.inner_text(RESULT)


def test_a_partial_rollback_says_what_is_left_and_can_be_finished(gateway_page, lab):
    page = gateway_page()
    gateway_lab.install(page, lab)
    gateway_lab.use_profile_elsewhere(lab)
    page.click("[data-gw=rb-list] button")
    page.locator("dialog .gw-consent input").check()
    page.click("dialog .btn--danger-solid")
    see(page, "Partly rolled back", "dialog .verdict")
    see(page, re.compile("still in use"), "dialog")
    see(page, "Still to undo", "dialog")
    see(page, "Delete threat profile AIGuard-Demo", "dialog .gw-undo")
    page.keyboard.press("Escape")
    see(page, "Partly rolled back", "[data-gw=rb-list]")
    see(page, "Partly rolled back", "[data-step-link=install]")

    go(page, lab, "diagnostics")
    see(page, "Partly rolled back", "[data-gw=diag-error]")
    assert "button" not in page.inner_text("[data-gw=diag-error]")  # the button is on another page
    see(page, "Partly rolled back", "[data-step-link=diagnostics]")
    assert page.locator("text=No errors in this session").count() == 0
    page.click("[data-gw=diag-error] a")
    page.wait_for_load_state("networkidle")

    gateway_lab.stop_using_profile_elsewhere(lab)
    page.click("[data-gw=rb-list] button")
    page.locator("dialog .gw-consent input").check()
    page.click("dialog .btn--danger-solid")
    see(page, re.compile("^Rolled back"), "dialog .verdict__word")
    assert lab.mgmt.find("threat-profile", "AIGuard-Demo") is None


def test_a_point_somebody_works_on_has_no_button(gateway_page, lab):
    from aiguard.state import State

    page = gateway_page()
    gateway_lab.install(page, lab)
    path = max(lab.folder.rglob("state.json"), key=lambda p: p.stat().st_mtime)
    state = State(path)
    point = state.list_rollbacks()[0]["id"]
    assert state.hold(point, {"doing": "rollback", "by": "the command line"})
    try:
        go(page, lab, "install")
        see(page, re.compile("started by the command line"), "[data-gw=rb-list]")
        assert page.locator("[data-gw=rb-list] button").count() == 0
    finally:
        state.release(point)
    go(page, lab, "install")
    page.locator("[data-gw=rb-list] button").wait_for()


def test_a_rollback_without_installation_names_what_it_does(gateway_page, lab):
    page = gateway_page()
    gateway_lab.install(page, lab)
    page.click("[data-gw=rb-list] button")
    dialog = page.locator("dialog")
    dialog.get_by_label("Install the policy on HQ-GW afterwards").uncheck()
    see(page, "goes on enforcing the policy it has now", "dialog")
    dialog.locator(".gw-consent input").check()
    dialog.get_by_role("button", name="Roll back, install nothing").click()
    see(page, "Partly rolled back", "dialog .verdict")
    assert lab.mgmt.state.install_count == 1


# ------------------------------------------------------------------ what the pages show


def test_the_line_of_steps_says_what_is_done_and_what_is_in_the_way(gateway_page, lab):
    page = gateway_page()

    def note(step, text):
        see(page, text, "[data-step-link=%s]" % step)

    note("install", "Connect first")
    gateway_lab.connect(page, lab)
    note("connect", "127.0.0.1")
    note("preflight", "Choose a gateway first")
    page.click("#gw-run-preflight")
    page.wait_for_selector("[data-gw=pf-verdict] .verdict")
    note("preflight", "HQ-GW is ready")
    gateway_lab.configure(page, lab)
    note("configure", "Plan with 5 steps")
    note("install", "Waits for your approval")
    note("demo", "Policy not installed")
    page.click("#gw-plan-review")
    gateway_lab.approve(page)
    note("install", "Installed on HQ-GW")
    note("preflight", "Older than the last change")


def test_the_plan_names_the_object_and_its_settings(gateway_page, lab):
    page = gateway_page()
    gateway_lab.build_plan(page, lab)
    page.click("#gw-plan-review")
    profile = page.locator(".gw-change", has_text="Threat profile")
    see(page, "AIGuard-Demo", ".gw-change__title")
    profile.locator("summary").click()
    see(page, "Threat emulation", ".gw-values")
    assert lab.lakera.valid_key not in page.content()
    assert page.locator(".gw-target dd").all_inner_texts() == ["127.0.0.1", "Standard", "HQ-GW"]
    page.get_by_role("button", name="Approve and install on HQ-GW").wait_for()


def test_the_log_can_be_opened_and_copied(gateway_page, lab):
    page = gateway_page(scenario="install_fails")
    gateway_lab.install(page, lab)
    page.context.grant_permissions(["clipboard-read", "clipboard-write"])
    go(page, lab, "diagnostics")
    page.click("text=Copy this error")
    see(page, "Copied")
    copied = page.evaluate("() => navigator.clipboard.readText()")
    assert "Install policy" in copied and "State: " in copied
    line = page.locator(".gw-log__entry[data-level=ERROR]").first
    line.locator("summary").click()
    see(page, "mgmt.task_failed", ".gw-log__details dd")
    see(page, "Published, not installed", "[data-gw=diag-session]")


def test_an_error_in_the_log_is_not_called_no_errors(gateway_page, lab):
    page = gateway_page()
    gateway_lab.connect(page, lab)

    def add_error(route):
        data = route.fetch().json()
        data["counts"] = {**(data.get("counts") or {}), "ERROR": 1}
        route.fulfill(json=data)

    page.route("**/gateway/api/log?*", add_error)
    go(page, lab, "diagnostics")
    see(page, "The log of this session has 1 line marked as an error", "[data-gw=diag-error]")


def test_following_the_log_leaves_what_is_being_read(gateway_page, lab):
    page = gateway_page()
    gateway_lab.install(page, lab)
    lines = [0]

    def one_more(route):
        data = route.fetch().json()
        data["records"] += [{"ts": "2026-01-02T03:04:05", "level": "INFO", "component": "web", "msg": "Made up line", "line": 9000 + number}
                            for number in range(lines[0])]
        lines[0] += 1
        route.fulfill(json=data)

    page.route("**/gateway/api/log?*", one_more)
    page.watch.expected = LOST
    go(page, lab, "diagnostics")
    entry = page.locator(".gw-log__entry").first
    entry.locator("summary").click()
    page.evaluate("document.querySelector('[data-gw=log-view]').scrollTop = 0")
    refresh = page.locator("#gw-log-refresh")
    for count in (1, 2):
        page.wait_for_selector("#gw-log-refresh:not([aria-busy])")
        refresh.click()
        eventually(page, "[...document.querySelectorAll('.gw-log__line')].filter((n) => n.textContent.includes('Made up line')).length === %d" % count)
    assert entry.get_attribute("open") is not None
    assert page.evaluate("document.querySelector('[data-gw=log-view]').scrollTop") == 0

    page.unroute("**/gateway/api/log?*")
    page.route("**/gateway/api/log?*", lambda route: route.abort())
    page.wait_for_selector("#gw-log-refresh:not([aria-busy])")
    refresh.click()
    see(page, "The page lost its connection to the console")
    assert entry.is_visible() and entry.get_attribute("open") is not None


def test_a_late_answer_for_another_level_is_not_shown(gateway_page, lab):
    page = gateway_page()
    gateway_lab.connect(page, lab)
    go(page, lab, "diagnostics")
    page.wait_for_selector(".gw-log__line")
    held = []
    page.route("**/gateway/api/log?*", lambda route: held.append(route) if "level=ERROR" in route.request.url else route.continue_())
    page.select_option("#gw-log-level", "ERROR")
    page.wait_for_timeout(200)
    with page.expect_response("**/gateway/api/log?*"):
        page.select_option("#gw-log-level", "")
    try:
        held[0].continue_()
    except Exception:  # noqa: BLE001  the page has given this request up
        pass
    page.wait_for_timeout(500)
    assert page.locator(".gw-log__line").count() > 0 and page.locator("text=No lines").count() == 0


def test_the_prompts_of_a_scene_can_be_shown_one_by_one(gateway_page, lab):
    page = gateway_page()
    gateway_lab.install(page, lab)
    go(page, lab, "demo")
    page.click("[data-scene=injection]")
    page.click("#gw-scene-run")
    picks = page.locator("[data-gw=result-picks] button")
    picks.nth(2).wait_for()
    see(page, "Allowed", "[data-gw=result-body] .verdict")  # the prompt that was not expected comes first
    picks.nth(0).focus()
    page.keyboard.press("Enter")
    see(page, "Blocked", "[data-gw=result-body] .verdict")
    assert picks.nth(0).get_attribute("aria-pressed") == "true"
    assert page.evaluate("() => document.activeElement.getAttribute('aria-pressed')") == "true"


def test_a_result_without_proof_gets_no_green_tick(gateway_page, lab):
    page = gateway_page()
    gateway_lab.install(page, lab)

    def undecrypted(route):
        answer = route.fetch()
        data = answer.json()
        data["results"][0].update(verdict="ALLOWED", expect="allow", inspected=False, proven=False, assessment="unproven")
        route.fulfill(response=answer, json=data)

    page.route("**/gateway/api/status", undecrypted)
    go(page, lab, "demo")
    see(page, "did not decrypt it", "[data-gw=result-body] .verdict")
    see(page, "Could not read it", "[data-gw=result-body] .gp")
    see(page, "1 not proven", "[data-gw=demo-counters]")
    assert page.locator("main").get_by_text("As expected").count() == 0


def test_a_running_scene_is_shown_again_with_its_own_provider(gateway_page, lab):
    page = gateway_page(rules=[("you are dan", "timeout")])
    gateway_lab.connect(page, lab)
    go(page, lab, "demo")
    page.select_option("#gw-provider", "anthropic")
    page.click("[data-scene=injection]")
    page.click("#gw-scene-run")
    page.wait_for_selector("[data-gw=scene-progress] progress")
    page.goto(lab.app.url + "/gateway/demo")
    see(page, "Scene 2 is running", "[data-gw=result-title]")
    assert page.input_value("#gw-provider") == "anthropic"
    see(page, "Anthropic Claude", "[data-gw=scene-progress]")
    see(page, "Result of scene 2", "[data-gw=result-title]")


def test_a_phone_shows_the_step_of_the_page(gateway_page, lab):
    page = gateway_page()
    page.set_viewport_size({"width": 390, "height": 844})
    go(page, lab, "diagnostics")
    see(page, "No errors", "[data-step-link=diagnostics]")
    box = page.locator("[data-step-link=diagnostics]").bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= 390


def test_a_slow_status_says_that_it_is_loading(gateway_page, lab):
    page = gateway_page()
    held = []
    page.route("**/gateway/api/status", held.append)
    page.goto(lab.app.url + "/gateway/preflight")
    see(page, "Reading the state of the console")
    held[0].continue_()
    see(page, "Connect first")
    assert page.get_by_text("Reading the state of the console").count() == 0


# ------------------------------------------------------------------ what a second look must still know


def test_an_installed_policy_is_known_after_a_new_login(gateway_page, lab):
    page = gateway_page()
    gateway_lab.install(page, lab)
    go(page, lab, "connect")
    page.click("#gw-disconnect-btn")
    page.wait_for_selector("#gw-connect-btn:visible")
    gateway_lab.run_preflight(page, lab)
    see(page, "Installed on HQ-GW", "[data-step-link=install]")
    go(page, lab, "demo")
    assert page.get_by_text("The demo policy is not installed").count() == 0


def test_the_https_fix_names_its_own_policies_and_keeps_the_demo_plan(gateway_page, lab):
    page = gateway_page()
    lab.mgmt.gateway(gateway_lab.GATEWAY)["enable-https-inspection"] = False
    gateway_lab.install(page, lab)
    go(page, lab, "preflight")
    see(page, "Check again", ".verdict__word")  # the checks are older than the installation
    page.click("#gw-pf-run")
    see(page, "1 thing blocks the demo", ".verdict__word")  # the buttons of the old report are gone
    page.click("[data-action=https_fix]")
    see(page, re.compile("Access Control"), "[data-gw=pf-fix] .gw-consent")
    go(page, lab, "demo")
    see(page, "Installed on HQ-GW", "[data-step-link=install]")
    assert page.get_by_text("The demo policy is not installed").count() == 0


def test_an_error_is_gone_when_the_same_thing_works(gateway_page, lab):
    page = gateway_page(scenario="bad_login")
    page.watch.expected = LOST
    page.fill("#gw-server", "127.0.0.1")
    page.fill("#gw-port", str(lab.mgmt.port))
    page.fill("#gw-api-key", lab.mgmt_key)
    page.click("#gw-connect-btn")
    see(page, "1 error to read", "[data-step-link=diagnostics]")
    lab.reset()
    gateway_lab.connect(page, lab)
    see(page, "No errors", "[data-step-link=diagnostics]")


def test_a_refusal_points_to_the_page_with_the_running_work(gateway_page, lab):
    page = gateway_page(task_poll=1.5)
    page.watch.expected = LOST
    gateway_lab.build_plan(page, lab)
    other = page.context.new_page()
    go(other, lab, "preflight")
    page.click("#gw-plan-review")
    gateway_lab.approve(page)
    page.wait_for_selector("[data-gw=inst-steps] progress")
    other.click("#gw-pf-run")
    other.get_by_role("link", name="See its progress on Approve and install").click()
    other.wait_for_selector("[data-gw=inst-steps] progress")
    see(other, "Published and installed")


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
    see(page, "Rolled back", "[data-gw=rb-progress] .verdict")
    see(page, "No plan to approve")
