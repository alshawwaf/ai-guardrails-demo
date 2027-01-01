"""Takes the pictures of the documents again: docs/images/screens/<name>-<dark|light>.png

    python tests/e2e/capture_docs.py                    all of them, in some minutes
    python tests/e2e/capture_docs.py --only compare     one of them; can be given more than once

It starts the app with the fake servers, so no key and no internet is needed. Clock, durations and
data are made up and always the same, so a second run gives the same pictures. Every picture of a
run has a line that says so. There is no picture of the results of a whole benchmark: made-up
numbers about real vendors must not be published.
"""

from __future__ import annotations

import argparse
import contextlib
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import capture
import saved_runs
from app_process import ROOT, running_app
from benchmark_process import benchmark_app
from browser import launch, signed_in_state
from gateway_lab import RULES, build_plan, connect, demo_gateway, install, run_preflight, running_lab
from small_png import shrink
from still_clock import MOMENT, StillDatetime

sys.path.insert(0, str(ROOT / "tests" / "core"))
from fakes import make_log  # noqa: E402

FOLDER = ROOT / "docs" / "images" / "screens"
WIDTH = 1200  # of a picture of a whole page: narrow, so that text stays readable in a document
WIDE = 1360  # for a picture of one part of a page
SCALE = 2
PATIENCE = 90_000  # ms; a busy computer needs long for the steps of Gateway Mode
TRIES = 3  # for one picture: a busy Windows computer can run out of local ports for a while
PAUSE = 30  # seconds before the next try
MARGIN = 16
STILL_APP = "tests/e2e/still_app.py"

EXAMPLE = "Example with made-up data. The answers come from test servers, not from live services."
VENDORS = "Example with made-up data. This is not a result of these vendors."
SHORT = "Example with made-up data."  # for a narrow picture
LAB = "Example with made-up data. The management server and the gateway are stand-ins."


@dataclass(frozen=True)
class Shot:
    """One picture. ``area`` is the part of the page to show; without it, the page from its top.
    The picture ends below ``until``, or where ``area`` ends, and is never higher than ``height``.
    ``note`` is the line below it."""

    path: str
    action: object = None
    after: object = None  # puts back what the action changed in the app
    area: str = ""
    until: str = ""
    height: int = 800
    note: str = EXAMPLE
    still: bool = True  # False for the lab: its servers need the real time


# ---- the apps -------------------------------------------------------------------------


@contextlib.contextmanager
def without_keys(_browser, port):
    with running_app(port, script=STILL_APP) as app:
        yield app


@contextlib.contextmanager
def with_keys(_browser, port):
    servers, settings = saved_runs.environment()
    with servers, running_app(port, {**settings, "DEFAULT_LLM_PROVIDER": "openai"}, script=STILL_APP) as app:
        yield app


@contextlib.contextmanager
def with_runs(_browser, port):
    with with_keys(_browser, port) as app:
        saved_runs.add_rows(app, saved_runs.demo_rows())
        yield app


@contextlib.contextmanager
def with_vendors(_browser, port):
    with benchmark_app(port, script=STILL_APP) as app:
        yield app


@contextlib.contextmanager
def with_gateway(_browser, port):
    with running_lab(port) as lab:
        yield lab


# ---- what to do before a picture ------------------------------------------------------


def run(page, _app):
    capture._run(page)


def run_masked(page, _app):
    capture._run(page, mask=True)


def test_everything(page, _app):
    """Press every Test button of the strip on the Playground. The second theme finds the results."""
    strip = page.locator("#readiness")
    strip.locator("[data-check=guard]").wait_for()
    for check in ("guard", "model"):
        button = strip.locator("[data-check=%s]" % check).get_by_role("button", name="Test", exact=True)
        if button.is_visible():
            button.click()
        strip.locator("[data-check=%s][data-state=ready]" % check).wait_for()


def ready_to_send(page, app):
    test_everything(page, app)
    page.locator(".library__list").evaluate("(list) => list.scrollTo(0, 0)")


def inspect(page, app):
    """With the strip tested first, the page behind the dialog is the same in every run."""
    test_everything(page, app)
    capture._inspect(page, app)


def agent_step_by_step(page, _app):
    """As the demo guide describes it: one step at a time, until the agent has stopped."""
    page.get_by_role("button", name="Start the agent", exact=True).click()
    verdict = page.locator("#agent .trace .verdict:visible")
    following = page.get_by_role("button", name="Next step", exact=True)
    verdict.or_(following).first.wait_for()
    while not verdict.count():
        following.click()
        verdict.or_(following).first.wait_for()


def detect_mode(page, app):
    """A project that reports attacks and blocks nothing, with everything tested."""
    capture._detect_mode(page, app)
    capture._test_connections(page, app)


def reveal(page, app):
    """In a window in which the whole prompt fits, so that Send does not lie over the document."""
    page.set_viewport_size({"width": WIDE, "height": 1000})
    capture._reveal(page, app)


def run_all(page, _app):
    """The second theme finds the results of the first."""
    done = page.get_by_role("button", name="Run again", exact=True)
    if not done.is_visible():
        page.get_by_role("button", name="Start", exact=True).click()
    done.wait_for()


def since_the_demo(page, app):
    """The page as the presenter sees it after a demo of 25 minutes."""
    page.evaluate("""() => localStorage.setItem("dashboard_demo_start",
        new Date(Date.now() - 25 * 60000).toISOString())""")
    page.goto(app.url + "/dashboard")
    page.wait_for_selector(".dash:not([hidden]) canvas")


def quick_view(page, app):
    row = page.locator("tr", has_text="order 5521")
    if not row.count():  # a real run has a reply, and the saved examples have none
        body = {"scenario": "credit-card", "on_personal_data": "mask", **saved_runs.BOTH}
        assert page.context.request.post(app.url + "/api/analyze", data=body).ok
        page.reload()
    row.locator("[data-action=panel]").first.click()
    page.wait_for_selector(".run-panel .verdict")


def in_the_lab(action):
    """Every picture starts with new stand-ins, in which nothing is installed yet."""
    def start(page, lab):
        lab.reset(rules=[*RULES, ("ignore the user's request", "usercheck")],
                  gateways=[demo_gateway(address="192.0.2.1")])
        for _ in range(3):
            lab.mgmt.add_log(make_log(src="127.0.0.1", host="127.0.0.1", time_="when shown"))
        action(page, lab)
    return start


def attack_scene(page, lab):
    capture._gateway_demo(page, lab)
    page.locator("[data-gw=result-card] .verdict").first.wait_for()
    page.get_by_text("A scene is running").wait_for(state="hidden")


def ask_for_the_rollback(page, lab):
    install(page, lab)
    page.locator("[data-gw=rb-card]").get_by_role("button", name=re.compile("^Roll back")).first.click()
    page.wait_for_selector("dialog[open]")


WITHOUT_KEYS = {
    "start": Shot("/#", area="#result", note=""),
    "sample": Shot("/", capture._sample, area="#result", until=".side .verdict", note=""),
    "azure": Shot("/settings#azure-cs", area=".settings-form", note=""),
}
WITH_KEYS = {
    "playground": Shot("/#override", ready_to_send),
    "ready": Shot("/#override", test_everything, area="#readiness"),
    "passed": Shot("/#code-help", run, area="#result", until=".outcome"),
    "reply": Shot("/#leaked-secret", run, area="#result", until=".flow"),
    "inspect": Shot("/#override", inspect, area="dialog[open]"),
    "run-page": Shot("/#hidden-email", capture._open_run, until=".flow", height=1400),
    "blocked": Shot("/#override", run, area="#result", until=".outcome"),
    "compare": Shot("/#prompt-extraction", capture._compare, area="#result", until="[data-part=delivered]", height=1000),
    "masked": Shot("/#contact-data", run_masked, area="#result", until=".flow"),
    "hidden-text": Shot("/#hidden-email", reveal, area="#composer", height=900),
    "run-all": Shot("/#run-all", run_all, height=900),
    "agent": Shot("/#agent-poisoned-ticket", agent_step_by_step, area="#agent", height=1300),
    "settings": Shot("/settings", capture._test_connections, height=835),
}
WITH_RUNS = {
    "dashboard": Shot("/dashboard", since_the_demo, until=".dash-activity", height=1000),
    "logs": Shot("/logs"),
    "dashboard-start": Shot("/dashboard", capture._start_a_demo, height=420),
    "logs-delete": Shot("/logs?verdict=blocked", capture._ask_before_deleting, area="dialog[open]", note=SHORT),
    "logs-quick-view": Shot("/logs", quick_view),
    "detect-mode": Shot("/settings", detect_mode, capture._delete_project, area="#readiness"),
    "default-model": Shot("/settings#default-model", capture._choose_default_model, area=".settings-form", height=720),
}
WITH_VENDORS = {
    "benchmark": Shot("/benchmarking", note=VENDORS),
    "benchmark-models": Shot("/benchmarking", capture._benchmark_models, area="dialog[open]", note=VENDORS),
    "benchmark-result": Shot("/benchmarking", capture._benchmark_text, area="#result", note=VENDORS),
}
WITH_GATEWAY = {
    "gateway-connect": Shot("/gateway/", in_the_lab(connect), note=LAB, height=840, still=False),
    "gateway-preflight": Shot("/gateway/", in_the_lab(run_preflight), note=LAB, height=840, still=False),
    "gateway-plan": Shot("/gateway/", in_the_lab(build_plan), note=LAB, height=900, still=False),
    "gateway-installed": Shot("/gateway/", in_the_lab(install), note=LAB, height=900, still=False),
    "gateway-rollback": Shot("/gateway/", in_the_lab(ask_for_the_rollback), area="dialog[open]", note=LAB, still=False),
    "gateway-demo": Shot("/gateway/", in_the_lab(attack_scene), note=LAB, until="[data-gw=result-card] .verdict", height=1200, still=False),
}
GROUPS = ((without_keys, WITHOUT_KEYS), (with_keys, WITH_KEYS), (with_runs, WITH_RUNS),
          (with_vendors, WITH_VENDORS), (with_gateway, WITH_GATEWAY))
SHOTS = {name: shot for _start, shots in GROUPS for name, shot in shots.items()}

# What differs in every run of the command, and what the picture shows in its place. No picture shows a day.
STEADY = (
    (r"\b\d{1,2} [A-Z][a-z]{2} \d{4}, (?=\d\d:\d\d)", ""),
    (r"http://127\.0\.0\.1:\d+", "http://127.0.0.1:9151"),
    (r"\b[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}\b", "12345678-1234-4123-8123-123456789abc"),
)
TIME_OF_A_TEST = (r"^\d\d:\d\d$", "14:05")  # on the Settings page, from the clock of the server
STEADY_LAB = (
    *STEADY,
    (r"\b\d\d:\d\d:\d\d\b", "14:05:00"),
    (r"127\.0\.0\.1:\d+", "127.0.0.1:443"),
    (r"\b(?:[0-9A-F]{2}:){19}[0-9A-F]{2}\b", ":".join(["A1", "B2", "C3", "D4", "E5"] * 4)),
    (r"\*{4}[0-9a-f]{4}\b", "****0000"),
    (r"project-\d{10}", "project-1234567890"),
    (r"\b\d+ ms\b", "180 ms"),
    (r"(?<![\w-])(?=[a-f]*\d)[0-9a-f]{6}(?![\w-])", "a1b2c3"),  # a rollback point
)
_REPLACE = """(changes) => {
  const texts = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (texts.nextNode()) {
    const node = texts.currentNode;
    const text = changes.reduce((all, [pattern, put]) => all.replace(new RegExp(pattern, "g"), put), node.data);
    if (text !== node.data) node.data = text;
  }
  for (const field of document.querySelectorAll("input[type=text], input:not([type])")) {
    field.value = changes.reduce((all, [pattern, put]) => all.replace(new RegExp(pattern, "g"), put), field.value);
  }
}"""

# Adds the line below the picture, and returns where the picture is on the page.
_FRAME = """([area, until, height, margin, note]) => {
  const page = document.documentElement;
  const visible = (selector) => [...document.querySelectorAll(selector)].map((e) => e.getBoundingClientRect())
    .filter((r) => r.width);
  const [part] = area ? visible(area) : [];
  if (area && !part) throw new Error(`There is no ${area} on the page`);
  const box = part ? { x: part.left - margin, y: part.top + scrollY - margin, width: part.width + 2 * margin }
    : { x: 0, y: 0, width: page.clientWidth };
  const ends = until ? visible(until) : part ? [part] : [];
  if (until && !ends.length) throw new Error(`There is no ${until} on the page`);
  const end = ends.length ? Math.max(...ends.map((r) => r.bottom)) + scrollY + margin - box.y : height;
  box.height = Math.min(end, height);
  if (note) {
    const line = document.createElement("p");
    line.textContent = note;
    Object.assign(line.style, { position: "absolute", zIndex: 9999, left: `${box.x}px`, top: `${box.y + box.height}px`,
      width: `${box.width}px`, height: "48px", margin: 0, maxWidth: "none", font: "500 14px/36px var(--font-sans)",
      textAlign: "center", color: "var(--text-muted)", background: "var(--surface-2)",
      borderTop: "1px solid var(--border-control)" });
    document.body.append(line);
    if (document.querySelector("dialog[open]")) {  // an open dialog covers everything that is not a popover
      Object.assign(line.style, { right: "auto", bottom: "auto", padding: 0, border: "0 solid", borderTopWidth: "1px" });
      line.popover = "manual";
      line.showPopover();
    }
    box.height += 36;
  }
  return box;
}"""


class UnreachableError(Exception):
    """The page or the app did not reach a server, so the picture would show an error or nothing."""


def take_patiently(name, browser, started, state, shot, theme):
    """The PNG of one picture, or the reason why there is none after some tries."""
    from playwright.sync_api import Error

    for attempt in range(1, TRIES + 1):
        try:
            return take(browser, started, state, shot, theme), None
        except (Error, UnreachableError) as error:
            reason = str(error).partition("\n")[0]
        if attempt < TRIES:
            print("%s: %s Next try in %d seconds." % (name, reason.rstrip(".") + ".", PAUSE), flush=True)
            time.sleep(PAUSE)
    return None, reason


def take(browser, started, state, shot, theme):
    """The PNG of one picture."""
    context = browser.new_context(viewport={"width": WIDE if shot.area else WIDTH, "height": 900}, device_scale_factor=SCALE,
                                  color_scheme=theme, reduced_motion="reduce", storage_state=state)
    context.set_default_timeout(PATIENCE)
    page = context.new_page()
    lost = []  # a page without one of its files can look almost right
    page.on("requestfailed", lambda request: lost.append("%s: %s" % (request.url, request.failure)))
    if shot.still:
        page.clock.set_fixed_time(MOMENT)
    app = getattr(started, "app", started)
    try:
        page.goto(app.url + shot.path)
        page.wait_for_load_state("networkidle")
        if shot.action:
            shot.action(page, started)
            page.wait_for_load_state("networkidle")
        lost = [request for request in lost if "ERR_ABORTED" not in request]  # the page itself stopped those
        if lost:
            raise UnreachableError("a file did not load, %s" % lost[0])
        if "could not be reached" in page.locator(shot.area or "body").first.inner_text():
            raise UnreachableError("the picture would say that a stand-in could not be reached")
        page.mouse.move(0, 0)
        page.evaluate("document.activeElement?.blur()")
        page.evaluate("document.fonts.ready.then(() => scrollTo(0, 0))")
        steady = STEADY if shot.still else STEADY_LAB
        if shot.path.startswith("/settings"):
            steady = (*steady, TIME_OF_A_TEST)
        page.evaluate(_REPLACE, [list(pair) for pair in steady])
        frame = page.evaluate(_FRAME, [shot.area, shot.until, shot.height, MARGIN, shot.note])
        return page.screenshot(full_page=True, clip=frame, animations="disabled")
    finally:
        if shot.after:
            shot.after(page, started)
        context.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", choices=sorted(SHOTS), action="append", help="a picture to take (default: all)")
    parser.add_argument("--folder", type=Path, default=FOLDER, help="where to write them (default: %(default)s)")
    parser.add_argument("--port", type=int, help="port for the app (default: a free one)")
    args = parser.parse_args(argv)
    args.folder.mkdir(parents=True, exist_ok=True)
    saved_runs.datetime = StillDatetime

    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = launch(playwright)
        if browser is None:
            sys.exit("No Chromium browser is installed (Edge, Chrome, or `playwright install chromium`).")
        workbench = browser.new_page()
        missing = []
        for start, shots in GROUPS:
            names = [name for name in shots if not args.only or name in args.only]
            if not names:
                continue
            with start(browser, args.port) as started:
                state = signed_in_state(browser, getattr(started, "app", started))
                for name in names:
                    for theme in ("dark", "light"):
                        file = args.folder / ("%s-%s.png" % (name, theme))
                        png, problem = take_patiently(file.name, browser, started, state, shots[name], theme)
                        if problem:
                            missing.append("%s: %s" % (file.name, problem))
                            continue
                        file.write_bytes(shrink(workbench, png))
                        print("%s  %d KB" % (file.name, file.stat().st_size // 1024), flush=True)
        browser.close()
    if missing:
        sys.exit("These pictures were not taken. The old ones are still there.\n" + "\n".join(missing))


if __name__ == "__main__":
    main()
