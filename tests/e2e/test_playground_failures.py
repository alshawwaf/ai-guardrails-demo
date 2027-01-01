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
    for side, verdict in (("Without protection", "Not scanned"), ("With AI Guardrails", "Blocked")):
        page.get_by_role("button", name=side).click()
        assert page.inner_text(".trace .verdict__word") == verdict
        assert "Sample: not a live scan" in page.inner_text(".trace")
    page.get_by_role("button", name="All samples").click()
    page.wait_for_selector("[data-sample]")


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
    from browser import signed_in_state
    from demo_servers import FakeServers

    with FakeServers() as fakes, running_app(extra={**fakes.environment, "DEFAULT_LLM_PROVIDER": "openai", **extra}) as app:
        context = browser.new_context(storage_state=signed_in_state(browser, app), viewport={"width": 1366, "height": 768})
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
        failed = page.wait_for_selector("[data-check=%s][data-state=failed]" % check)
        # The reason used to be squeezed into a column of single letters.
        assert failed.bounding_box()["height"] < 200
        context.close()
