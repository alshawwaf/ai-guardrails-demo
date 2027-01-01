"""The Settings page in a browser: tests of connections against the fake servers of tests/fakes."""

from __future__ import annotations

import pytest

expect = pytest.importorskip("playwright.sync_api").expect


@pytest.fixture(scope="module")
def app(browser):
    """An app of its own, because these tests change settings. Ollama is the default provider."""
    from app_process import running_app
    from saved_runs import environment

    servers, settings = environment()
    with servers, running_app(environment=settings) as running:
        yield running


@pytest.fixture(scope="module")
def session_state(browser, app):
    from browser import signed_in_state

    return signed_in_state(browser, app)


@pytest.fixture(autouse=True)
def nothing_saved(app, browser, session_state):
    """Only the environment of the fake servers applies again after a test."""
    yield
    context = browser.new_context(storage_state=session_state)
    form = {"project_id": "", "default_llm_provider": "", "default_llm_model": "", "ollama_api_url": "",
            "clear_api_key": "1", "clear_openai_api_key": "1", "clear_anthropic_api_key": "1"}
    assert context.request.post(app.url + "/settings", form=form).ok
    context.close()


def box(page, pane):
    return page.locator("#pane-%s .settings-check" % pane)


def need(page, name):
    return page.locator("[data-need=%s]" % name)


@pytest.fixture
def untested_page(browser):
    """The page of an app that has not asked any server yet, whatever ran before."""
    from app_process import running_app
    from browser import close, signed_in_state, static_from_disk
    from saved_runs import environment

    servers, settings = environment()
    with servers, running_app(environment=settings) as fresh:
        context = static_from_disk(browser.new_context(storage_state=signed_in_state(browser, fresh), viewport={"width": 1366, "height": 768}))
        page = context.new_page()
        page.goto(fresh.url + "/settings")
        yield page
        close(context)


def test_one_button_tests_what_a_demo_needs(untested_page):
    page = untested_page
    expect(page.locator("#needs-title")).to_have_text("Not tested yet")
    expect(need(page, "project_mode")).to_contain_text("Not known yet")
    assert page.locator("[data-entered=set] .icon").count() == 2  # entered, and nothing claims more
    page.click("text=Test both")
    expect(page.locator("#needs-title")).to_have_text("Ready for a demo")
    expect(need(page, "guard").locator(".pill")).to_have_text("Works")
    expect(need(page, "project_mode").locator(".pill")).to_have_text("Enforce mode")
    expect(need(page, "model")).to_contain_text("Model: Ollama")
    expect(need(page, "model").locator(".pill")).to_have_text("Installed")  # the test did not ask it anything
    expect(box(page, "guardrails")).to_contain_text("The key works.")
    expect(box(page, "guardrails").locator(".tag", has_text="Prompt attack")).to_be_visible()
    expect(page.locator("#tab-guardrails .settings-tabs__state")).to_have_attribute("data-state", "ready")
    expect(box(page, "ollama").locator(".callout__title")).to_have_text("Installed")
    page.reload()  # the server remembers, and the page does not ask again
    expect(page.locator("#needs-title")).to_have_text("Ready for a demo")


def test_save_and_test_finds_a_project_in_detect_mode(open_page):
    page = open_page("/settings")
    page.click("text=/^Test both/")  # the headline also depends on the model
    expect(page.locator("#needs-title")).to_have_text("Ready for a demo")
    page.fill("#project_id", "project-detect")
    expect(box(page, "guardrails")).to_contain_text("The test uses what is saved, not your changes.")
    page.click("#pane-guardrails >> text=Save and test")
    page.wait_for_selector("text=Settings saved successfully")
    expect(box(page, "guardrails")).to_contain_text("Works, but blocks nothing")
    expect(need(page, "project_mode").locator(".pill")).to_have_text("Detect mode")
    expect(page.locator("#needs-title")).to_have_text("Ready, but nothing will be blocked")
    page.reload()
    page.wait_for_load_state("networkidle")
    assert page.locator("text=Settings saved successfully").count() == 0  # said once


def test_a_test_uses_the_saved_key_while_another_one_is_typed(open_page):
    page = open_page("/settings#openai")
    page.fill("#openai_api_key", "a-wrong-key")
    page.click("#pane-openai >> text=/^Test/")
    expect(box(page, "openai")).to_contain_text("OpenAI answered with the model")
    page.once("dialog", lambda dialog: dialog.accept())  # leaving loses the typed key


def test_a_refused_key_says_why_and_what_to_do(open_page):
    page = open_page("/settings#openai")
    page.fill("#openai_api_key", "a-wrong-key")
    page.click("#pane-openai >> text=Save and test")
    answer = box(page, "openai").locator("[role=alert]")
    for _ in range(2):  # right after the test, and after a reload
        expect(answer).to_contain_text("HTTP 401: The key is not valid")
        expect(answer).to_contain_text("Enter the key again and save.")
        assert "in Settings" not in answer.inner_text()
        expect(page.locator("#pane-openai .card__head .pill")).to_have_text("Does not work")
        page.reload()


def test_a_wrong_project_leads_to_its_field(open_page):
    page = open_page("/settings")
    page.fill("#project_id", "project-unknown")
    page.click("#pane-guardrails >> text=Save and test")
    expect(page.locator("#needs-title")).to_have_text("AI Guardrails does not work yet")
    page.click("#tab-gemini")
    page.click("text=Check the project ID >> visible=true")
    expect(page.locator("#pane-guardrails")).to_be_visible()
    expect(page.locator("#project_id")).to_be_focused()


def test_a_service_without_a_key_has_no_test_button(open_page):
    page = open_page("/settings#gemini")
    expect(box(page, "gemini")).to_contain_text("is not set up yet")
    assert box(page, "gemini").locator("button:visible").count() == 0
    page.fill("#gemini_api_key", "x")
    expect(box(page, "gemini").locator("button:visible")).to_have_text("Save and test")
    page.fill("#gemini_api_key", "")


def test_a_test_that_cannot_run_says_so(open_page):
    page = open_page("/settings")
    page.watch.expected = ["429"]
    page.route("**/api/settings/test", lambda route: route.fulfill(status=429, json={"error": "Too many tests. Wait a minute."}))
    page.click("#pane-guardrails >> text=/^Test/")
    expect(box(page, "guardrails")).to_contain_text("The test did not run")
    expect(box(page, "guardrails")).to_contain_text("Too many tests. Wait a minute.")


def test_without_readiness_the_page_says_what_is_entered(open_page):
    page = open_page("/settings")
    page.watch.expected = ["ERR_FAILED"]
    page.route("**/api/readiness", lambda route: route.abort())
    page.reload()
    expect(page.locator("#readiness")).to_contain_text("could not be read")
    expect(need(page, "guard").locator(".pill")).to_have_text("Key set")
    page.unroute("**/api/readiness")
    page.get_by_role("button", name="Try again").click()
    expect(need(page, "project_mode").locator(".pill")).to_be_visible()


def test_a_refused_field_is_marked_and_in_view(open_page):
    page = open_page("/settings#azure-openai")
    page.watch.expected = ["400"]
    page.fill("#azure_openai_endpoint", "http://azure.example")
    page.click("#tab-gemini")
    page.click("text=Save changes")
    field = page.locator("#azure_openai_endpoint")
    expect(field).to_be_focused()
    expect(field).to_have_attribute("aria-invalid", "true")
    assert "must be an https:// URL" in page.evaluate("(id) => document.getElementById(id).textContent", field.get_attribute("aria-describedby").split()[0])
    assert page.locator("[aria-invalid]").count() == 1
    field.fill("")
    assert field.get_attribute("aria-invalid") is None


# ---- the default model ----------------------------------------------------------------


def default_of(page, app):
    return page.request.get(app.url + "/api/providers").json()["default"]


def test_the_default_model_is_chosen_from_the_list(open_page, app):
    page = open_page("/settings#default-model")
    assert page.input_value("#default_llm_provider") == "ollama"
    page.select_option("#default_llm_provider", "openai")
    page.click("#default_llm_model")
    page.click(".combobox__option >> text=demo-model")
    expect(page.locator("#default_llm_model-help")).to_have_text("OpenAI offers this model.")
    assert page.inner_text("#settings-changes") == "Not saved yet: Default model."
    page.click("#pane-default-model >> text=Save and test")
    expect(box(page, "default-model")).to_contain_text("OpenAI answered with the model demo-model")
    assert default_of(page, app) == {"provider": "openai", "model": "demo-model"}
    # The model belongs to its provider.
    page.select_option("#default_llm_provider", "ollama")
    assert page.input_value("#default_llm_model") == ""
    page.select_option("#default_llm_provider", "openai")
    assert page.input_value("#default_llm_model") == "demo-model"
    assert page.inner_text("#settings-changes") == "One save for all services."


def test_a_list_of_models_that_failed_is_read_again(open_page):
    page = open_page("/settings#guardrails")
    page.watch.expected = ["500"]
    page.route("**/api/providers/models*", lambda route: route.fulfill(status=500, json={"error": "Busy."}))
    page.click("#tab-default-model")
    expect(page.locator("#default_llm_model-help")).to_contain_text("could not be read")
    page.unroute("**/api/providers/models*")
    page.click("#tab-guardrails")
    with page.expect_response("**/api/providers/models*"):
        page.click("#tab-default-model")
    expect(page.locator("#default_llm_model-help")).not_to_contain_text("could not be read")


def test_a_typed_model_is_kept_and_an_unknown_one_is_named(open_page, app):
    page = open_page("/settings#default-model")
    page.click("#default_llm_model")
    page.keyboard.type("my-own-model")
    page.keyboard.press("Tab")
    assert page.input_value("#default_llm_model") == "my-own-model"
    expect(page.locator("#default_llm_model-help")).to_contain_text("my-own-model is not in the list of Ollama")
    page.click("#pane-default-model >> text=Save and test")
    expect(box(page, "default-model")).to_contain_text("ollama pull my-own-model")
    assert default_of(page, app) == {"provider": "ollama", "model": "my-own-model"}
    page.fill("#default_llm_model", "")
    page.keyboard.press("Tab")
    page.click("text=Save changes")
    page.wait_for_selector("text=Settings saved successfully")
    assert default_of(page, app) == {"provider": "ollama", "model": "demo-model"}


def test_another_provider_is_offered_when_the_default_one_fails(open_page):
    page = open_page("/settings#ollama")
    page.fill("#ollama_api_url", "http://127.0.0.1:9")
    page.click("#pane-ollama >> text=Save and test")
    expect(box(page, "ollama")).to_contain_text("could not be reached")
    page.click("text=Use OpenAI instead")
    expect(page.locator("#default_llm_provider")).to_be_focused()
    assert page.input_value("#default_llm_provider") == "openai"
    assert page.inner_text("#settings-changes") == "Not saved yet: Default model."


def test_azure_has_no_choice_of_models(open_page):
    page = open_page("/settings#default-model")
    page.select_option("#default_llm_provider", "azure")
    expect(page.locator("#default_llm_model")).to_be_hidden()
    expect(page.locator("#default-model-note")).to_contain_text("Azure OpenAI answers with its deployment")


def test_saving_one_key_stores_nothing_else(open_page, app):
    page = open_page("/settings#anthropic")
    page.fill("#anthropic_api_key", "not-a-real-key")
    page.click("text=Save changes")
    page.wait_for_selector("text=Settings saved successfully")
    saved = [s["key"] for s in page.request.get(app.url + "/api/settings").json()["settings"] if s["source"] == "saved"]
    assert saved == ["ANTHROPIC_API_KEY"]
