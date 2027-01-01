"""Is everything set up for a demo, and if not, what is the next step?

check_readiness() calls no server: it reads the settings and remembers how the last
request went (last_contact.py). try_service() sends one small request.
"""

import time
from datetime import datetime

from guardrails.guard_client import (
    SERVICE,
    ScanError,
    guard_api_url,
    guard_credentials,
    screen,
)
from guardrails.jobs import iso_time
from guardrails.last_contact import Contact, last_contact, remember
from guardrails.providers.base import ProviderError, forget_model_list
from guardrails.providers.registry import (
    MODEL_PROVIDERS,
    ask,
    default_model,
    default_provider,
    provider_settings,
)
from guardrails.scanners import azure_content_safety
from guardrails.scanners.ai_guardrails import kind_of_detector
from guardrails.scanners.llm_guard import vendor as llm_guard
from guardrails.scanners.result import THREAT_KINDS

TEST_TEXT = "Hello. This is a connection test."
AZURE_SAFETY = "azure-cs"
# Names of the services in the addresses of the Settings page -> model provider.
MODEL_SERVICES = {"openai": "openai", "azure-openai": "azure", "gemini": "gemini",
                  "anthropic": "anthropic", "ollama": "ollama"}
SERVICES = (SERVICE, *MODEL_SERVICES, AZURE_SAFETY)
_SERVICE_OF_PROVIDER = {provider: service for service, provider in MODEL_SERVICES.items()}


def _check(check_id, name, state, message, action=None, required=True, contact=None, **more):
    return {"id": check_id, "name": name, "state": state, "message": message, "action": action,
            "required": required, "tested_at": iso_time(contact.at) if contact else None,
            "code": contact.code if contact else None, **more}


def _open_settings(text, service):
    return {"kind": "settings", "text": text, "href": "/settings#" + service, "service": service}


def _run_test(service):
    return {"kind": "test", "text": "Test the connection", "href": None, "service": service}


# -- What is known without asking anybody ------------------------------------


def check_readiness():
    """The checks in the order of the page. States: ready, attention, not_tested, missing,
    failed, unknown, and off for something optional that is not in use."""
    model = _model_check(default_provider())
    guard, mode = _guard_check(), _mode_check()
    return {
        "can_scan": guard["state"] in ("ready", "not_tested"),
        "can_ask_model": model["state"] in ("ready", "not_tested"),
        "checks": [guard, mode, model, _llm_guard_check()],
        "providers": {name: _model_check(name) for name in MODEL_PROVIDERS},
    }


def _guard_contact():
    return last_contact(SERVICE, (*guard_credentials(), guard_api_url()))


def _guard_check():
    name, contact = "AI Guardrails key", _guard_contact()
    if not guard_credentials()[0]:
        return _check("guard", name, "missing", "There is no key yet, so nothing can be scanned.",
                      _open_settings("Add the key", SERVICE))
    if contact is None:
        return _check("guard", name, "not_tested", "A key is set. It was not used yet.",
                      _run_test(SERVICE))
    if not contact.ok:
        return _check("guard", name, "failed", contact.message, _guard_repair(contact.code),
                      contact=contact)
    return _check("guard", name, "ready", "The last scan worked.", contact=contact)


def _guard_repair(status):
    if status in (401, 403):
        return _open_settings("Check the key", SERVICE)
    if status in (400, 404, 422):
        return _open_settings("Check the project ID", SERVICE)
    return {**_run_test(SERVICE), "text": "Try again in a minute"}


def _mode_check():
    """Guard names the mode of the project and the detectors only in the answer to a scan."""
    name, contact = "Project policy", _guard_contact()
    if contact is None or not contact.ok:
        action = _run_test(SERVICE) if guard_credentials()[0] else None
        return _check("project_mode", name, "unknown", "Known after the first scan." if contact is None
                      else "Not known, because the last scan failed.", action, mode=None, covers=None)
    mode, detectors = contact.details["mode"], contact.details["detectors"]
    covers = [kind for kind in THREAT_KINDS if kind in {kind_of_detector(d) for d in detectors}]
    known = {"mode": mode, "covers": covers, "detectors": sorted(set(detectors)), "contact": contact}
    if mode == "detect":
        return _check("project_mode", name, "attention",
                      "The project is in Detect mode: it reports attacks and blocks nothing.",
                      {"kind": "portal", "text": "Set the project to Enforce in the AI Guardrails portal",
                       "href": None, "service": SERVICE}, **known)
    if mode == "enforce":
        return _check("project_mode", name, "ready", "The project is in Enforce mode: it blocks attacks.",
                      **known)
    return _check("project_mode", name, "unknown", "AI Guardrails did not name the mode of the project.",
                  **known)


def _model_check(provider):
    module, service = MODEL_PROVIDERS[provider], _SERVICE_OF_PROVIDER[provider]
    contact = last_contact(provider, provider_settings(provider))
    more = {"provider": provider, "service": service, "model": default_model(provider),
            "contact": contact,
            # Ollama can be reached and have the model without having answered a prompt yet.
            "answered": bool(contact and contact.ok and not contact.details.get("only_listed"))}
    name = "Model: " + module.NAME
    if not module.is_configured():
        return _check("model", name, "missing", "%s is not set up yet." % module.NAME,
                      _open_settings("Set up " + module.NAME, service), **more)
    if contact is None:
        message = ("The server was not asked yet." if provider == "ollama"
                   else "A key is set. It was not used yet.")
        return _check("model", name, "not_tested", message, _run_test(service), **more)
    if not contact.ok:
        return _check("model", name, "failed", contact.message,
                      _open_settings("Check the settings of " + module.NAME, service), **more)
    return _check("model", name, "ready", contact.message, **more)


def _llm_guard_check():
    problem = llm_guard.setup_problem(llm_guard.read_config())
    action = None
    if problem and problem != llm_guard.NOT_INSTALLED:
        action = {"kind": "models", "text": "Open the scanners of LLM Guard", "href": "/benchmarking",
                  "service": None}
    return _check("llm_guard", "LLM Guard", "off" if problem else "ready",
                  (problem or "Ready for the benchmark") + ".", action, required=False)


# -- Tests --------------------------------------------------------------------


def try_service(service, model=None):
    """Send one small request with the saved settings. ``ok``, ``message``, and more."""
    started = time.perf_counter()
    if service == SERVICE:
        result = _test_guard()
    elif service == AZURE_SAFETY:
        result = _test_azure_safety()
    else:
        result = _test_model(MODEL_SERVICES[service], model)
    return {"service": service, "ms": round((time.perf_counter() - started) * 1000),
            "tested_at": datetime.now().astimezone().isoformat(timespec="seconds"), **result}


def _result(ok, message, code=None, **more):
    return {"ok": ok, "message": message, "code": code, **more}


def _test_guard():
    """One scan of a harmless text. Only a scan shows that the key, the project and its
    policy work together, and which mode the project is in."""
    key, project = guard_credentials()
    if not key:
        return _result(False, "There is no AI Guardrails key to test. Enter it and save.", "not_configured")
    try:
        screen([{"role": "user", "content": TEST_TEXT}], key, project)
    except ScanError as exc:
        return _result(False, exc.message, exc.details["status"])
    mode = _mode_check()
    return _result(True, "The key works. " + mode["message"], mode=mode["mode"],
                   covers=mode["covers"], detectors=mode["detectors"])


def _test_model(provider, model):
    module = MODEL_PROVIDERS[provider]
    if not module.is_configured():
        return _result(False, "%s is not set up. Enter what is missing and save." % module.NAME,
                       "not_configured")
    model = model or default_model(provider)
    try:
        if provider == "ollama":
            return _test_ollama(model)
        answer = ask(provider, [{"role": "user", "content": "Answer with the word ready."}], model)
    except ProviderError as exc:
        return _result(False, exc.message, exc.code, model=model)
    return _result(True, "%s answered with the model %s." % (module.NAME, answer.model or model),
                   model=answer.model or model)


def _test_ollama(model):
    """Look for the model in the list: loading it for an answer can take minutes."""
    settings = provider_settings("ollama")
    forget_model_list("ollama")
    try:
        models = MODEL_PROVIDERS["ollama"].list_models()
    except ProviderError as exc:
        remember("ollama", settings, Contact(False, exc.message, exc.code))
        raise
    installed = model in models or model + ":latest" in models
    message = ("Ollama answered, and the model %s is installed." % model if installed else
               "Ollama answered, but the model %s is not installed. Choose another model, or run: "
               "ollama pull %s" % (model, model))
    code = None if installed else "model_missing"
    remember("ollama", settings, Contact(installed, message, code,
                                           details={"only_listed": True}))
    return _result(installed, message, code, model=model, models=models)


def _test_azure_safety():
    config = azure_content_safety.read_config()
    problem = azure_content_safety.setup_problem(config)
    if problem:
        return _result(False, problem + ". Enter the key and the endpoint and save.", "not_configured")
    answer = azure_content_safety.scan([{"role": "user", "content": TEST_TEXT}], config)
    if answer.get("error"):
        return _result(False, answer["error"], "call_failed")
    return _result(True, "Azure AI Content Safety answered both checks.")
