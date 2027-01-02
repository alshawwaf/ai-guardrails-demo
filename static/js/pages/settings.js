// Settings: one form, one pane per service. All panes stay in the page, so Save sends every
// field. The open pane is in the address (#openai), also after saving.
//
// The server makes the page with what is entered. This script adds what is known to work.

import { icon } from "../components/icons.js";
import { pill } from "../components/status.js";
import { initTabs } from "../components/tabs.js";
import { api, ApiError, isSignedOut, messageOf } from "../core/api.js";
import { announce, qs, qsa } from "../core/dom.js";
import { readPref, writePref } from "../core/store.js";
import { createConnection } from "./settings/connection.js";
import { createDefaultModel } from "./settings/default-model.js";
import { createOverview } from "./settings/overview.js";
import { lookOf } from "../domain/readiness.js";
import { splitMessage } from "./settings/words.js";

const DEFAULT_MODEL = "default-model";
// "Save and test": the test to run once the saved page is back.
const TEST_AFTER_SAVE = "settings_test";

export function init() {
  const form = qs(".settings-form");
  const tablist = qs("[role=tablist]", form);
  const defaultModel = createDefaultModel(form);
  const isSaved = forgetSavedNotice();

  const remember = (pane) => {
    history.replaceState(null, "", `#${pane}`);
    // The browser keeps the #part of the address when the server redirects after Save.
    form.action = `${form.action.split("#")[0]}#${pane}`;
    if (pane === DEFAULT_MODEL) defaultModel.load();
  };
  const tabs = initTabs(tablist, {
    onChange: (tab) => {
      remember(tab.dataset.pane);
      // On a phone the list is a scrolling row. scrollIntoView would also move the page.
      tablist.scrollLeft = tab.offsetLeft - (tablist.clientWidth - tab.offsetWidth) / 2;
    },
  });
  const openFromAddress = () => tabs.select(`tab-${window.location.hash.slice(1)}`);
  window.addEventListener("hashchange", openFromAddress);
  openFromAddress();

  // A link to a pane also works when that pane is open, and leads to its first field.
  document.addEventListener("click", (event) => {
    const link = event.target.closest("main a[href^='#']");
    const pane = link?.hash.slice(1);
    if (!pane || !document.getElementById(`tab-${pane}`)) return;
    event.preventDefault();
    tabs.select(`tab-${pane}`);
    if (link.dataset.use) defaultModel.choose(link.dataset.use);
    (document.getElementById(link.dataset.field) ?? qs(`#pane-${pane} :is(input, select)`)).focus();
  });

  // The browser cannot show a message on a field in a hidden pane and would stop Save without a
  // word. "invalid" fires first: open the pane of the first wrong field. It does not bubble.
  let shown = false;
  form.addEventListener("invalid", (event) => {
    const pane = event.target.closest(".sp-pane");
    if (shown || !pane) return;
    shown = true;
    tabs.select(`tab-${pane.dataset.pane}`);
    setTimeout(() => { shown = false; }, 0);
  }, true);

  // After a refused save: the page would stay on another pane, with nothing to see of the wrong field.
  const wrong = qsa("[aria-invalid=true]", form);
  for (const field of wrong) field.addEventListener("input", () => field.removeAttribute("aria-invalid"), { once: true });
  if (wrong.length) {
    tabs.select(`tab-${wrong[0].closest(".sp-pane").dataset.pane}`);
    wrong[0].focus({ preventScroll: true }); // the reason is on top of the page
  }

  const connections = watchConnections(form);
  watchChanges(form, connections.setEdits);
  connections.load();
  const testNow = readPref(TEST_AFTER_SAVE, sessionStorage);
  writePref(TEST_AFTER_SAVE, null, sessionStorage);
  if (isSaved && testNow) connections.testPane(testNow);
}

/** True right after a save. A reload must not say "saved" again. */
function forgetSavedNotice() {
  const address = new URL(window.location.href);
  if (address.searchParams.get("saved") !== "1") return false;
  history.replaceState(null, "", address.pathname + address.hash);
  return true;
}

/** What is known about each connection: the block on top, the pills, and the box in every pane. */
function watchConnections(form) {
  const panes = qsa(".sp-pane", form).map((pane) => pane.dataset.pane);
  const nameOf = (service) => qs(`#tab-${service} .settings-tabs__name`).textContent;
  const stateOnPage = (service) => qs(`#tab-${service} .settings-tabs__state`).dataset.entered;
  let readiness = null;
  let edits = new Map();
  const results = new Map(); // service -> the answer of its last test
  const problems = new Map(); // service -> why its test did not run
  const busy = new Set();

  const overview = createOverview(qs("#readiness"), { nameOf, onRetry: load, onTest: (services) => Promise.all(services.map(test)) });
  const boxes = new Map(panes.map((pane) => [pane, createConnection(qs(`[data-check="${pane}"]`, form), {
    onTest: () => test(serviceOf(pane)),
    onSaveAndTest: () => saveAndTest(pane),
  })]));

  function checkOf(service) {
    if (!readiness) return null;
    const policy = readiness.checks.find((check) => check.id === "project_mode");
    const guard = readiness.checks.find((check) => check.id === "guard");
    if (service === "guardrails") return { ...guard, mode: policy.mode, detectors: policy.detectors };
    return Object.values(readiness.providers).find((check) => check.service === service) ?? null;
  }

  /** The default model is tested through its provider. Null until the saved provider is known. */
  function serviceOf(pane) {
    if (pane !== DEFAULT_MODEL) return pane;
    return readiness?.checks.find((check) => check.id === "model").service ?? null;
  }

  function isConfigured(service) {
    const check = checkOf(service);
    if (check) return check.state !== "missing";
    return !["none", "partial"].includes(stateOnPage(service));
  }

  function draw() {
    for (const [pane, box] of boxes) {
      const service = serviceOf(pane);
      box.element.hidden = !service;
      if (!service) continue;
      box.update({
        service, name: nameOf(service), check: checkOf(service), result: results.get(service) ?? null, problem: problems.get(service) ?? null,
        busy: busy.has(service), configured: isConfigured(service), edited: edits.get(pane) ?? "",
      });
      if (pane !== DEFAULT_MODEL) drawState(service);
    }
    if (readiness) overview.update(readiness, [...busy]);
  }

  /** The pill of a pane and the mark in the list: green only for what has worked. */
  function drawState(service) {
    const result = results.get(service);
    const check = checkOf(service) ?? (result && { state: result.ok ? "ready" : result.code === "not_configured" ? "missing" : "failed" });
    // "Missing" is for what a demo needs. Here the words of the server are more exact.
    if (!check || check.state === "missing") return;
    const look = lookOf(check);
    const mark = qs(`#tab-${service} .settings-tabs__state`);
    mark.dataset.state = check.state;
    if (check.state !== "not_tested" || stateOnPage(service) === "address") mark.replaceChildren(...markOf(check.state, look));
    const head = qs(`#pane-${service} .card__head`);
    head.querySelector(".pill")?.remove();
    head.append(pill(look.text, look));
  }

  async function load() {
    try {
      readiness = await api.get("/api/readiness");
    } catch (error) {
      if (!isSignedOut(error)) overview.fail(messageOf(error));
    }
    draw();
  }

  async function test(service) {
    if (!service || busy.has(service)) return;
    busy.add(service);
    problems.delete(service);
    draw();
    try {
      results.set(service, await api.post("/api/settings/test", { service }));
    } catch (error) {
      if (isSignedOut(error)) return;
      // HTTP 200 is a finished test that did not work out.
      if (error instanceof ApiError && error.status === 200) results.set(service, error.data);
      else problems.set(service, messageOf(error));
    }
    await load();
    busy.delete(service);
    draw();
    const result = results.get(service);
    announce(problems.get(service) ?? `${nameOf(service)}: ${splitMessage(result.message).reason}`, { urgent: !result?.ok });
  }

  function saveAndTest(pane) {
    writePref(TEST_AFTER_SAVE, pane, sessionStorage);
    form.requestSubmit();
    // A field was refused by the browser: nothing is sent, so nothing is tested either.
    if (!form.checkValidity()) writePref(TEST_AFTER_SAVE, null, sessionStorage);
  }

  return {
    load,
    setEdits(next) { edits = next; draw(); },
    /** Test what a pane is about, after the page was loaded again. */
    async testPane(pane) {
      if (!boxes.has(pane)) return;
      if (!readiness) await load();
      await test(serviceOf(pane));
    },
  };
}

function markOf(state, look) {
  const text = document.createElement("span");
  text.className = "sr-only";
  text.textContent = look.text;
  return state === "not_tested" ? [] : [icon(look.icon), text];
}

/**
 * Say which services have changes that are not saved, and ask before they are lost.
 * @param {(edits: Map<string, "changed"|"removed">) => void} onEdits called with the edited panes
 */
function watchChanges(form, onEdits) {
  const status = document.getElementById("settings-changes");
  const fields = () => [...form.elements].filter((field) => field.name);
  const isEdited = (field) => {
    if (field.type === "checkbox") return field.checked !== field.defaultChecked;
    if (field.tagName === "SELECT") return [...field.options].some((option) => option.selected !== option.defaultSelected);
    return field.value !== field.defaultValue;
  };
  // After a refused save the page shows values that are not saved and that it cannot tell apart.
  const refused = "refused" in form.dataset;
  const idle = refused ? "These changes are not saved yet." : status.textContent;

  const show = () => {
    const edits = new Map();
    for (const field of fields().filter(isEdited)) {
      const { pane } = field.closest(".sp-pane").dataset;
      if (edits.get(pane) !== "changed") edits.set(pane, field.dataset.clears ? "removed" : "changed");
    }
    const names = [];
    for (const tab of qsa(".sp-item", form)) {
      const on = edits.has(tab.dataset.pane);
      tab.classList.toggle("is-edited", on);
      if (on) names.push(tab.querySelector(".settings-tabs__name").textContent);
    }
    const text = names.length && !refused ? `Not saved yet: ${names.join(", ")}.` : idle;
    if (status.textContent !== text) status.textContent = text; // it is read aloud on every change
    onEdits(edits);
  };

  const onChange = (event) => {
    // The server refuses a new key together with its remove box, so offer only one of the two.
    const secret = event.target.dataset.clears && document.getElementById(event.target.dataset.clears);
    if (secret) {
      secret.disabled = event.target.checked;
      if (secret.disabled) secret.value = "";
    }
    show();
  };
  form.addEventListener("input", onChange);
  form.addEventListener("change", onChange);
  show();

  let submitting = false;
  form.addEventListener("submit", () => { submitting = true; });
  window.addEventListener("beforeunload", (event) => {
    if (!submitting && (refused || fields().some(isEdited))) event.preventDefault();
  });
}
