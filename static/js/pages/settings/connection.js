// The box "Connection" of a service: the test of what is saved, and its answer.

import { icon } from "../../components/icons.js";
import { callout, detectorTag, wholeNames } from "../../components/status.js";
import { el, setBusy } from "../../core/dom.js";
import { formatMs, formatWhen } from "../../core/format.js";
import { lookOf } from "../../domain/readiness.js";
import { nextStep, splitMessage, testText } from "./words.js";

/**
 * @param {HTMLElement} root .settings-check
 * @param {{onTest: () => void, onSaveAndTest: () => void}} actions
 * @returns {{element: HTMLElement, update: (facts: object) => void}} facts:
 *   service, name   what is tested. For the default model this is its provider
 *   check           its check of /api/readiness, or null
 *   result          the answer of the last test on this page, or null
 *   problem         a sentence when the test itself could not run
 *   busy            a test is running
 *   configured      enough is saved for a test
 *   edited          "", "changed" or "removed": what the form would save for it
 */
export function createConnection(root, { onTest, onSaveAndTest }) {
  const note = el("p", { class: "small muted" });
  const test = el("button", { class: "btn", type: "button", onclick: onTest }, icon("plug"), el("span", {}, "Test"));
  const save = el("button", { class: "btn", type: "button", onclick: onSaveAndTest }, "Save and test");
  const answer = el("div", { class: "settings-check__answer", role: "status" });
  const title = el("h3", { class: "settings-check__title" }, "Connection");
  let shown = "";
  root.replaceChildren(title, note, el("div", { class: "cluster" }, test, save), answer);

  return {
    element: root,
    update(facts) {
      const { service, name, check, result, problem, busy, configured, edited } = facts;
      note.textContent = noteText(facts);
      test.hidden = !configured;
      test.lastElementChild.textContent = result || check?.tested_at ? "Test again" : "Test the connection";
      save.hidden = edited !== "changed";
      setBusy(test, busy);
      // Writing the same answer again would read it aloud again.
      const now = JSON.stringify([service, check, result, problem, busy, configured]);
      if (now === shown) return;
      shown = now;
      answer.replaceChildren(...[answerOf(facts, name)].flat().filter(Boolean));
    },
  };
}

function noteText({ service, name, check, configured, edited }) {
  if (edited === "removed") return "The key is deleted with the next save. Until then, the test uses it.";
  if (!configured) return edited ? "Save first. The test uses what is saved." : `${name} is not set up yet. Enter what is missing and save.`;
  if (edited) return "The test uses what is saved, not your changes.";
  return testText(service, check?.model);
}

function answerOf({ service, check, result, problem, busy, configured }, name) {
  if (busy) return el("p", { class: "small" }, `Waiting for ${name}. This can take a minute.`);
  if (problem) return callout("bad", "The test did not run", el("p", {}, problem));
  if (!configured) return null;
  if (result) {
    return result.ok
      ? worked(splitMessage(result.message).reason, { at: result.tested_at, ms: result.ms, mode: result.mode, detectors: result.detectors, check })
      : failed(result.message, nextStep(service, result.code), result.tested_at);
  }
  if (check?.state === "ready") return worked(check.message, { at: check.tested_at, mode: check.mode, detectors: check.detectors, check });
  if (check?.state === "failed") return failed(check.message, nextStep(service, check.code), check.tested_at);
  return null;
}

function worked(message, { at, ms, mode, detectors, check }) {
  const detect = mode === "detect";
  return [
    callout(detect ? "warn" : "ok", detect ? "Works, but blocks nothing" : lookOf({ ...check, state: "ready" }).text, el("p", {}, wholeNames(message)),
      detect && el("p", {}, "To block attacks, set the project to Enforce in the AI Guardrails portal."), stamp(at, ms)),
    detectors?.length ? el("div", { class: "stack stack--tight" },
      el("p", { class: "small muted" }, "This policy looks for:"),
      el("div", { class: "settings-check__tags" }, detectors.map(detectorTag))) : null,
  ];
}

function failed(message, step, at) {
  const { reason, detail } = splitMessage(message);
  return callout("bad", "Does not work", el("p", {}, reason), step && el("p", {}, step),
    detail && el("details", { class: "settings-check__detail" }, el("summary", {}, "Technical detail"), el("code", {}, detail)), stamp(at));
}

function stamp(at, ms) {
  return at && el("p", { class: "settings-check__stamp" }, `${formatWhen(at)}${ms === undefined ? "" : `, ${formatMs(ms)}`}`);
}
