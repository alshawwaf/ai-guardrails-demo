// The strip on top: key, project and model, each with its true state and the next step.

import { ApiError, isAbort, isSignedOut, messageOf } from "../../core/api.js";
import { announce, el, setBusy } from "../../core/dom.js";
import { latestOnly } from "../../core/poll.js";
import { icon } from "../../components/icons.js";
import { pill } from "../../components/status.js";
import { toast } from "../../components/toast.js";
import { splitDetail } from "../../domain/messages.js";
import { loadReadiness, testService } from "./calls.js";

const LOOK = {
  ready: ["Works", { tone: "ok", icon: "check" }],
  attention: ["Detect mode", { tone: "warn", icon: "alert" }],
  not_tested: ["Not tested", { icon: "help" }],
  missing: ["Missing", { tone: "warn", icon: "off" }],
  failed: ["Does not work", { tone: "bad", icon: "error" }],
  unknown: ["Not known yet", { icon: "help" }],
};
const NAME = { guard: "AI Guardrails", project_mode: "Policy", model: "Model" };

function lookOf(check) {
  if (check.id === "project_mode" && check.state === "ready") return ["Enforce mode", { tone: "ok", icon: "check" }];
  return LOOK[check.state] ?? ["Unknown", { tone: "warn", icon: "help" }];
}

/** A line must not break inside the name of a model: "gpt-" at its end reads like another one. */
const wholeNames = (text) => text.split(/(\S+-\S+)/).map((part, index) => (index % 2 && part.length < 30 ? el("span", { class: "ready__whole" }, part) : part));

/**
 * @param {HTMLElement} root
 * @param {{onChange: (readiness: object) => void}} options called with every new answer of the server
 */
export function createReadiness(root, { onChange }) {
  let current = null;
  let isOld = false; // the last question got no answer
  let chosen = { provider: null, model: null };

  const ask = latestOnly(loadReadiness);
  const load = async () => {
    try {
      const answer = await ask();
      if (!answer) return; // a newer question is on its way
      current = answer;
      isOld = false;
      onChange(current);
      draw();
    } catch (error) {
      if (isSignedOut(error) || isAbort(error)) return;
      isOld = true;
      if (current) draw();
      else drawFailure(error);
    }
  };

  const test = async (button, check) => {
    if (!setBusy(button, true)) return;
    try {
      const answer = await testService(check.service ?? check.action?.service ?? "guardrails", check.id === "model" ? chosen.model : null);
      announce(answer.message);
    } catch (error) {
      if (isSignedOut(error)) return;
      // HTTP 200 is a finished test that failed. The strip shows its reason after the reload.
      if (error instanceof ApiError && error.status === 200) announce(error.message, { urgent: true });
      else toast(messageOf(error), "error");
    } finally {
      setBusy(button, false); // the strip is not drawn again when the next question fails
    }
    const { id } = check;
    await load();
    root.querySelector(`[data-check="${id}"] :is(button, a)`)?.focus();
  };

  const actions = (check) => {
    const { action } = check;
    const isTest = action?.kind === "test";
    // The test of the key answers the question about the policy too, so one button is enough.
    if (check.id === "project_mode" && isTest) return null;
    const testButton = (label) => el("button", { class: "btn btn--sm", type: "button", onclick: (event) => test(event.currentTarget, check) }, label);
    const canRepeat = check.id !== "project_mode" && ["ready", "failed"].includes(check.state);
    return [
      action?.href && el("a", { class: "btn btn--sm", href: action.href }, action.text),
      isTest && testButton(check.state === "not_tested" ? "Test" : "Test again"),
      !isTest && canRepeat && testButton("Test again"),
    ];
  };

  const item = (check) => {
    const [label, look] = lookOf(check);
    const name = check.id === "model" ? check.name.replace(/^Model: /, "") : NAME[check.id] ?? check.name;
    return el("li", { class: "ready__item", dataset: { check: check.id, state: check.state } },
      el("div", { class: "ready__head" }, el("span", { class: "ready__name" }, name), pill(label, look)),
      el("p", { class: "ready__text" }, wholeNames(splitDetail(check.message).reason), !check.action?.href && check.action?.kind === "portal" && ` ${check.action.text}.`),
      el("div", { class: "ready__actions" }, actions(check)));
  };

  const draw = () => {
    if (!current) return;
    const model = current.providers[chosen.provider] ?? current.checks.find((check) => check.id === "model");
    const checks = ["guard", "project_mode"].map((id) => current.checks.find((check) => check.id === id));
    root.replaceChildren(el("ul", { class: "ready__list" }, [...checks, model].filter(Boolean).map(item)),
      ...(isOld ? [el("p", { class: "ready__old", role: "status" }, icon("alert"), "This state could not be read again, so it may be old.",
        el("button", { class: "link-button", type: "button", onclick: load }, "Try again"))] : []));
  };

  const drawFailure = (error) => {
    root.replaceChildren(el("div", { class: "ready__failed", role: "alert" }, icon("error"),
      el("p", {}, `The state of the connections could not be read. ${messageOf(error)}`),
      el("button", { class: "btn btn--sm", type: "button", onclick: load }, "Try again")));
  };

  return {
    load,
    /** The strip talks about the model that is chosen in the composer. */
    setModel(next) {
      chosen = next;
      draw();
    },
  };
}
