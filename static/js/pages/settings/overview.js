// The block on top: does everything a demo needs work, and if not, what comes next?

import { icon } from "../../components/icons.js";
import { pill, wholeNames } from "../../components/status.js";
import { el, qs, setBusy } from "../../core/dom.js";
import { lookOf } from "../../domain/readiness.js";
import { isAboutProject, otherModel, splitMessage, summary, testsOnTop } from "./words.js";

const PARTS = ["guard", "project_mode", "model"];

/**
 * @param {HTMLElement} root #readiness, with the facts the server knew when it made the page
 * @param {{nameOf: (service: string) => string, onTest: (services: string[]) => void, onRetry: () => void}} options
 */
export function createOverview(root, { nameOf, onTest, onRetry }) {
  const head = qs(".needs__head > div", root);
  const title = qs(".needs__headline", root);
  const lead = qs(".needs__lead", root);
  let services = [];
  const button = el("button", { class: "btn", type: "button", hidden: true, onclick: () => onTest(services) }, icon("plug"), el("span"));
  const retry = el("button", { class: "btn", type: "button", hidden: true, onclick: onRetry }, icon("refresh"), "Try again");
  qs(".needs__action", root).append(button, retry);

  return {
    /** @param {string[]} busy the services that are tested now */
    update(readiness, busy) {
      const said = summary(readiness);
      head.className = `needs__said tone-${said.tone}`;
      head.querySelector(":scope > .icon")?.remove();
      head.prepend(icon(said.icon, { large: true }));
      title.textContent = said.title;
      lead.textContent = said.text;
      retry.hidden = true;

      const tests = testsOnTop(readiness, nameOf);
      services = tests.services;
      button.hidden = !services.length;
      button.lastElementChild.textContent = tests.label;
      setBusy(button, services.some((service) => busy.includes(service)));

      const other = otherModel(readiness);
      for (const id of PARTS) {
        const check = readiness.checks.find((candidate) => candidate.id === id);
        qs(`[data-need=${id}]`, root).replaceChildren(...cell(check, id === "model" && other, nameOf));
      }
    },

    /** The facts of the server stay. They say what is entered, and nothing about what works. */
    fail(message) {
      lead.textContent = `The state of the connections could not be read. ${message}`;
      retry.hidden = false;
    },
  };
}

function cell(check, other, nameOf) {
  const name = { guard: "AI Guardrails", project_mode: "Policy", model: check.service && `Model: ${nameOf(check.service)}` }[check.id];
  const { action } = check;
  const field = check.id === "guard" && isAboutProject(check.code) ? "project_id" : null;
  const { text, tone, icon: symbol } = lookOf(check);
  return [
    el("p", { class: "needs__title" }, name, pill(text, { tone, icon: symbol })),
    el("p", { class: "needs__text" }, wholeNames(splitMessage(check.message).reason), action?.kind === "portal" && ` ${action.text}.`),
    (action?.kind === "settings" || other) && el("p", { class: "needs__links" },
      action?.kind === "settings" && el("a", { href: `#${action.service}`, dataset: field ? { field } : {} }, action.text),
      other && el("a", { href: "#default-model", dataset: { use: other } }, `Use ${nameOf(other)} instead`)),
  ].filter(Boolean);
}
