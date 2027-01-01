// The way to a first live scan, for an app without a key for AI Guardrails.

import { el } from "../../core/dom.js";
import { pill } from "../../components/status.js";

// A provider is set up when nothing is missing. An Ollama address is always there, so that one
// only counts once it has answered.
const isSetUp = ([id, check]) => (id === "ollama" ? check.state === "ready" : check.state !== "missing");

/** The name of the model providers that are set up. */
export const readyProviders = (readiness) => Object.entries(readiness?.providers ?? {}).filter(isSetUp).map(([, check]) => check.name.replace(/^Model: /, ""));

function step(number, title, text, { link = null, done = null } = {}) {
  return el("li", { class: "first-step" },
    el("span", { class: "first-step__number num", "aria-hidden": "true" }, number),
    el("div", { class: "first-step__body" },
      el("h3", {}, title), done && pill(done, { tone: "ok", icon: "check" }),
      el("p", {}, text),
      link && el("a", { class: `btn btn--sm${link.isMain ? " btn--primary" : ""}`, href: link.href }, link.text)));
}

/** @param {object|null} readiness the answer of /api/readiness */
export function startSteps(readiness) {
  const providers = readyProviders(readiness);
  return el("ol", { class: "first-steps" },
    step(1, "Add a key for AI Guardrails", "Create an API key in the AI Guardrails portal and paste it in the settings. Without it nothing can be scanned.",
      { link: { href: "/settings#guardrails", text: "Add the key", isMain: true } }),
    step(2, "Add a model", providers.length ? "It writes the replies. You can add more providers in the settings."
      : "A key for OpenAI, Azure OpenAI, Gemini or Anthropic, or the address of an Ollama server. Run all works without a model.",
    { done: providers.length ? `Set up: ${providers.join(", ")}` : null, link: { href: "/settings#openai", text: providers.length ? "Change the model" : "Set up a model" } }),
    step(3, "Test, then send", "Come back here and press Test at the top of the page. Then choose a scenario on the left and press Send."));
}
