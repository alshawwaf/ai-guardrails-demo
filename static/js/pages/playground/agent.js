// The agent walk-through: choose how the scripted agent is protected, and watch it step by step.

import { isAbort, isSignedOut, messageOf } from "../../core/api.js";
import { bringIntoView, el, setBusy } from "../../core/dom.js";
import { readPref, writePref } from "../../core/store.js";
import { icon } from "../../components/icons.js";
import { callout } from "../../components/status.js";
import { agentPlan, agentSetup, createAgentView } from "../../components/trace/agent.js";
import { runAgent } from "./calls.js";
import { createChoice } from "./choice.js";
import { runLink } from "./run-link.js";

const PACE = "agent_pace";

/**
 * @param {HTMLElement} root
 * @param {{onStart: () => void, onFinished: (trace: object) => void}} options
 */
export function createAgent(root, { onStart, onFinished }) {
  let script = null;
  let hasKey = null;
  let controller = null;
  let stopView = null;

  const title = el("h2");
  const about = el("p", { class: "muted" });
  const scans = createChoice("Scans by AI Guardrails", [
    ["on", "Every step", "Each step is scanned before it takes effect"],
    ["off", "No scans", "The same agent without protection"],
  ], () => { after.group.disabled = scans.value === "off"; reset(); });
  const after = createChoice("After a block", [
    ["stop", "Stop the agent", "What an app should do"],
    ["continue", "Go on", "Scans the later steps too, to show that each of them is stopped on its own"],
  ], () => reset());
  const pace = createChoice("Show", [
    ["step", "One step at a time", "The next step appears when you press the button"],
    ["all", "All steps", "The steps appear one after the other"],
  ], (value) => writePref(PACE, value));
  if (readPref(PACE) === "all") pace.set("all");
  const start = el("button", { class: "btn btn--primary", type: "button", "aria-keyshortcuts": "S", onclick: () => run() }, icon("play"), "Start the agent");
  const notice = el("div");
  const saved = el("p", { class: "small muted" });
  const place = el("div", { class: "agent__place" });

  const show = (...content) => {
    stopView?.();
    stopView = null;
    place.replaceChildren(...content);
  };
  const label = (text, isPrimary) => {
    start.lastChild.textContent = text;
    start.classList.toggle("btn--primary", isPrimary);
  };
  const reset = () => {
    controller?.abort();
    controller = null;
    setBusy(start, false);
    label("Start the agent", true);
    saved.replaceChildren();
    if (!script) return;
    show(agentPlan(script), el("details", { class: "fold" }, el("summary", {}, "The agent and its tools"), el("div", { class: "fold__body" }, agentSetup(script.system_prompt, script.tools))));
  };

  const run = async () => {
    if (!setBusy(start, true)) return;
    const mine = new AbortController();
    controller = mine;
    onStart();
    saved.replaceChildren(); // not in show(): without motion the last step is there before show() runs
    try {
      const { trace, saved: isSaved } = await runAgent(script.id, { protected: scans.value === "on", after_block: after.value }, mine.signal);
      if (mine.signal.aborted) return;
      const view = createAgentView(trace, {
        animate: true,
        stepwise: pace.value === "step",
        onShown: (top) => {
          requestAnimationFrame(() => bringIntoView(top));
          saved.replaceChildren(isSaved === false ? "This run could not be saved in Logs." : runLink(trace.id));
          onFinished(trace);
        },
      });
      show(view.element);
      stopView = view.stop;
      label("Run it again", false); // the next button to press is in the steps
      if (pace.value === "step") place.querySelector(".steps__next button")?.focus({ preventScroll: true });
    } catch (error) {
      if (isAbort(error) || isSignedOut(error)) return;
      show(callout("bad", "The agent could not run", el("p", {}, messageOf(error)),
        el("div", {}, el("button", { class: "btn btn--sm", type: "button", onclick: run }, icon("refresh"), "Try again"))));
    } finally {
      if (controller === mine) { controller = null; setBusy(start, false); }
    }
  };

  root.replaceChildren(
    el("div", { class: "agent__head" }, el("div", { class: "result__head" }, title, saved), about),
    el("div", { class: "run-settings agent__settings" }, scans.group, after.group, pace.group, start),
    notice, place);

  return {
    open(next) {
      script = next;
      title.textContent = script.title;
      about.textContent = script.description;
      reset();
    },
    /** Without a key the agent can still run, but only unprotected. */
    setKey(next) {
      if (next === hasKey) return;
      hasKey = next;
      scans.buttons[0].disabled = !hasKey;
      scans.set(hasKey ? "on" : "off");
      after.group.disabled = !hasKey;
      notice.replaceChildren(...(hasKey ? [] : [callout("info", "There is no key for AI Guardrails yet",
        el("p", {}, "You can watch the agent without protection. ", el("a", { href: "/settings#guardrails" }, "Add a key"), " to have every step scanned."))]));
    },
  };
}
