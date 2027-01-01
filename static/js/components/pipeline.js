// The guard pipeline: the stages a request goes through, and where it stopped.
// A stage is {id, kind, name, role, status, badge?, ms?}. Styles: css/components/pipeline.css.

import { announce, el, prefersReducedMotion } from "../core/dom.js";
import { formatMs } from "../core/format.js";
import { icon } from "./icons.js";
import { messagePanel, pill } from "./status.js";

// state: done = the stage ran, off = it did not run, running and waiting = not finished.
// stops: the request goes no further.
const STATUS = Object.freeze({
  prompt: { label: "Sent", tone: "neutral", state: "done" },
  pass: { label: "Passed", tone: "ok", icon: "check", state: "done" },
  run: { label: "Answered", tone: "ok", icon: "check", state: "done" },
  ok: { label: "Received", tone: "ok", icon: "check", state: "done" },
  mask: { label: "Masked", tone: "info", icon: "masked", state: "done" },
  detect: { label: "Detected", tone: "warn", icon: "alert", state: "done" },
  unknown: { label: "Unknown", tone: "warn", icon: "help", state: "done" },
  block: { label: "Blocked", tone: "bad", icon: "blocked", state: "done", stops: true },
  error: { label: "Failed", tone: "warn", icon: "error", state: "done", stops: true, failed: true },
  skip: { label: "Skipped", tone: "neutral", state: "off" },
  off: { label: "Off", tone: "neutral", icon: "off", state: "off" },
  running: { label: "Running", tone: "neutral", state: "running" },
  waiting: { label: "Waiting", tone: "neutral", state: "waiting" },
});

export const STAGE_STATUSES = Object.freeze(Object.keys(STATUS));
const KIND_ICON = { user: "user", guard: "guard", gateway: "gateway", llm: "llm", tool: "tool", document: "document" };
const STEP_MS = 380;

/** How a stage is shown. `badge` is another status name or the words to show. */
export function stageLook({ status, badge }) {
  const look = Object.hasOwn(STATUS, String(status)) ? STATUS[status] : STATUS.unknown;
  if (!badge || badge === status) return look;
  return { ...look, label: Object.hasOwn(STATUS, String(badge)) ? STATUS[badge].label : String(badge) };
}

/** Index of the stage that stopped the request, or -1. */
export const stopIndex = (stages) => stages.findIndex((stage) => stageLook(stage).stops);

/**
 * A pipeline that can be updated while a run is going on.
 * @param {object[]} stages
 * @param {{onOpen?: (id: string) => void, label?: string}} [options] onOpen makes every stage that ran a button
 * @returns {{element: HTMLElement, setStage: (id: string, change: object) => void, play: Function, stop: () => void}}
 */
export function createPipeline(stages, { onOpen, label = "Request path" } = {}) {
  let current = stages.map((stage) => ({ ...stage }));
  let timers = [];
  const list = el("ol", { class: "gp-pipe", "aria-label": label });
  const element = el("div", { class: "gp" }, list);

  const draw = (stage, isLast) => {
    const look = stageLook(stage);
    const canOpen = onOpen && look.state === "done";
    const node = el(canOpen ? "button" : "div",
      canOpen ? { class: "gp-node", type: "button", title: "Show details", onclick: () => onOpen(stage.id) } : { class: "gp-node" },
      el("span", { class: "gp-chip" }, icon(KIND_ICON[stage.kind] || "user")),
      el("span", { class: "gp-name" }, stage.name),
      el("span", { class: "gp-role" }, stage.role),
      badgeOf(look),
      el("span", { class: "gp-time" }, stage.ms === undefined || stage.ms === null ? "" : formatMs(stage.ms)));
    const passed = look.state === "done" && !look.stops;
    return el("li", { class: `gp-stage tone-${look.tone}${look.stops ? " is-stop" : ""}`, dataset: { stage: stage.id, state: look.state } },
      node, !isLast && el("span", { class: `gp-link${passed ? " is-passed" : ""}`, "aria-hidden": "true" }));
  };
  const replace = (index) => {
    const old = list.children[index];
    const fresh = draw(current[index], index === current.length - 1);
    const hadFocus = old.contains(document.activeElement);
    old.replaceWith(fresh);
    if (hadFocus) fresh.querySelector("button")?.focus();
    // Draw the line on the next frame, so that it is seen growing.
    const link = fresh.querySelector(".gp-link.is-passed");
    if (link && !old.querySelector(".gp-link.is-passed")) {
      link.classList.remove("is-passed");
      link.getBoundingClientRect();
      link.classList.add("is-passed");
    }
  };
  const stop = () => {
    timers.forEach(clearTimeout);
    timers = [];
  };
  list.append(...current.map((stage, i) => draw(stage, i === current.length - 1)));

  return {
    element,
    stop,
    setStage(id, change) {
      const index = current.findIndex((stage) => stage.id === id);
      if (index < 0) return;
      current[index] = { ...current[index], ...change };
      replace(index);
    },
    /** Show the result stage by stage up to the one that stopped it, then call `done`. */
    play(result, done) {
      stop();
      const finish = () => {
        current = result.map((stage) => ({ ...stage }));
        list.replaceChildren(...current.map((stage, i) => draw(stage, i === current.length - 1)));
        done?.();
      };
      if (prefersReducedMotion()) { finish(); return; }
      current = result.map((stage) => ({ ...stage, status: "waiting", badge: null, ms: null }));
      list.replaceChildren(...current.map((stage, i) => draw(stage, i === current.length - 1)));
      const stopped = stopIndex(result);
      const last = stopped < 0 ? result.length - 1 : stopped;
      for (let i = 0; i <= last; i++) {
        timers.push(setTimeout(() => {
          if (i === last) { finish(); return; }
          current[i] = { ...result[i] };
          replace(i);
        }, STEP_MS * (i + 1)));
      }
    },
  };
}

const badgeOf = (look) => {
  const badge = pill(look.label, look);
  badge.classList.add("gp-badge");
  return badge;
};

const PANEL_ICON = { ok: "check", bad: "blocked", warn: "alert", info: "info", neutral: "off" };
// Text, or a list of texts and {b: "bold text"}
const richText = (parts) => [parts].flat().map((part) => (part && typeof part === "object" && "b" in part ? el("b", {}, part.b) : part));

/**
 * Draw a finished run into `root`: the animated pipeline, then the verdict under it.
 * @param {HTMLElement|null} root its content is replaced; null only builds the element
 * @param {object[]} stages
 * @param {{tone: string, title: string, desc: string|Array}|HTMLElement|null} verdict
 * @param {(id: string) => void} [onOpen]
 * @returns {HTMLElement} call .stop() on it to cancel the animation
 */
export function renderStagePipeline(root, stages, verdict, onOpen) {
  const pipeline = createPipeline(stages, { onOpen });
  const { element } = pipeline;
  element.stop = pipeline.stop;
  root?.firstElementChild?.stop?.();
  root?.replaceChildren(element);
  pipeline.play(stages, () => {
    if (!verdict) return;
    const panel = verdict instanceof Node ? verdict
      : messagePanel({ tone: verdict.tone, icon: PANEL_ICON[verdict.tone] || "info", title: verdict.title, text: richText(verdict.desc) });
    element.append(panel);
    announce(panel.textContent);
  });
  return element;
}
