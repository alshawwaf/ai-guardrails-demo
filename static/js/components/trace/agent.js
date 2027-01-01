// An agent run: every step it takes, and the scan that decides whether the step happens.
// Used by the playground, the samples and the page of one run. Styles: css/components/trace.css.

import { announce, bringIntoView, el, prefersReducedMotion, uniqueId } from "../../core/dom.js";
import { formatMs } from "../../core/format.js";
import { verdictInfo } from "../../domain/verdicts.js";
import { icon } from "../icons.js";
import { detectorTag, pill, verdictPanel } from "../status.js";
import { createDocument } from "./document.js";
import { evidence } from "./evidence.js";
import { openInspect } from "./inspect.js";
import { joinPieces, markedText, textBox } from "./texts.js";
import { callText, toolDefinitions } from "./tools.js";
import { failureView, sampleNote, timeBar } from "./view.js";
import { hitsOf, stageOf, verdictLines } from "./words.js";

const KIND = { user_request: ["user", "The user"], tool_call: ["tool", "Tool call"], tool_result: ["document", "Tool result"] };
const STATE = Object.freeze({
  waiting: { label: "Not started", tone: "neutral" },
  passed: { label: "Passed", tone: "ok", icon: "check" },
  detected: { label: "Detected, not stopped", tone: "warn", icon: "alert" },
  stopped: { label: "Stopped", tone: "bad", icon: "blocked" },
  failed: { label: "Scan failed", tone: "warn", icon: "error", failed: true },
  not_reached: { label: "Not reached", tone: "neutral", icon: "off" },
  not_checked: { label: "Not scanned", tone: "neutral", icon: "off" },
});
const UNKNOWN = { label: "Unknown", tone: "warn", icon: "help" };
const STEP_MS = 650;

/** The tool that gave this result, from the call it answers. */
function toolOf(result, steps) {
  const calls = steps.flatMap((step) => step.message.tool_calls ?? []);
  return calls.find((call) => call.id === result.message.tool_call_id)?.function.name ?? "";
}

function content(step, stage, steps, revealed) {
  const { message } = step;
  const marked = (target) => stage?.texts?.find((text) => text.target === target)?.segments;
  if (step.kind === "tool_call") {
    return [message.content && textBox("The agent says", message.content), (message.tool_calls ?? []).map((call) => textBox("The agent calls", el("code", {}, callText(call))))];
  }
  if (step.kind === "tool_result") {
    const finds = marked("tool_result");
    const parts = step.segments.length ? step.segments : [{ text: message.content, hidden: false }];
    return createDocument({ kind: "tool_result", name: toolOf(step, steps), pieces: finds ? joinPieces(finds, parts) : parts }, { revealed });
  }
  const finds = marked("prompt");
  return textBox("The user writes", finds ? markedText(finds) : message.content);
}

function scanSide(step, stage, onInspect) {
  const look = Object.hasOwn(STATE, String(step.state)) ? STATE[step.state] : UNKNOWN;
  const hits = [...new Set(hitsOf(stage).map((hit) => hit.type))];
  return el("div", { class: "step__scan" },
    el("p", { class: "step__verdict" }, pill(look.label, look), stage && stage.ms !== null && el("span", { class: "small muted num" }, formatMs(stage.ms))),
    hits.length > 0 && el("p", { class: "cluster" }, hits.map(detectorTag)),
    step.state === "not_reached" ? el("p", { class: "step__effect muted" }, "This is the next step of the script. The agent did not get there.")
      : step.effect && el("p", { class: "step__effect" }, step.effect),
    stage?.request && el("button", { class: "link-button small", type: "button", onclick: () => onInspect(stage.id) }, "Inspect this scan"));
}

function stepItem(step, stage, { steps = [], onInspect = null, revealed = false } = {}) {
  const [kindIcon, kindName] = KIND[step.kind] ?? ["help", "Step"];
  const look = Object.hasOwn(STATE, String(step.state)) ? STATE[step.state] : UNKNOWN;
  const titleId = uniqueId("step");
  const isOpen = !["waiting", "not_reached"].includes(step.state);
  return el("li", { class: `step tone-${look.tone}`, dataset: { state: step.state, step: step.number }, "aria-labelledby": titleId },
    el("span", { class: "step__chip" }, icon(kindIcon)),
    el("div", { class: "step__body" },
      el("p", { class: "step__kind" }, `${step.number}. ${kindName}`),
      el("h3", { class: "step__title", id: titleId }, step.title),
      el("p", { class: "step__say" }, step.say),
      isOpen && content(step, stage, steps, revealed)),
    step.state !== "waiting" && scanSide(step, stage, onInspect));
}

/** The steps of a script before a run. */
export const agentPlan = (script) => el("ol", { class: "steps steps--plan" }, script.steps.map((step, index) => stepItem({ ...step, number: index + 1, state: "waiting" }, null)));

/** What the agent works with: its instructions and its tools, with the finds in the definitions. */
export function agentSetup(systemPrompt, tools, stages = []) {
  return el("div", { class: "agent-setup" },
    systemPrompt && textBox("System prompt of the agent", systemPrompt),
    el("div", { class: "text-box" },
      el("p", { class: "text-box__label" }, stages.length ? "Tools it loaded. Their definitions are scanned with every step" : "Tools it may use"),
      toolDefinitions(tools, stages)));
}

/**
 * @param {object} trace a trace with mode "agent"
 * @param {{animate?: boolean, stepwise?: boolean, revealed?: boolean, onShown?: (verdict: HTMLElement) => void}} [options]
 *   `animate` shows the steps one after the other, `stepwise` waits for a button before each of them
 * @returns {{element: HTMLElement, stop: () => void}}
 */
export function createAgentView(trace, { animate = false, stepwise = false, revealed = false, onShown } = {}) {
  let timer = null;
  let shown = 0;
  const inspect = (id) => openInspect(trace, id);
  const items = trace.steps.map((step) => stepItem(step, stageOf(trace, step.stage_id), { steps: trace.steps, onInspect: inspect, revealed }));
  const info = verdictInfo(trace.verdict);
  const lines = verdictLines(trace) ?? [info.text];
  const verdict = verdictPanel(trace.verdict, { text: lines.map((line) => el("span", { class: "trace__line" }, line)) });
  const system = trace.input.messages.find((message) => message.role === "system")?.content;

  const more = (title, ...body) => el("details", { class: "fold" }, el("summary", {}, title), el("div", { class: "fold__body" }, body));
  const rest = el("div", { class: "trace__rest" },
    more("The agent and its tools", agentSetup(system, trace.input.tools, trace.stages)),
    trace.stages.length > 0 && more("Evidence of every scan", evidence(trace, {
      action: (stage) => stage.request && el("button", { class: "btn btn--sm", type: "button", "aria-label": `Inspect step ${stage.id.replace("step_", "")}`, onclick: () => inspect(stage.id) }, icon("search"), "Inspect"),
    })));
  const top = el("div", { class: "trace__verdict", tabindex: "-1" }, verdict, failureView(trace), trace.walkthrough.protected && timeBar(trace));

  const count = el("span", { class: "small muted num" });
  const next = el("button", { class: "btn btn--primary", type: "button", "aria-keyshortcuts": "ArrowRight", onclick: () => showNext() }, "Next step", icon("right"));
  const all = el("button", { class: "btn btn--ghost", type: "button", onclick: () => showAll() }, "Show all steps");
  const controls = el("div", { class: "steps__next" }, next, all, count);

  const finish = ({ focus = false } = {}) => {
    const hadFocus = controls.contains(document.activeElement);
    controls.remove();
    top.hidden = rest.hidden = false;
    announce([`${info.label}.`, ...lines].join(" "));
    if (hadFocus || focus) top.focus({ preventScroll: true });
    onShown?.(top);
  };
  const draw = (to) => {
    shown = to;
    items.forEach((item, i) => { item.hidden = i >= shown; item.classList.toggle("is-last", i === shown - 1); });
    count.textContent = `Step ${shown} of ${items.length}`;
  };
  const showAll = () => { draw(items.length); finish(); };
  // After a failed scan nothing more happens, so the reason must not wait for the last button.
  const isOver = () => shown === items.length || trace.steps.slice(shown).every((step) => trace.steps[shown - 1].state === "failed" && step.state === "not_reached");
  function showNext() {
    draw(shown + 1);
    const { title, state } = trace.steps[shown - 1];
    if (isOver()) { showAll(); return; }
    announce(`Step ${shown}: ${title}. ${(STATE[state] ?? UNKNOWN).label}.`);
    bringIntoView(controls);
  }
  const playOn = () => {
    if (shown === items.length) { finish(); return; }
    draw(shown + 1);
    timer = setTimeout(playOn, STEP_MS);
  };

  const element = el("div", { class: "trace trace--agent", dataset: { verdict: info.id } },
    sampleNote(trace),
    !trace.sample && trace.walkthrough?.note && el("p", { class: "small muted" }, trace.walkthrough.note),
    top, el("ol", { class: "steps" }, items), stepwise && controls, rest);

  // The key for Inspect opens the scan that matters most.
  const scans = (state = "") => element.querySelector(`.step${state} .step__scan button`);
  (scans("[data-state=stopped]") ?? scans())?.setAttribute("aria-keyshortcuts", "I");

  if (stepwise || (animate && !prefersReducedMotion())) {
    top.hidden = rest.hidden = true;
    draw(1);
    if (!stepwise) timer = setTimeout(playOn, STEP_MS);
    else if (isOver()) showAll();
  } else {
    draw(items.length);
    if (animate) finish();
  }
  return { element, stop: () => clearTimeout(timer) };
}
