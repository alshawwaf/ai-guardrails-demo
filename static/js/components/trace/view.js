// A whole run in the page: the path with its times, the verdict, the texts and the evidence.
// Used by the playground and by the page of one run. Styles: css/components/trace.css.

import { announce, bringIntoView, el, uniqueId } from "../../core/dom.js";
import { formatMs } from "../../core/format.js";
import { verdictInfo } from "../../domain/verdicts.js";
import { icon } from "../icons.js";
import { createPipeline } from "../pipeline.js";
import { callout, failureText, pill, verdictPanel } from "../status.js";
import { evidence } from "./evidence.js";
import { textFlow } from "./flow.js";
import { canInspect, openInspect } from "./inspect.js";
import { pipelineStages } from "./stages.js";
import { failureHelp, outcomeInfo, timesOf, verdictLines } from "./words.js";

/** Where the time went, as a bar and in words. */
export function timeBar(trace) {
  const times = timesOf(trace);
  if (!times) return null;
  const parts = [["scans", "Scans", times.scans], ["model", "Model", times.model], ["other", "This app", times.other]].filter(([, , ms]) => ms > 0);
  const bar = el("div", { class: "time-bar", "aria-hidden": "true" }, parts.map(([id, , ms]) => {
    const part = el("span", { class: "time-bar__part", dataset: { part: id } });
    part.style.setProperty("flex-grow", String(ms));
    return part;
  }));
  return el("div", { class: "times" },
    el("p", { class: "times__total" }, "Total ", el("b", { class: "num" }, formatMs(times.total))),
    bar,
    el("ul", { class: "times__parts" }, parts.map(([id, name, ms]) => el("li", { dataset: { part: id } }, `${name} `, el("span", { class: "num" }, formatMs(ms))))));
}

/** The label every sample has to carry. */
export function sampleNote(trace) {
  return trace.sample ? callout("info", trace.sample.label, el("p", {}, trace.sample.note)) : null;
}

/** How the run compares with what its scenario expects. */
export function outcomeLine(trace) {
  const info = outcomeInfo(trace.scenario);
  return info && el("p", { class: "outcome" }, pill(info.label, info), el("span", {}, info.text));
}

/** For a run that failed: the reason and the next step. */
export function failureView(trace) {
  const help = failureHelp(trace);
  return help && callout("warn", "What to do next",
    el("p", {}, help.text),
    help.link && el("p", {}, el("a", { href: help.link.href }, help.link.label)),
    failureText(help.message, { class: "small muted" }));
}

/**
 * @param {object} trace
 * @param {{animate?: boolean, revealed?: boolean, onShown?: () => void}} [options] `animate` plays the path before the
 *   verdict appears, `revealed` shows the hidden part of a document at once
 * @returns {{element: HTMLElement, stop: () => void}}
 */
export function createTraceView(trace, { animate = false, revealed = false, onShown } = {}) {
  const inspect = (part) => openInspect(trace, part);
  const openable = new Set(trace.stages.filter((stage) => stage.request).map((stage) => stage.id));
  const flow = textFlow(trace, { onWithheld: () => inspect("withheld"), revealed });
  const openStage = (id) => {
    if (openable.has(id)) { inspect(id); return; }
    const step = flow.querySelector(`[data-step="${id === "delivered" ? "delivered" : "input"}"]`);
    step.focus({ preventScroll: true });
    bringIntoView(step, "center");
  };

  const stages = pipelineStages(trace);
  const pipeline = createPipeline(stages, { onOpen: openStage });
  const info = verdictInfo(trace.verdict);
  const lines = verdictLines(trace) ?? [info.text];
  const verdict = verdictPanel(trace.verdict, { text: lines.map((line) => el("span", { class: "trace__line" }, line)) });
  const evidenceId = uniqueId("evidence");
  const rest = el("div", { class: "trace__rest", hidden: animate },
    el("div", { class: "trace__verdict" }, verdict, outcomeLine(trace)),
    failureView(trace),
    flow,
    el("section", { class: "stack", "aria-labelledby": evidenceId },
      el("div", { class: "cluster cluster--between" },
        el("h3", { id: evidenceId }, "Evidence"),
        canInspect(trace) && el("button", { class: "btn btn--sm", type: "button", "aria-keyshortcuts": "I", onclick: () => inspect() }, icon("search"), "Inspect requests and answers")),
      evidence(trace)));
  const element = el("div", { class: "trace", dataset: { verdict: info.id } },
    sampleNote(trace),
    el("div", { class: "trace__path" }, pipeline.element, timeBar(trace)),
    rest);

  if (animate) {
    pipeline.play(stages, () => {
      rest.hidden = false;
      announce([`${info.label}.`, ...lines].join(" "));
      onShown?.(verdict);
    });
  }
  return { element, stop: pipeline.stop };
}
