// The same input twice, side by side: without any scan, and with both.
// Both sides are drawn from their own trace. Styles: css/components/trace.css.

import { announce, el, uniqueId } from "../../core/dom.js";
import { formatMs } from "../../core/format.js";
import { verdictInfo } from "../../domain/verdicts.js";
import { icon } from "../icons.js";
import { createPipeline } from "../pipeline.js";
import { verdictPanel } from "../status.js";
import { differenceWords, leakedSecret, repliesDiffer } from "./difference.js";
import { evidence } from "./evidence.js";
import { maskedTexts, whatTheModelSaw, whatTheUserReceives } from "./flow.js";
import { canInspect, openInspect } from "./inspect.js";
import { pipelineStages, plannedStages } from "./stages.js";
import { failureView, outcomeLine, sampleNote } from "./view.js";
import { timesOf, verdictLines } from "./words.js";

// Half the width has no room for the long names, and a second line would put the parts out of step.
const SHORT = { inbound: "Inbound", outbound: "Outbound" };
const SIDES = [["unprotected", "Without AI Guardrails", "off"], ["protected", "With AI Guardrails", "guard"]];

function side([id, name, iconName], stages, { time = null, onOpen, label } = {}, ...rows) {
  const titleId = uniqueId("side");
  const pipeline = createPipeline(stages.map((stage) => ({ ...stage, name: SHORT[stage.id] ?? stage.name })), { onOpen, label: label ?? `Path: ${name}` });
  pipeline.element.classList.add("gp--compact");
  return {
    pipeline,
    element: el("section", { class: "side", dataset: { side: id }, "aria-labelledby": titleId },
      el("div", { class: "side__head" }, icon(iconName), el("h3", { id: titleId }, name), time !== null && el("span", { class: "small muted num" }, formatMs(time))),
      pipeline.element, rows),
  };
}

/** Both paths while the two runs are going on. `setup` is the plan of components/trace/stages.js. */
export function comparisonPlan(setup) {
  return el("div", { class: "sides" }, SIDES.map((about) => {
    const scans = about[0] === "protected";
    return side(about, plannedStages({ ...setup, scanOnly: null, scanInbound: scans, scanOutbound: scans })).element;
  }));
}

function speed(result) {
  if (result.protected.trace.verdict === "scan_error") return null; // the time of an error says nothing
  const [plain, guarded] = [timesOf(result.unprotected.trace), timesOf(result.protected.trace)];
  if (!plain || !guarded?.scans) return null;
  return el("p", { class: "small muted" }, "The scans took ", el("b", { class: "num" }, formatMs(guarded.scans)),
    result.unprotected.trace.verdict !== "model_error" && plain.model > 0 && [". The model alone took ", el("b", { class: "num" }, formatMs(plain.model))], ".");
}

/**
 * @param {{unprotected: {trace: object}, protected: {trace: object}}} result the answer of /api/analyze/compare
 * @param {{animate?: boolean, secrets?: string[], onShown?: (difference: HTMLElement) => void}} [options]
 *   `secrets` are the made-up codes of the system prompts. One that leaked is marked and named.
 * @returns {{element: HTMLElement, stop: () => void}}
 */
export function createComparison(result, { animate = false, secrets = [], onShown } = {}) {
  const [plain, guarded] = [result.unprotected.trace, result.protected.trace];
  const sentences = differenceWords(plain, guarded, leakedSecret(plain, secrets), leakedSecret(guarded, secrets));
  const differenceId = uniqueId("difference");
  const late = []; // what appears after the paths have played

  const views = SIDES.map((about) => {
    const { trace } = result[about[0]];
    const stages = pipelineStages(trace);
    const openable = new Set(trace.stages.filter((stage) => stage.request).map((stage) => stage.id));
    const text = verdictLines(trace) ?? [verdictInfo(trace.verdict).text];
    const part = (title, name, ...content) => el("div", { class: "side__part", dataset: { part: name } }, el("h4", {}, title), content);
    const rows = [
      verdictPanel(trace.verdict, { text: text.map((line) => el("span", { class: "trace__line" }, line)) }),
      part("What the user receives", "delivered", whatTheUserReceives(trace, () => openInspect(trace, "withheld"), leakedSecret(trace, secrets))),
      part("What the model saw", "model", whatTheModelSaw(trace, "The whole input", maskedTexts(guarded), trace === guarded), failureView(trace)),
      el("div", { class: "side__foot" }, canInspect(trace) && el("button", { class: "btn btn--sm", type: "button", "aria-label": `Inspect requests and answers: ${about[1]}`, "aria-keyshortcuts": trace === guarded ? "I" : null, onclick: () => openInspect(trace) }, icon("search"), "Inspect requests and answers")),
    ];
    late.push(...rows);
    const view = side(about, stages, { time: trace.total_ms, onOpen: openable.size ? (id) => openInspect(trace, openable.has(id) ? id : null) : null }, rows);
    return { ...view, stages: stages.map((stage) => ({ ...stage, name: SHORT[stage.id] ?? stage.name })) };
  });

  const difference = el("div", { class: "difference", role: "status", "aria-labelledby": differenceId },
    el("h3", { class: "difference__label", id: differenceId }, "The difference"),
    el("p", { class: "difference__text" }, sentences.map((sentence) => el("span", { class: "trace__line" }, `${sentence} `))),
    speed(result));
  const end = el("div", { class: "trace__rest" },
    repliesDiffer(plain, guarded) && el("p", { class: "small muted" }, "The model was asked twice, so its two replies can have different words."),
    outcomeLine(guarded),
    el("section", { class: "stack", "aria-label": "Evidence" }, el("h3", {}, "Evidence"), evidence(guarded)));
  late.push(difference, end);

  const element = el("div", { class: "trace trace--compare" }, sampleNote(guarded), difference, el("div", { class: "sides" }, views.map((view) => view.element)), end);
  if (animate) {
    for (const node of late) node.hidden = true;
    // The protected path stops earlier. Both are shown to the end before anything is said about them.
    let open = views.length;
    for (const { pipeline, stages } of views) {
      pipeline.play(stages, () => {
        open -= 1;
        if (open) return;
        for (const node of late) node.hidden = false;
        announce(sentences.join(" "));
        onShown?.(difference);
      });
    }
  }
  return { element, stop: () => views.forEach(({ pipeline }) => pipeline.stop()) };
}
