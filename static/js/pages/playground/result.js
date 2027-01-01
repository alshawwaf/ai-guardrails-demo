// The result area: what a run will do, a run that is going on, the finished trace, or why there is none.

import { ApiError, isAbort, isSignedOut, messageOf } from "../../core/api.js";
import { announce, bringIntoView, el } from "../../core/dom.js";
import { formatMs } from "../../core/format.js";
import { icon } from "../../components/icons.js";
import { createPipeline } from "../../components/pipeline.js";
import { emptyState, loadingState } from "../../components/state.js";
import { callout } from "../../components/status.js";
import { plannedStages } from "../../components/trace/stages.js";
import { comparisonPlan, createComparison } from "../../components/trace/compare.js";
import { createTraceView } from "../../components/trace/view.js";
import { analyze, compare } from "./calls.js";
import { runLink } from "./run-link.js";
import { createSamples } from "./samples.js";
import { startSteps } from "./start.js";

// Before a run nothing waits yet, so the path names its parts instead of a status.
const IDLE_BADGE = { input: "Prompt", inbound: "On", model: "Chosen", outbound: "On", delivered: "Reply" };
const idleStages = (setup) => plannedStages(setup).map((stage) => (stage.status === "off" ? stage : { ...stage, status: "waiting", badge: IDLE_BADGE[stage.id] }));

const planOf = (setup, scenario) => ({ ...setup, scanOnly: setup.writtenReply ? scenario?.direction ?? "outbound" : null });

/**
 * @param {HTMLElement} root
 * @param {{secrets: string[], onFinished: (data: object) => void, onSample: (scenarioId: string) => void}} options
 *   onFinished is called after every run that gave a trace, onSample before a sample is opened
 */
export function createResult(root, { secrets, onFinished, onSample }) {
  let controller = null;
  let stopView = null;
  let isIdle = true;
  // Can AI Guardrails scan: "live", "missing" (no key) or "failed". null until the readiness answer.
  let access = null;
  let readiness = null;
  let latest = {}; // the input that is chosen now
  const hasOnlySamples = () => access === "missing" || access === "failed";

  const head = (title, ...tools) => el("div", { class: "result__head" }, el("h2", { id: "result-title" }, title), tools);
  const show = (...content) => {
    stopView?.();
    stopView = null;
    root.classList.remove("is-running");
    root.replaceChildren(...content.filter(Boolean));
  };

  // For a control that is gone: the focus goes to what took its place.
  const focusHead = () => {
    const heading = root.querySelector("h2");
    heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
  };

  const samples = createSamples({
    secrets,
    onChosen: onSample,
    onBusy: () => show(head("Sample runs"), loadingState("Loading the sample")),
    onList: (list, scenario) => { isIdle = true; show(...(scenario || access !== "missing" ? [head("Result"), list] : [head("Start here"), startSteps(readiness), list])); },
    onOpen: (content, { title }) => {
      isIdle = false;
      show(head(title, el("button", { class: "btn btn--sm", type: "button", onclick: () => idle(latest.setup, latest.scenario) }, icon("left"), "All samples")), content);
      focusHead();
      bringIntoView(root, "start");
    },
  });

  const idle = (setup, scenario) => {
    if (controller) return;
    isIdle = true;
    latest = { setup, scenario };
    if (hasOnlySamples()) { samples.list(scenario, access); return; }
    show(head("Result"),
      el("div", { class: "trace__path" }, createPipeline(idleStages(planOf(setup, scenario)), { label: "What a run does" }).element),
      emptyState("No run yet", access === null ? null : "Press Send to see what AI Guardrails finds, what the model sees and what the user receives."));
  };

  /** After a scan that failed: something to show in the meantime. */
  const samplesButton = () => el("button", { class: "btn btn--sm", type: "button", onclick: () => { isIdle = true; samples.list(latest.scenario, "failed"); } }, "Show samples");

  const running = (setup, scenario, isComparison) => {
    const clock = el("span", { class: "num" }, formatMs(0));
    const started = performance.now();
    const timer = setInterval(() => { clock.textContent = formatMs(performance.now() - started); }, 100);
    // The server answers when everything is done, so the page does not claim to know where the run is.
    show(head("Result"),
      isComparison ? el("div", { class: "trace" }, comparisonPlan(setup))
        : el("div", { class: "trace__path is-running" }, createPipeline(plannedStages(planOf(setup, scenario))).element),
      el("div", { class: "running", role: "status" },
        el("span", { class: "spinner", "aria-hidden": "true" }), el("span", {}, isComparison ? "Running both" : "Running"), el("span", { "aria-hidden": "true" }, clock),
        el("button", { class: "btn btn--sm", type: "button", onclick: () => controller?.abort() }, "Stop waiting")));
    root.classList.add("is-running"); // room below, so that it can scroll to the top of the window
    stopView = () => clearInterval(timer);
    bringIntoView(root, "start");
  };

  const finished = (data, isComparison) => {
    // The path is at the top of the window, with the verdict right under it.
    // A comparison starts with its difference, so that on a laptop the two texts are in view as well.
    // Without animation the view is complete before it is on the page, so the scrolling waits for that.
    const options = { animate: true, onShown: (top) => requestAnimationFrame(() => bringIntoView(isComparison ? top : root, "start")) };
    const view = isComparison ? createComparison(data, { ...options, secrets }) : createTraceView(data.trace, options);
    const sides = isComparison ? [data.unprotected, data.protected] : [data];
    const { scenario } = sides.at(-1).trace;
    const title = isComparison ? "Comparison" : "Result";
    show(head(scenario ? `${title}: ${scenario.title}` : title,
      sides.some((side) => side.saved === false) ? el("span", { class: "small muted" }, "This run could not be saved in Logs.")
        : runLink(sides.at(-1).trace.id, { both: isComparison }),
      sides.at(-1).trace.verdict === "scan_error" && samplesButton()),
    view.element);
    stopView = view.stop;
  };

  const notStarted = (error, retry) => {
    const needsKey = error instanceof ApiError && Boolean(error.data?.guardrails_error);
    show(head("Result"), callout("bad", "There is no result for this run",
      el("p", {}, messageOf(error)),
      needsKey ? el("p", {}, el("a", { href: "/settings#guardrails" }, "Add the key for AI Guardrails")) : null,
      el("div", {}, el("button", { class: "btn btn--sm", type: "button", onclick: retry }, icon("refresh"), "Try again"))));
  };

  /** Send one run or one comparison and show it. Resolves when the result, or the reason for none, is on the page. */
  const run = async ({ body, setup, isComparison = false }, scenario) => {
    controller?.abort();
    samples.cancel();
    const mine = new AbortController();
    controller = mine;
    isIdle = false;
    latest = { setup, scenario };
    running(setup, scenario, isComparison);
    try {
      const data = await (isComparison ? compare : analyze)(body, mine.signal);
      if (mine.signal.aborted) return;
      finished(data, isComparison);
      onFinished(data);
    } catch (error) {
      if (isSignedOut(error)) return;
      if (isAbort(error) || mine.signal.aborted) {
        if (controller !== mine) return;
        const hadFocus = root.contains(document.activeElement);
        show(head("Result"), callout("info", "You stopped waiting", el("p", {}, "The server may still finish this run. Then it is in Logs.")));
        if (hadFocus) focusHead();
        announce("You stopped waiting");
        return;
      }
      notStarted(error, () => run({ body, setup, isComparison }, scenario));
    } finally {
      if (controller === mine) controller = null;
    }
  };

  return {
    run,
    /** Forget the last run, for example because another scenario was chosen. */
    reset(setup, scenario) { controller?.abort(); controller = null; samples.cancel(); idle(setup, scenario); },
    /** The path before a run follows the switches and the model. */
    plan(setup, scenario) { if (isIdle && !hasOnlySamples()) idle(setup, scenario); },
    setReadiness(next, setup, scenario) {
      readiness = next;
      const state = next.checks.find((check) => check.id === "guard")?.state;
      const now = ["missing", "failed"].includes(state) ? state : "live";
      if (now === access) return;
      access = now;
      if (isIdle) idle(setup, scenario);
    },
  };
}

