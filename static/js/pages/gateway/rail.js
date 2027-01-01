// The line of the six steps on top of every page: what is done, what is next, and what is in the way.

import { icon } from "../../components/icons.js";
import { qs, qsa } from "../../core/dom.js";
import { plural } from "../../core/format.js";
import { isPlanOutdated } from "./state.js";
import { blockingChecks, countResults, isDemoPlan, rollbackState, warningChecks } from "./words.js";

const WAY = { done: "done", attention: "needs attention", blocked: "not possible yet", running: "running", "": "" };
const ICONS = { done: "check", attention: "alert", blocked: "off" };

const runningJob = (status) => (status.job && status.job.status === "running" ? status.job : null);

function connectStep(status) {
  if (!status.connected) return { state: status.session_expired ? "attention" : "", note: status.session_expired ? "The login has ended" : "Not connected" };
  const { server, domain } = status.connection || {};
  return { state: "done", note: [server, domain].filter(Boolean).join(", ") };
}

/** What has to happen before steps 2 to 4 can do something. */
function missing(status) {
  if (!status.connected) return { state: "blocked", note: "Connect first" };
  return status.gateway ? null : { state: "blocked", note: "Choose a gateway first" };
}

function preflightStep(status) {
  const report = status.preflight;
  if ((runningJob(status) || {}).kind === "preflight") return { state: "running", note: "Checking now" };
  if (!report) return { state: "", note: "Not checked yet" };
  const blocking = blockingChecks(report).length;
  if (blocking) return { state: "attention", note: `${plural(blocking, "thing")} ${blocking === 1 ? "blocks" : "block"} the demo` };
  if (!report.ok) return { state: "attention", note: "Not ready" };
  if (status.web.preflight_outdated) return { state: "", note: "Older than the last change" };
  const warnings = warningChecks(report).length;
  if (warnings) return { state: "attention", note: `Ready, with ${plural(warnings, "warning")}` };
  return { state: "done", note: `${status.gateway.name} is ready` };
}

function configureStep(status, planOutdated) {
  if (planOutdated) return { state: "attention", note: "Plan is out of date" };
  if (isDemoPlan(status.plan)) return { state: "done", note: `Plan with ${plural(status.plan.steps.length, "step")}` };
  return { state: "", note: "No plan yet" };
}

const UNFINISHED = ["published", "publish-unknown", "rollback-published", "rollback-partial", "rollback-incomplete"];

function installStep(status, planOutdated) {
  const job = runningJob(status);
  if (job && job.may_change) return { state: "running", note: job.kind === "rollback" ? "Rolling back" : "Installing" };
  const points = (status.rollbacks || []).filter((point) => point.gateway === status.gateway.name);
  const open = points.filter((point) => UNFINISHED.includes(point.status)).pop();
  if (open) return { state: "attention", note: rollbackState(open).label };
  if (planOutdated) return { state: "blocked", note: "Build the plan again first" };
  if (isDemoPlan(status.plan) && !status.web.plan_applied) return { state: "", note: "Waits for your approval" };
  const policy = (status.demo_policy || {}).state;
  if (policy === "installed") return { state: "done", note: `Installed on ${status.gateway.name}` };
  return { state: "", note: policy === "not_installed" ? "Not installed" : "Nothing to approve" };
}

function demoStep(status) {
  const results = status.results || [];
  const { unexpected, unproven } = countResults(results);
  if ((runningJob(status) || {}).kind === "scene") return { state: "running", note: "A scene is running" };
  if (unexpected) return { state: "attention", note: `${unexpected} of ${results.length} not as expected` };
  if (unproven) return { state: "attention", note: `${unproven} of ${results.length} not proven` };
  if (results.length) return { state: "", note: `${plural(results.length, "prompt")}, as expected` };
  if (!status.connected) return { state: "", note: "Without gateway logs" };
  return { state: "", note: { installed: "Ready to run", not_installed: "Policy not installed" }[(status.demo_policy || {}).state] || "Policy not known" };
}

const logsStep = (status) => (status.web.last_error ? { state: "attention", note: "1 error to read" } : { state: "", note: "No errors" });

/** What each step says: {connect: {state, note}, ...}. `planOutdated`: the form on Configure was edited. */
export function railSteps(status, planOutdated = false) {
  const missed = missing(status);
  return {
    connect: connectStep(status),
    preflight: missed || preflightStep(status),
    configure: missed || configureStep(status, planOutdated),
    install: missed || installStep(status, planOutdated),
    demo: demoStep(status),
    diagnostics: logsStep(status),
  };
}

/** On a narrow screen the line is wider than the page: bring the step of this page into view. */
function showCurrentStep() {
  const link = qs("[data-step-link][aria-current]");
  const list = link.closest(".gw-rail__list");
  list.scrollLeft += link.getBoundingClientRect().left - list.getBoundingClientRect().left;
}

export function drawRail(status) {
  const steps = railSteps(status, isPlanOutdated());
  qsa("[data-step-link]").forEach((link) => {
    const { state, note } = steps[link.dataset.stepLink];
    link.dataset.state = state;
    link.title = note;
    const mark = qs(".gw-rail__no", link);
    const isHere = link.hasAttribute("aria-current") && state === "blocked"; // the page says it in full
    mark.replaceChildren(ICONS[state] && !isHere ? icon(ICONS[state]) : mark.dataset.no);
    qs("[data-step-note]", link).textContent = note;
    qs("[data-step-state]", link).textContent = WAY[state] ? ` (${WAY[state]})` : "";
  });
  showCurrentStep();
}
