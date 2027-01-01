// Parts that several Gateway Mode pages show: errors, steps of a job, and the changes of a plan.

import { callout, pill } from "../../components/status.js";
import { icon } from "../../components/icons.js";
import { el } from "../../core/dom.js";
import { plural } from "../../core/format.js";
import { actionButtons } from "./actions.js";
import { errorDetail } from "./api.js";
import { changeKind, clockTime, stepState } from "./words.js";

const paragraph = (text) => text && el("p", {}, text);

export const textList = (items) => el("ul", {}, items.map((item) => el("li", {}, item)));

/** What another program said, word for word. */
export const quote = (text, title = "The server said") =>
  text && el("figure", { class: "gw-quote" }, el("figcaption", {}, title), el("blockquote", {}, String(text)));

/** Facts as term and value. `facts` is a list of [term, value]; empty values are left out. */
export function factList(facts) {
  const shown = facts.filter(([, value]) => ![null, undefined, false, ""].includes(value));
  return shown.length > 0 && el("dl", { class: "gw-facts" }, shown.map(([term, value]) => [el("dt", {}, term), el("dd", {}, value)]));
}

/** How to fix it: one sentence, or numbered steps. */
export function fixSteps(fix) {
  const steps = [fix || []].flat().filter(Boolean);
  if (!steps.length) return null;
  return el("div", { class: "gw-fix" }, el("p", { class: "gw-fix__title" }, "What to do"),
    steps.length === 1 ? el("p", {}, steps[0]) : el("ol", {}, steps.map((step) => el("li", {}, step))));
}

/**
 * An error: what happened, why, what to do next and whether something was changed.
 * @param {*} error what was thrown, or the error of a job
 * @param {{tone?: string, actions?: boolean, onAction?: () => void}} [options]
 */
export function errorBlock(error, { tone = "bad", actions = true, onAction } = {}) {
  const detail = errorDetail(error);
  const technical = factList([
    ["Error code", detail.code], ["While", detail.operation], ["Time", clockTime(detail.at)],
    ["Log", detail.log_file && `${detail.log_file}${detail.log_line ? `, line ${detail.log_line}` : ""}`],
  ]);
  return callout(tone, detail.what,
    paragraph(detail.why),
    quote(detail.server_said),
    fixSteps(detail.fix),
    detail.state && el("p", { class: "gw-state" }, el("strong", {}, "State: "), detail.state),
    actions && actionButtons(detail.actions, onAction),
    technical && el("details", { class: "gw-more" }, el("summary", {}, "Technical details"), technical));
}

export const showError = (container, error, options) => container.replaceChildren(errorBlock(error, options));

export const showWarnings = (container, warnings) =>
  container.replaceChildren(...(warnings || []).map((warning) => callout("warn", null, el("p", {}, warning))));

// ------------------------------------------------------------------ steps of a job

export function stepList(steps) {
  return el("ol", { class: "gw-steps" }, (steps || []).map((step) => {
    const { label, tone, icon: name } = stepState(step.status);
    const isRunning = step.status === "running";
    return el("li", { class: `gw-step tone-${tone}`, dataset: { status: step.status || "pending" } },
      el("span", { class: "gw-step__mark" }, isRunning ? el("span", { class: "spinner", "aria-hidden": "true" }) : name && icon(name)),
      el("div", { class: "gw-step__body" },
        el("p", { class: "gw-step__title" }, step.title || step.id, el("span", { class: "sr-only" }, ` (${label})`)),
        step.message && el("p", { class: "gw-step__text" }, step.status === "manual" ? `You do this: ${step.message}` : step.message),
        isRunning && Number.isFinite(step.pct) && el("progress", { class: "progress", max: "100", value: step.pct, "aria-label": step.title })));
  }));
}

// ------------------------------------------------------------------ changes of a plan

const CHANGE_TONE = { add: "ok", update: "warn", set: "warn", delete: "bad", script: "warn", manual: "info" };
const shownValue = (value) => (value === null || value === undefined ? "not known" : typeof value === "object" ? JSON.stringify(value) : String(value));

function changeDetails(step) {
  const kind = changeKind(step).id;
  return [
    kind === "manual" && (step.manual_steps || []).length > 0 && el("ol", {}, step.manual_steps.map((line) => el("li", {}, line))),
    kind === "none" && el("p", { class: "muted" }, "Already in place"),
    kind === "update" && step.kind === "add" && el("p", { class: "muted" }, "Updates the object that AI Guard created earlier"),
    (step.changes || []).length > 0 && el("ul", { class: "gw-values" }, step.changes.map((change) =>
      el("li", {}, el("span", { class: "muted" }, `${change.setting}: `), shownValue(change.before), " ", el("span", { "aria-label": "becomes" }, "→"), " ", el("strong", {}, shownValue(change.after))))),
  ];
}

/** Every step of a plan: what kind of change, to what, and the values before and after. */
export function changeList(plan) {
  return el("ul", { class: "gw-changes" }, (plan.steps || []).map((step) => {
    const kind = changeKind(step);
    return el("li", { class: "gw-change", dataset: { kind: kind.id } },
      pill(kind.label, { tone: CHANGE_TONE[kind.id] || "neutral" }),
      el("div", { class: "gw-change__body" }, el("p", { class: "gw-change__title" }, step.describe || step.id), changeDetails(step)));
  }));
}

/** The exact calls to the Management API, closed at first. */
export function apiCalls(plan) {
  const calls = plan.api_calls || [];
  if (!calls.length) return el("p", { class: "small muted" }, "The plan makes no calls to the Management API.");
  return el("details", { class: "gw-more" }, el("summary", {}, `Show the ${plural(calls.length, "API call")}`),
    calls.map((call) => el("div", { class: "gw-call" }, el("p", { class: "mono small" }, `POST /web_api/${call.command}`),
      el("pre", { class: "gw-code" }, JSON.stringify(call.payload || {}, null, 2)))));
}

// ------------------------------------------------------------------ small parts

/** "Connect first" with the link to the page that helps. */
export function needCard(title, text, href, label) {
  return el("section", { class: "card state" }, el("p", { class: "state__title" }, title), el("p", {}, text),
    el("a", { class: "btn btn--primary", href }, label));
}

/** Turn a link into text that cannot be followed, and back. */
export function enableLink(link, enabled) {
  if (enabled) {
    link.setAttribute("href", link.dataset.href);
    link.removeAttribute("aria-disabled");
    link.removeAttribute("role");
  } else {
    link.removeAttribute("href");
    link.setAttribute("role", "link");
    link.setAttribute("aria-disabled", "true");
  }
}
